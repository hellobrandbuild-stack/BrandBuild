//! LinkedIn OAuth 2.0 (authorization code flow): builds the authorize URL for
//! `oauth_start`, and handles the provider redirect at
//! `GET /auth/oauth/linkedin/callback`.
//!
//! The callback is not behind the session middleware (the browser arrives from
//! LinkedIn). The tenant comes from the single-use `oauth_states` row created by
//! `oauth_start`, never from the query string. Tokens are stored encrypted
//! (AES-256-GCM, key from TOKEN_ENCRYPTION_KEY) in `channels.credentials_ciphertext`
//! and are never logged.

use aes_gcm::{aead::Aead, Aes256Gcm, KeyInit, Nonce};
use axum::{
    extract::{Query, State},
    response::Redirect,
};
use rand::RngCore;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;

use crate::AppState;

const SCOPES: &str = "openid profile w_member_social";

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

pub fn redirect_uri() -> String {
    let base = env("OAUTH_REDIRECT_BASE").unwrap_or_else(|| "http://localhost:3000".into());
    format!("{}/auth/oauth/linkedin/callback", base.trim_end_matches('/'))
}

/// Authorize URL for LinkedIn, or None when credentials are not configured.
pub fn linkedin_authorization_url(state: &str) -> Option<String> {
    let client_id = env("LINKEDIN_CLIENT_ID")?;
    env("LINKEDIN_CLIENT_SECRET")?;
    env("TOKEN_ENCRYPTION_KEY")?;
    let mut url = reqwest::Url::parse("https://www.linkedin.com/oauth/v2/authorization").ok()?;
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &client_id)
        .append_pair("redirect_uri", &redirect_uri())
        .append_pair("state", state)
        .append_pair("scope", SCOPES);
    Some(url.into())
}

fn encrypt(plaintext: &[u8]) -> Result<Vec<u8>, String> {
    let key_hex = env("TOKEN_ENCRYPTION_KEY").ok_or("TOKEN_ENCRYPTION_KEY not set")?;
    let key = (0..key_hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(key_hex.get(i..i + 2).unwrap_or("zz"), 16))
        .collect::<Result<Vec<u8>, _>>()
        .map_err(|_| "TOKEN_ENCRYPTION_KEY must be hex")?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| "TOKEN_ENCRYPTION_KEY must be 32 bytes (64 hex chars)")?;
    let mut nonce = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce);
    let mut out = nonce.to_vec();
    out.extend(
        cipher
            .encrypt(Nonce::from_slice(&nonce), plaintext)
            .map_err(|_| "encryption failed")?,
    );
    Ok(out)
}

#[derive(Deserialize)]
pub struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

fn back(result: &str) -> Redirect {
    let base = env("FRONTEND_URL").unwrap_or_else(|| "http://localhost:3000".into());
    Redirect::to(&format!(
        "{}/app/accounts?platform=li&oauth={}",
        base.trim_end_matches('/'),
        result
    ))
}

pub async fn linkedin_callback(State(s): State<AppState>, Query(q): Query<CallbackQuery>) -> Redirect {
    if q.error.is_some() {
        return back("declined");
    }
    let (Some(code), Some(state)) = (q.code, q.state) else {
        return back("error");
    };
    match exchange(&s, &code, &state).await {
        Ok(()) => back("connected"),
        Err(e) => {
            tracing::error!(error=%e, "linkedin oauth callback failed");
            back("error")
        }
    }
}

async fn exchange(s: &AppState, code: &str, state: &str) -> Result<(), String> {
    // Consume the single-use state first; it also tells us the tenant.
    let row = sqlx::query(
        "UPDATE oauth_states SET consumed_at=now() \
         WHERE provider='linkedin' AND state_hash=$1 AND consumed_at IS NULL AND expires_at>now() \
         RETURNING tenant_id",
    )
    .bind(format!("oauth-state:{state}"))
    .fetch_optional(&s.pool)
    .await
    .map_err(|e| e.to_string())?
    .ok_or("unknown, expired or reused state")?;
    let tenant_id: uuid::Uuid = row.try_get("tenant_id").map_err(|e| e.to_string())?;

    let client_id = env("LINKEDIN_CLIENT_ID").ok_or("LINKEDIN_CLIENT_ID not set")?;
    let client_secret = env("LINKEDIN_CLIENT_SECRET").ok_or("LINKEDIN_CLIENT_SECRET not set")?;
    let http = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .map_err(|e| e.to_string())?;

    let token: Value = {
        let res = http
            .post("https://www.linkedin.com/oauth/v2/accessToken")
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("client_id", client_id.as_str()),
                ("client_secret", client_secret.as_str()),
                ("redirect_uri", redirect_uri().as_str()),
            ])
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !res.status().is_success() {
            return Err(format!("token exchange status {}", res.status()));
        }
        res.json().await.map_err(|e| e.to_string())?
    };
    let access_token = token["access_token"].as_str().ok_or("no access_token in response")?;
    let expires_in = token["expires_in"].as_i64().unwrap_or(5_184_000);

    let profile: Value = {
        let res = http
            .get("https://api.linkedin.com/v2/userinfo")
            .bearer_auth(access_token)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !res.status().is_success() {
            return Err(format!("userinfo status {}", res.status()));
        }
        res.json().await.map_err(|e| e.to_string())?
    };
    let sub = profile["sub"].as_str().ok_or("no sub in userinfo")?;
    let name = profile["name"].as_str().unwrap_or("LinkedIn member");

    let secret = json!({
        "access_token": access_token,
        "refresh_token": token["refresh_token"],
    })
    .to_string();
    let ciphertext = encrypt(secret.as_bytes())?;
    let scopes: Vec<String> = SCOPES.split(' ').map(String::from).collect();

    // Connect the tenant's newest LinkedIn channel (the web client creates one
    // before starting OAuth); create it if somehow absent.
    let updated = sqlx::query(
        "UPDATE channels SET external_account_id=$2, display_name=$3, credentials_ciphertext=$4, \
                token_expires_at=now()+make_interval(secs => $5), scopes=$6, is_active=true, updated_at=now() \
         WHERE id=(SELECT id FROM channels WHERE tenant_id=$1 AND provider='linkedin' ORDER BY created_at DESC LIMIT 1)",
    )
    .bind(tenant_id)
    .bind(sub)
    .bind(name)
    .bind(&ciphertext)
    .bind(expires_in as f64)
    .bind(&scopes)
    .execute(&s.pool)
    .await
    .map_err(|e| e.to_string())?;
    if updated.rows_affected() == 0 {
        sqlx::query(
            "INSERT INTO channels(tenant_id,provider,external_account_id,display_name,credentials_ciphertext,token_expires_at,scopes) \
             VALUES($1,'linkedin',$2,$3,$4,now()+make_interval(secs => $5),$6)",
        )
        .bind(tenant_id)
        .bind(sub)
        .bind(name)
        .bind(&ciphertext)
        .bind(expires_in as f64)
        .bind(&scopes)
        .execute(&s.pool)
        .await
        .map_err(|e| e.to_string())?;
    }
    sqlx::query(
        "INSERT INTO audit_log(tenant_id,action,resource_type,details) VALUES($1,'channel.connected','channel',$2)",
    )
    .bind(tenant_id)
    .bind(json!({"platform": "li"}))
    .execute(&s.pool)
    .await
    .map_err(|e| e.to_string())?;
    Ok(())
}
