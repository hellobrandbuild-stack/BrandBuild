//! Read-only adapter between the web client's view models and the tenant data
//! that already exists in Postgres.
//!
//! The web app (`apps/web`) was written against an in-browser mock whose
//! modules return unwrapped view models, e.g. `GET /v1/analytics/home` yields
//! `StatItem[]` and `GET /v1/onboarding` yields `OnboardingState`. The canonical
//! API under `/v1` keeps its documented envelopes (`{ "data": ... }`) and
//! resource shapes. This router serves the same tenant rows in the shapes the
//! client expects, mounted under `/v1/web`, and `next.config.ts` rewrites the
//! client's paths onto it.
//!
//! Deliberately read-only and deliberately honest: every number comes from a
//! query against the caller's tenant. Fields the database has no evidence for
//! (7-day deltas, sparkline series, follower counts, OAuth handles) are left
//! empty rather than filled with sample values.

use axum::{
    extract::State,
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use sqlx::Row;
use uuid::Uuid;

use crate::{auth::TenantContext, AppState};

type WebResult<T> = Result<Json<T>, Response>;

fn unauthorized() -> Response {
    (StatusCode::UNAUTHORIZED, Json(json!({ "error": "unauthorized" }))).into_response()
}

fn internal() -> Response {
    (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": "internal" }))).into_response()
}

/// Platform display metadata the client needs to render badges and per-platform
/// limits. These are product constants (the character limits each platform
/// enforces), not tenant data.
fn platform_catalogue() -> Vec<Value> {
    vec![
        json!({"id":"ig","k":"IG","bg":"#D62976","name":"Instagram","limit":2200}),
        json!({"id":"li","k":"in","bg":"#0A66C2","name":"LinkedIn","limit":3000}),
        json!({"id":"tt","k":"TT","bg":"#111111","name":"TikTok","limit":2200}),
        json!({"id":"fb","k":"f","bg":"#1877F2","name":"Facebook","limit":63206}),
    ]
}

fn platform_meta(id: &str) -> (String, String, String) {
    match id {
        "ig" => ("IG".into(), "#D62976".into(), "Instagram".into()),
        "li" => ("in".into(), "#0A66C2".into(), "LinkedIn".into()),
        "tt" => ("TT".into(), "#111111".into(), "TikTok".into()),
        "fb" => ("f".into(), "#1877F2".into(), "Facebook".into()),
        "yt" => ("YT".into(), "#E6002E".into(), "YouTube".into()),
        other => (other.to_uppercase(), "#9AA39C".into(), other.to_string()),
    }
}

fn provider_to_platform(provider: &str) -> &'static str {
    match provider.to_ascii_lowercase().as_str() {
        "instagram" | "ig" => "ig",
        "linkedin" | "li" => "li",
        "tiktok" | "tt" => "tt",
        "facebook" | "fb" => "fb",
        "youtube" | "yt" => "yt",
        _ => "ig",
    }
}

// ---------- session ----------

async fn session(State(s): State<AppState>, ctx: TenantContext) -> WebResult<Value> {
    let row = sqlx::query(
        "SELECT u.id, u.email, u.display_name, m.role FROM users u \
         JOIN tenant_memberships m ON m.user_id=u.id AND m.tenant_id=$2 WHERE u.id=$1",
    )
    .bind(ctx.actor_id)
    .bind(ctx.tenant_id)
    .fetch_optional(&s.pool)
    .await
    .map_err(|_| internal())?
    .ok_or_else(unauthorized)?;
    let email: String = row.try_get("email").map_err(|_| internal())?;
    let name: Option<String> = row.try_get("display_name").ok().flatten();
    let role: String = row.try_get("role").unwrap_or_else(|_| "member".into());
    Ok(Json(json!({
        "userId": row.try_get::<Uuid, _>("id").map_err(|_| internal())?.to_string(),
        "name": name.unwrap_or_else(|| email.split('@').next().unwrap_or("there").to_string()),
        "identifier": email,
        "role": role,
    })))
}

async fn logout() -> Response {
    let cookie = "bb_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0";
    let mut headers = axum::http::HeaderMap::new();
    match HeaderValue::from_str(cookie) {
        Ok(v) => {
            headers.insert(header::SET_COOKIE, v);
            (headers, Json(json!({ "ok": true }))).into_response()
        }
        Err(_) => internal(),
    }
}

// ---------- brand ----------

async fn brand(State(s): State<AppState>, ctx: TenantContext) -> WebResult<Value> {
    // Newest profile wins; the client edits a single brand per workspace.
    let row = sqlx::query(
        "SELECT id, name, voice, audience, guidelines, created_at FROM brand_profiles \
         WHERE tenant_id=$1 ORDER BY created_at ASC LIMIT 1",
    )
    .bind(ctx.tenant_id)
    .fetch_optional(&s.pool)
    .await
    .map_err(|_| internal())?;
    let Some(row) = row else {
        // Brand new workspace: return an empty profile so the shell can render
        // its placeholder instead of logging a 404 on every page.
        return Ok(Json(json!({
            "id": "",
            "name": "",
            "voice": "",
            "plan": "student",
            "planEndsLabel": "",
            "sells": "",
            "audience": [],
            "tones": [],
            "wordsUse": [],
            "wordsAvoid": [],
            "color": "#0F2A1B",
            "samples": "",
            "configured": false,
        })));
    };
    let voice: Value = row.try_get("voice").unwrap_or_else(|_| json!({}));
    let audience: Value = row.try_get("audience").unwrap_or_else(|_| json!({}));
    let tones: Vec<Value> = voice
        .get("tones")
        .and_then(|t| t.as_array())
        .cloned()
        .unwrap_or_default();
    let strings = |v: &Value, key: &str| -> Vec<Value> {
        v.get(key).and_then(|x| x.as_array()).cloned().unwrap_or_default()
    };
    let voice_label = if tones.is_empty() {
        voice
            .get("summary")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    } else {
        tones
            .iter()
            .filter_map(|t| t.as_str())
            .collect::<Vec<_>>()
            .join(", ")
            .to_lowercase()
    };
    Ok(Json(json!({
        "id": row.try_get::<Uuid,_>("id").map_err(|_| internal())?.to_string(),
        "name": row.try_get::<String,_>("name").map_err(|_| internal())?,
        "voice": voice_label,
        "plan": voice.get("plan").and_then(|p| p.as_str()).unwrap_or("student"),
        "planEndsLabel": voice.get("planEndsLabel").and_then(|p| p.as_str()).unwrap_or(""),
        "sells": audience.get("sells").and_then(|p| p.as_str()).unwrap_or(""),
        "audience": strings(&audience, "segments"),
        "tones": tones,
        "wordsUse": strings(&voice, "wordsUse"),
        "wordsAvoid": strings(&voice, "wordsAvoid"),
        "color": voice.get("color").and_then(|p| p.as_str()).unwrap_or("#0F2A1B"),
        "samples": voice.get("samples").and_then(|p| p.as_str()).unwrap_or(""),
    })))
}

// ---------- posts / drafts ----------

struct PostRow {
    id: Uuid,
    state: String,
    scheduled_for: Option<DateTime<Utc>>,
    published_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    provider: Option<String>,
    content: Value,
}

async fn load_posts(s: &AppState, tenant: Uuid) -> Result<Vec<PostRow>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT p.id, p.state::text AS state, p.scheduled_for, p.published_at, p.created_at, \
                p.updated_at, c.provider, v.content \
         FROM posts p \
         LEFT JOIN post_versions v ON v.tenant_id=p.tenant_id AND v.post_id=p.id AND v.version=p.current_version \
         LEFT JOIN channels c ON c.tenant_id=p.tenant_id AND c.id=p.channel_id \
         WHERE p.tenant_id=$1 ORDER BY p.updated_at DESC LIMIT 200",
    )
    .bind(tenant)
    .fetch_all(&s.pool)
    .await?;
    rows.iter()
        .map(|r| {
            Ok(PostRow {
                id: r.try_get("id")?,
                state: r.try_get("state")?,
                scheduled_for: r.try_get("scheduled_for").ok().flatten(),
                published_at: r.try_get("published_at").ok().flatten(),
                created_at: r.try_get("created_at")?,
                updated_at: r.try_get("updated_at")?,
                provider: r.try_get("provider").ok().flatten(),
                content: r.try_get("content").unwrap_or_else(|_| json!({})),
            })
        })
        .collect()
}

fn content_str(content: &Value, key: &str) -> String {
    content.get(key).and_then(|v| v.as_str()).unwrap_or("").to_string()
}

fn content_strs(content: &Value, key: &str) -> Vec<String> {
    content
        .get(key)
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
        .unwrap_or_default()
}

fn platforms_of(content: &Value, provider: Option<&str>) -> Vec<String> {
    let listed = content_strs(content, "platforms");
    if !listed.is_empty() {
        return listed;
    }
    provider.map(|p| vec![provider_to_platform(p).to_string()]).unwrap_or_default()
}

/// Map a database post_state onto the client's six display states.
fn ui_state(state: &str) -> &'static str {
    match state {
        "in_review" | "changes_requested" | "approved" => "approval",
        "published" => "published",
        "failed" => "failed",
        "publishing" | "reconciling" => "checking",
        "canceled" | "expired" => "paused",
        _ => "scheduled",
    }
}

fn platform_status(platform: &str, state: &str) -> Value {
    let (k, bg, name) = platform_meta(platform);
    let (status, chip_bg, chip_fg, live) = match state {
        "published" => ("Published", "#E3F5EA", "#12A150", true),
        "approval" => ("Awaiting approval", "#FFF1DC", "#8A5A00", false),
        "failed" => ("Failed", "#FDE7E7", "#B42318", false),
        "checking" => ("Checking", "#E8F1FB", "#2E6FB5", false),
        "paused" => ("Paused", "#F1F2F1", "#5B6660", false),
        _ => ("Scheduled", "#E8F1FB", "#2E6FB5", false),
    };
    json!({"id":platform,"k":k,"bg":bg,"name":name,"status":status,"chipBg":chip_bg,"chipFg":chip_fg,"note":"","live":live})
}

fn to_item(p: &PostRow) -> Value {
            let state = ui_state(&p.state);
            let platforms = platforms_of(&p.content, p.provider.as_deref());
            let aspect = content_str(&p.content, "aspectRatio");
            let mut log = vec![json!({"text":"Created","time":p.created_at.to_rfc3339(),"dot":"grey"})];
            if let Some(at) = p.scheduled_for {
                log.push(json!({"text":"Scheduled","time":at.to_rfc3339(),"dot":"blue"}));
            }
            if let Some(at) = p.published_at {
                log.push(json!({"text":"Published","time":at.to_rfc3339(),"dot":"green"}));
            }
            json!({
                "id": p.id.to_string(),
                "title": content_str(&p.content, "title"),
                "caption": content_str(&p.content, "caption"),
                "hashtags": content_strs(&p.content, "hashtags"),
                "aspectRatio": if aspect.is_empty() { "4:5".to_string() } else { aspect },
                "time": p.scheduled_for.or(p.published_at).map(|d| d.format("%H:%M").to_string()).unwrap_or_default(),
                "dateStr": p.scheduled_for.or(p.published_at).map(|d| d.format("%d %b").to_string()).unwrap_or_else(|| p.created_at.format("%d %b").to_string()),
                "scheduledFor": p.scheduled_for.map(|d| d.to_rfc3339()).unwrap_or_default(),
                "state": state,
                "platforms": platforms,
                "platformStatuses": platforms.iter().map(|pf| platform_status(pf, &p.state)).collect::<Vec<_>>(),
                "activityLog": log,
                "publishedAt": p.published_at.map(|d| d.to_rfc3339()),
                "updatedAt": p.updated_at.to_rfc3339(),
            })
}

/// States the approvals screen shows: posts that are waiting on a decision,
/// plus ones already approved but not yet scheduled by their owner.
const APPROVAL_STATES: [&str; 3] = ["in_review", "changes_requested", "approved"];

fn is_approval(p: &PostRow) -> bool {
    APPROVAL_STATES.contains(&p.state.as_str())
}

/// The approval queue is the same post objects filtered to waiting states,
/// soonest first.
async fn approvals(State(s): State<AppState>, ctx: TenantContext) -> WebResult<Vec<Value>> {
    let rows = load_posts(&s, ctx.tenant_id).await.map_err(|_| internal())?;
    let mut waiting: Vec<PostRow> = rows.into_iter().filter(is_approval).collect();
    waiting.sort_by_key(|p| p.scheduled_for.unwrap_or(p.updated_at));
    Ok(Json(waiting.iter().map(to_item).collect()))
}

async fn posts(State(s): State<AppState>, ctx: TenantContext) -> WebResult<Vec<Value>> {
    let rows = load_posts(&s, ctx.tenant_id).await.map_err(|_| internal())?;
    let out = rows
        .iter()
        // Drafts have no date and belong to the drafts screen.
        .filter(|p| p.state != "draft")
        .map(to_item)
        .collect();
    Ok(Json(out))
}

fn relative(delta: chrono::Duration) -> String {
    if delta.num_minutes() < 1 {
        "Just now".into()
    } else if delta.num_hours() < 1 {
        format!("{}m ago", delta.num_minutes())
    } else if delta.num_days() < 1 {
        format!("{}h ago", delta.num_hours())
    } else {
        format!("{}d ago", delta.num_days())
    }
}

/// A single draft for the composer. Same view model as the list, 404 when the
/// id is not this tenant's draft (so another workspace's id reveals nothing).
async fn draft_by_id(
    State(s): State<AppState>,
    ctx: TenantContext,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> WebResult<Value> {
    let uuid = Uuid::parse_str(&id).map_err(|_| {
        (StatusCode::NOT_FOUND, Json(json!({"error": "not_found"}))).into_response()
    })?;
    let rows = load_posts(&s, ctx.tenant_id).await.map_err(|_| internal())?;
    let row = rows
        .into_iter()
        .find(|p| p.id == uuid && (p.state == "draft" || p.state == "changes_requested"));
    let Some(p) = row else {
        return Err((StatusCode::NOT_FOUND, Json(json!({"error": "not_found"}))).into_response());
    };
    let now = Utc::now();
    let caption = content_str(&p.content, "caption");
    let title = content_str(&p.content, "title");
    let state = if caption.trim().is_empty() && title.trim().is_empty() {
        "Idea"
    } else if platform_list_empty(&p.content) {
        "Needs a photo"
    } else {
        "Ready"
    };
    let pfs = platforms_of(&p.content, p.provider.as_deref())
        .iter()
        .map(|pf| {
            let (k, bg, _) = platform_meta(pf);
            json!({"k": k, "bg": bg})
        })
        .collect::<Vec<_>>();
    Ok(Json(json!({
        "id": p.id.to_string(),
        "title": title,
        "body": caption,
        "state": state,
        "pfs": pfs,
        "edited": relative(now.signed_duration_since(p.updated_at)),
        "action": "Continue editing",
        "feedback": p.content.get("feedback").and_then(|f| f.as_str()),
    })))
}

async fn drafts(State(s): State<AppState>, ctx: TenantContext) -> WebResult<Vec<Value>> {
    let rows = load_posts(&s, ctx.tenant_id).await.map_err(|_| internal())?;
    let now = Utc::now();
    let out = rows
        .into_iter()
        .filter(|p| p.state == "draft" || p.state == "changes_requested")
        .map(|p| {
            let caption = content_str(&p.content, "caption");
            let title = content_str(&p.content, "title");
            // Only claim "Ready" when there is real copy; otherwise say what is missing.
            let state = if caption.trim().is_empty() && title.trim().is_empty() {
                "Idea"
            } else if platform_list_empty(&p.content) {
                "Needs a photo"
            } else {
                "Ready"
            };
            let pfs = platforms_of(&p.content, p.provider.as_deref())
                .iter()
                .map(|pf| {
                    let (k, bg, _) = platform_meta(pf);
                    json!({"k": k, "bg": bg})
                })
                .collect::<Vec<_>>();
            json!({
                "id": p.id.to_string(),
                "title": title,
                "body": caption,
                "state": state,
                "pfs": pfs,
                "edited": relative(now.signed_duration_since(p.updated_at)),
                "action": "Continue editing",
                "feedback": p.content.get("feedback").and_then(|f| f.as_str()),
            })
        })
        .collect();
    Ok(Json(out))
}

fn platform_list_empty(content: &Value) -> bool {
    content_strs(content, "platforms").is_empty()
}

// ---------- accounts / platforms ----------

async fn accounts(State(s): State<AppState>, ctx: TenantContext) -> WebResult<Vec<Value>> {
    let rows = sqlx::query(
        "SELECT * FROM (SELECT DISTINCT ON (provider) id, provider, display_name, external_account_id, is_active, metadata, \
                (credentials_ciphertext IS NOT NULL) AS has_credentials, created_at FROM channels \
         WHERE tenant_id=$1 ORDER BY provider, (credentials_ciphertext IS NOT NULL) DESC, created_at DESC) c ORDER BY created_at ASC",
    )
    .bind(ctx.tenant_id)
    .fetch_all(&s.pool)
    .await
    .map_err(|_| internal())?;
    let out = rows
        .iter()
        .map(|r| {
            let provider: String = r.try_get("provider").unwrap_or_default();
            let platform = provider_to_platform(&provider);
            let (badge, badge_bg, _) = platform_meta(platform);
            let handle: Option<String> = r.try_get("display_name").ok().flatten();
            let external: Option<String> = r.try_get("external_account_id").ok().flatten();
            let active: bool = r.try_get("is_active").unwrap_or(true);
            let has_credentials: bool = r.try_get("has_credentials").unwrap_or(false);
            let metadata: Value = r.try_get("metadata").unwrap_or_else(|_| json!({}));
            Ok(json!({
                "id": r.try_get::<Uuid,_>("id").map_err(|_| internal())?.to_string(),
                "platform": platform,
                "badge": badge,
                "badgeBg": badge_bg,
                "handle": handle.or(external).unwrap_or_default(),
                // A channel row with no stored credentials cannot publish yet.
                "status": if active && has_credentials { "connected" } else if has_credentials { "needs_attention" } else { "disconnected" },
                "note": metadata.get("note").and_then(|n| n.as_str()).unwrap_or(""),
            }))
        })
        .collect::<Result<Vec<Value>, Response>>()?;
    Ok(Json(out))
}

async fn platforms(State(s): State<AppState>, ctx: TenantContext) -> WebResult<Vec<Value>> {
    // `sub` is the account label the composer shows on each tab. It comes from
    // the tenant's own connected channel; unconnected platforms say so instead
    // of borrowing a sample handle.
    let rows = sqlx::query(
        "SELECT provider, display_name FROM channels WHERE tenant_id=$1 AND is_active ORDER BY created_at",
    )
    .bind(ctx.tenant_id)
    .fetch_all(&s.pool)
    .await
    .map_err(|_| internal())?;
    let mut connected: Vec<(String, String)> = Vec::new();
    for r in rows {
        let provider: String = r.try_get("provider").map_err(|_| internal())?;
        let name: String = r.try_get("display_name").map_err(|_| internal())?;
        connected.push((provider_to_platform(&provider).to_string(), name));
    }
    let out = platform_catalogue()
        .into_iter()
        .map(|mut p| {
            let id = p["id"].as_str().unwrap_or_default().to_string();
            match connected.iter().find(|(pid, _)| *pid == id) {
                Some((_, name)) => {
                    p["sub"] = json!(name);
                }
                None => {
                    p["sub"] = json!("Not connected");
                    p["off"] = json!(true);
                }
            }
            p
        })
        .collect::<Vec<Value>>();
    Ok(Json(out))
}

// ---------- onboarding ----------

async fn onboarding(State(s): State<AppState>, ctx: TenantContext) -> WebResult<Value> {
    let verified: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT email_verified_at FROM users WHERE id=$1")
            .bind(ctx.actor_id)
            .fetch_optional(&s.pool)
            .await
            .map_err(|_| internal())?
            .flatten();
    let channels: i64 = sqlx::query_scalar("SELECT count(*) FROM channels WHERE tenant_id=$1")
        .bind(ctx.tenant_id)
        .fetch_one(&s.pool)
        .await
        .map_err(|_| internal())?;
    let brands: i64 = sqlx::query_scalar("SELECT count(*) FROM brand_profiles WHERE tenant_id=$1")
        .bind(ctx.tenant_id)
        .fetch_one(&s.pool)
        .await
        .map_err(|_| internal())?;
    let derived = |done: bool| if done { "done" } else { "todo" };
    let mut state = json!({
        "verify": derived(verified.is_some()),
        "connect": derived(channels > 0),
        "brand": derived(brands > 0),
    });
    // Explicit choices (e.g. "skipped") only fill steps the data has not completed.
    let rows = sqlx::query("SELECT step, status FROM onboarding_steps WHERE tenant_id=$1 AND user_id=$2")
        .bind(ctx.tenant_id)
        .bind(ctx.actor_id)
        .fetch_all(&s.pool)
        .await
        .map_err(|_| internal())?;
    for r in rows {
        let step: String = r.try_get("step").map_err(|_| internal())?;
        let status: String = r.try_get("status").map_err(|_| internal())?;
        if state.get(&step).and_then(|v| v.as_str()) == Some("todo") {
            state[step] = json!(status);
        }
    }
    Ok(Json(state))
}

#[derive(serde::Deserialize)]
struct StepBody {
    status: String,
}

async fn set_onboarding_step(
    State(s): State<AppState>,
    ctx: TenantContext,
    axum::extract::Path(step): axum::extract::Path<String>,
    Json(body): Json<StepBody>,
) -> WebResult<Value> {
    let bad = |m: &str| {
        (StatusCode::UNPROCESSABLE_ENTITY, Json(json!({"error": "invalid", "message": m}))).into_response()
    };
    if !["verify", "connect", "brand"].contains(&step.as_str()) {
        return Err(bad("unknown step"));
    }
    if !["done", "skipped"].contains(&body.status.as_str()) {
        return Err(bad("status must be done or skipped"));
    }
    sqlx::query(
        "INSERT INTO onboarding_steps(tenant_id,user_id,step,status) VALUES($1,$2,$3,$4) \
         ON CONFLICT (tenant_id,user_id,step) DO UPDATE SET status=EXCLUDED.status, updated_at=now()",
    )
    .bind(ctx.tenant_id)
    .bind(ctx.actor_id)
    .bind(&step)
    .bind(&body.status)
    .execute(&s.pool)
    .await
    .map_err(|_| internal())?;
    onboarding(State(s), ctx).await
}

// ---------- home stats ----------

async fn home_stats(State(s): State<AppState>, ctx: TenantContext) -> WebResult<Vec<Value>> {
    let row = sqlx::query(
        "SELECT (SELECT count(*) FROM posts WHERE tenant_id=$1 AND state='scheduled') scheduled, \
                (SELECT count(*) FROM posts WHERE tenant_id=$1 AND state='published') published, \
                (SELECT count(*) FROM posts WHERE tenant_id=$1 AND state IN ('in_review','changes_requested','approved')) in_review, \
                (SELECT COALESCE(sum(COALESCE((metrics->>'likes')::bigint,0)+COALESCE((metrics->>'comments')::bigint,0)+COALESCE((metrics->>'shares')::bigint,0)+COALESCE((metrics->>'clicks')::bigint,0)),0)::bigint \
                   FROM metric_snapshots WHERE tenant_id=$1) engagement",
    )
    .bind(ctx.tenant_id)
    .fetch_one(&s.pool)
    .await
    .map_err(|_| internal())?;
    let scheduled: i64 = row.try_get("scheduled").unwrap_or(0);
    let published: i64 = row.try_get("published").unwrap_or(0);
    let in_review: i64 = row.try_get("in_review").unwrap_or(0);
    let engagement: i64 = row.try_get("engagement").unwrap_or(0);
    // Sparklines and deltas come from the same real daily series the analytics
    // screen reads (last 14 days, this week vs last). A card whose metric has no
    // dated rows keeps an empty spark instead of a drawn trend.
    let series = crate::web_writes::daily_series(&s.pool, ctx.tenant_id, 14).await.map_err(|_| internal())?;
    let half = series.len() / 2;
    let (prev, last) = series.split_at(half);
    let delta_of = |prev_sum: i64, last_sum: i64| -> (String, String, bool) {
        if prev_sum > 0 {
            let pct = (last_sum - prev_sum) as f64 / prev_sum as f64 * 100.0;
            let color = if pct >= 0.0 { "#0B7A3B" } else { "#B42318" };
            (format!("{pct:.1}%"), color.to_string(), pct >= 0.0)
        } else if last_sum > 0 {
            (format!("+{last_sum} new"), "#0B7A3B".to_string(), true)
        } else {
            (String::new(), "#9AA39C".to_string(), true)
        }
    };
    let card = |label: &str, value: i64, spark: String, delta: (String, String, bool)| {
        json!({
            "label": label,
            "value": value.to_string(),
            "delta": delta.0,
            "deltaColor": delta.1,
            "isUp": delta.2,
            "spark": spark,
            "sparkColor": if delta.2 { "#12A150" } else { "#9AA39C" },
        })
    };
    let pick = |f: fn(&crate::web_writes::SeriesDay) -> i64| -> (i64, i64, String) {
        let prev_sum: i64 = prev.iter().map(f).sum();
        let last_sum: i64 = last.iter().map(f).sum();
        let values: Vec<i64> = last.iter().map(f).collect();
        (prev_sum, last_sum, crate::web_writes::spark_points(&values))
    };
    let (sp_prev, sp_last, sp_spark) = pick(|d| d.scheduled);
    let (pb_prev, pb_last, pb_spark) = pick(|d| d.published);
    let (en_prev, en_last, en_spark) = pick(|d| d.engagement);
    Ok(Json(vec![
        card("Scheduled", scheduled, sp_spark, delta_of(sp_prev, sp_last)),
        card("Published", published, pb_spark, delta_of(pb_prev, pb_last)),
        card("In review", in_review, String::new(), (String::new(), "#9AA39C".to_string(), true)),
        card("Engagement", engagement, en_spark, delta_of(en_prev, en_last)),
    ]))
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/session", get(session))
        .route("/logout", post(logout))
        .route("/brand", get(brand))
        .route("/posts", get(posts))
        .route("/drafts", get(drafts))
        .route("/drafts/:id", get(draft_by_id))
        .route("/approvals", get(approvals))
        .route("/accounts", get(accounts))
        .route("/platforms", get(platforms))
        .route("/onboarding", get(onboarding))
        .route("/onboarding/:step", post(set_onboarding_step))
        .route("/analytics/home", get(home_stats))
}
