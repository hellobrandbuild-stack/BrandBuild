pub mod api;
pub mod auth;
pub mod auth_api;
pub mod db;
pub mod domain;
pub mod oauth;
pub mod outbox;
pub mod workers;
pub mod web_api;
pub mod web_writes;

#[derive(Clone)]
pub struct AppState {
    pub pool: sqlx::PgPool,
}
