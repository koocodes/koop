use axum::{Router, routing::get};

use crate::app::AppState;

pub const PREFIX: &str = "/koop";

pub fn router() -> Router<AppState> {
    Router::new().route("/healthz", get(|| async { "ok" }))
}

