//! The central service. It stores rules, signs policies, takes check-ins from
//! computers and serves the admin screen. It keeps no state of its own beyond a
//! cache, so several copies can share one database.

mod admin_api;
pub mod audit;
pub mod dangers;
mod device_api;
mod error;
mod remote;
pub mod rule_sets;
mod sites;
pub mod sorter;
pub mod store;

use std::{sync::Arc, time::Duration};

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State},
    http::{HeaderName, HeaderValue, StatusCode, header},
    response::IntoResponse,
    routing::{get, post},
};
use proto::{remote as calls, wire};
use serde_json::{Value, json};
use tower_http::{
    compression::{CompressionLayer, CompressionLevel},
    set_header::SetResponseHeaderLayer,
    timeout::TimeoutLayer,
};

use store::Store;

pub struct App {
    pub store: Store,
    /// How long computers wait between check-ins.
    pub poll_seconds: u64,
    /// Off only for plain HTTP on the same computer.
    pub secure_cookies: bool,
    /// The most sites one client may bring in for sorting in a day.
    pub sites_per_client: i64,
    /// After how many days without a run a learned file is forgotten, or 0 for never.
    pub keep_files_days: u32,
    /// The host and port of each relay for access without a VPN.
    pub relays: Vec<String>,
}

const CONTENT_POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self'; \
    connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'";

async fn health(State(app): State<Arc<App>>) -> error::Result<Json<Value>> {
    sqlx::query("SELECT 1").execute(&app.store.db).await?;
    Ok(Json(json!({"ok": true})))
}

fn page(kind: &'static str, body: &'static str) -> impl IntoResponse {
    ([(header::CONTENT_TYPE, kind)], body)
}

pub fn router(app: Arc<App>) -> Router {
    let header = |name: &'static str, value: &'static str| {
        SetResponseHeaderLayer::overriding(
            HeaderName::from_static(name),
            HeaderValue::from_static(value),
        )
    };
    let secure = app.secure_cookies;
    let mut router = Router::new()
        .route("/healthz", get(health))
        .route(wire::PATH_ENROLL, post(device_api::enroll))
        .route(wire::PATH_CHECKIN, post(device_api::checkin))
        .route(calls::PATH_CONNECT, post(remote::connect))
        .route(calls::PATH_GATEWAY, post(remote::gateway))
        .nest("/admin/api", admin_api::routes())
        .route(
            "/",
            get(async || {
                page(
                    "text/html; charset=utf-8",
                    include_str!("../web/index.html"),
                )
            }),
        )
        .route(
            "/app.js",
            get(async || {
                page(
                    "text/javascript; charset=utf-8",
                    include_str!("../web/app.js"),
                )
            }),
        )
        .route(
            "/style.css",
            get(async || page("text/css; charset=utf-8", include_str!("../web/style.css"))),
        )
        .with_state(app)
        .layer(DefaultBodyLimit::max(wire::MAX_BODY))
        .layer(CompressionLayer::new().quality(CompressionLevel::Fastest))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(30),
        ))
        .layer(header("content-security-policy", CONTENT_POLICY))
        .layer(header("x-content-type-options", "nosniff"))
        .layer(header("referrer-policy", "no-referrer"))
        .layer(header("cache-control", "no-store"));
    if secure {
        router = router.layer(header("strict-transport-security", "max-age=31536000"));
    }
    router
}
