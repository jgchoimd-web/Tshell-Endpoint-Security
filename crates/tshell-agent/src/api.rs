use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, atomic::Ordering},
};

use axum::{
    Json, Router,
    body::Body,
    extract::{ConnectInfo, Path as AxumPath, Query, State},
    http::{HeaderValue, Method, Request, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tower_http::{
    cors::CorsLayer,
    limit::RequestBodyLimitLayer,
    services::{ServeDir, ServeFile},
    trace::TraceLayer,
};
use tshell_core::{QuarantineError, RestoreOptions};
use uuid::Uuid;

use crate::{AgentState, ScanBusy, config::ServerConfig, events::AgentEventKind};

#[derive(Debug, Clone)]
struct ApiSecurity {
    token: Arc<String>,
    allowed_origins: Arc<Vec<String>>,
}

pub struct ApiRuntime {
    pub router: Router,
    /// Kept in memory for this process. Callers must not write it to logs.
    pub bearer_token: String,
    pub generated_token: bool,
}

#[derive(Debug, Serialize)]
struct ErrorBody {
    error: String,
}

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: message.into(),
        }
    }

    fn internal(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: message.into(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(ErrorBody {
                error: self.message,
            }),
        )
            .into_response()
    }
}

#[derive(Debug, Serialize)]
struct StatusResponse {
    service: &'static str,
    version: &'static str,
    platform: &'static str,
    uptime_seconds: u64,
    protection_level: &'static str,
    /// Whether *this build on this platform* can enforce at all, which is not
    /// the same as enforcing right now. `layers.pre_execution_blocking` reports
    /// the live layer; this reports the capability behind it.
    enforcement_available: bool,
    watcher_active: bool,
    watcher_degraded: bool,
    observation_mode: &'static str,
    native_security_api_required: bool,
    vendor_verdict_required: bool,
    /// True while at least one observed change has not been classified.
    reconciliation_pending: bool,
    reconciliation_running: bool,
    coverage_losses: u64,
    reconciliations_completed: u64,
    loaded_signature_rules: usize,
    layers: ProtectionLayers,
    scope_notice: &'static str,
}

#[derive(Debug, Serialize)]
struct ProtectionLayers {
    on_demand_static_scanner: bool,
    periodic_file_observation: bool,
    /// Kept for API compatibility. Snapshot polling is not represented as a
    /// native real-time/pre-execution sensor.
    real_time_file_observation: bool,
    reversible_quarantine: bool,
    pre_execution_blocking: bool,
    kernel_sensor: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScanRequest {
    path: String,
    #[serde(default)]
    quarantine: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RestoreRequest {}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EventQuery {
    limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct QuarantineQuery {
    limit: Option<usize>,
}

#[derive(Debug, Serialize)]
struct QuarantineListResponse {
    entries: Vec<tshell_core::QuarantineEntry>,
    /// Metadata files that failed validation. A non-zero value means the store
    /// view is incomplete, not that those objects are gone.
    invalid_entries: usize,
    truncated: bool,
}

/// Practical ceiling for a filesystem path on the supported platforms, with
/// headroom. The body limit alone would still admit a megabyte-long string.
const MAX_SCAN_PATH_BYTES: usize = 4_096;
const MAX_QUARANTINE_LIST_LIMIT: usize = 1_000;

pub fn build_app(
    state: AgentState,
    server: &ServerConfig,
    ui_override: Option<PathBuf>,
) -> anyhow::Result<ApiRuntime> {
    let (token, generated_token) = match &server.bearer_token {
        Some(token) => (token.clone(), false),
        None => {
            let mut random = [0u8; 32];
            getrandom::fill(&mut random)?;
            (hex::encode(random), true)
        }
    };
    let security = ApiSecurity {
        token: Arc::new(token.clone()),
        allowed_origins: Arc::new(server.allowed_origins.clone()),
    };
    let mut api = Router::new()
        .route("/status", get(status))
        .route("/events", get(events))
        .route("/quarantine", get(quarantine_list))
        .route("/scans", post(scan))
        .route("/quarantine/{id}/restore", post(quarantine_restore))
        .fallback(api_not_found)
        .layer(RequestBodyLimitLayer::new(64 * 1024))
        .layer(middleware::from_fn_with_state(security, authorize))
        .layer(middleware::from_fn(api_response_headers))
        .with_state(state);

    if !server.allowed_origins.is_empty() {
        let origins: Vec<HeaderValue> = server
            .allowed_origins
            .iter()
            .filter_map(|origin| origin.parse().ok())
            .collect();
        api = api.layer(
            CorsLayer::new()
                .allow_origin(origins)
                .allow_methods([Method::GET, Method::POST])
                .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE]),
        );
    }

    let mut app = Router::new().nest("/api", api);
    let ui_dir = ui_override.or_else(|| server.ui_dir.clone());
    if let Some(ui_dir) = ui_dir {
        let index = ui_dir.join("index.html");
        if ui_dir.is_dir() && index.is_file() {
            tracing::info!(path = %ui_dir.display(), "serving SPA and API from one origin");
            app = app
                .fallback_service(ServeDir::new(&ui_dir).not_found_service(ServeFile::new(index)));
        } else {
            tracing::warn!(
                path = %ui_dir.display(),
                "frontend build directory is missing; continuing in API-only mode"
            );
            app = app.fallback(non_api_not_found);
        }
    } else {
        tracing::info!("no UI directory configured; serving API only");
        app = app.fallback(non_api_not_found);
    }

    // `Router::layer` only wraps routes registered before it, so the baseline
    // headers must be applied after the SPA fallback is in place. Otherwise the
    // dashboard itself would be served without a content-security policy.
    let app = app
        .layer(middleware::from_fn(baseline_response_headers))
        .layer(TraceLayer::new_for_http());
    Ok(ApiRuntime {
        router: app,
        bearer_token: token,
        generated_token,
    })
}

pub async fn serve(app: Router, bind: SocketAddr) -> anyhow::Result<()> {
    if !bind.ip().is_loopback() {
        anyhow::bail!("refusing non-loopback API bind {bind}");
    }
    let listener = tokio::net::TcpListener::bind(bind).await?;
    tracing::info!(address = %listener.local_addr()?, "Tshell local API listening");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;
    Ok(())
}

async fn shutdown_signal() {
    if let Err(error) = tokio::signal::ctrl_c().await {
        tracing::error!(%error, "cannot install shutdown signal handler");
    }
}

/// Headers applied to every response, including the SPA. The content-security
/// policy keeps the dashboard from loading or contacting anything off this
/// origin, which also contains the bootstrap token carried in the URL fragment.
async fn baseline_response_headers(request: Request<Body>, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; \
             connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; \
             form-action 'none'",
        ),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    response
}

/// API payloads carry file paths, hashes, and quarantine metadata. They must
/// never be written to a browser or proxy cache.
async fn api_response_headers(request: Request<Body>, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, max-age=0"),
    );
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    response
}

async fn authorize(
    State(security): State<ApiSecurity>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(address)| *address);
    if !peer.is_some_and(|address| address.ip().is_loopback()) {
        return unauthorized("loopback client required");
    }

    // Defense in depth against a browser-initiated request. A same-origin
    // dashboard sends `same-origin` or omits the header entirely.
    if let Some(site) = request
        .headers()
        .get("sec-fetch-site")
        .and_then(|value| value.to_str().ok())
        && !matches!(site, "same-origin" | "none")
    {
        return unauthorized("cross-site request is not allowed");
    }

    let Some(host) = request
        .headers()
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
    else {
        return unauthorized("valid loopback Host header required");
    };
    if !is_loopback_host(host) {
        return unauthorized("valid loopback Host header required");
    }

    if let Some(origin) = request
        .headers()
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
    {
        let same_origin = origin == format!("http://{host}") || origin == format!("https://{host}");
        if !same_origin
            && !security
                .allowed_origins
                .iter()
                .any(|allowed| allowed == origin)
        {
            return unauthorized("cross-origin request is not allowed");
        }
    }

    let provided = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "));
    let valid = provided
        .is_some_and(|provided| security.token.as_bytes().ct_eq(provided.as_bytes()).into());
    if !valid {
        return unauthorized("valid bearer token required");
    }

    next.run(request).await
}

fn unauthorized(message: &str) -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(ErrorBody {
            error: message.to_owned(),
        }),
    )
        .into_response()
}

fn is_loopback_host(host: &str) -> bool {
    host == "localhost"
        || host.starts_with("localhost:")
        || host == "127.0.0.1"
        || host.starts_with("127.0.0.1:")
        || host == "[::1]"
        || host.starts_with("[::1]:")
}

async fn status(State(state): State<AgentState>) -> Json<StatusResponse> {
    let health = &state.watcher_health;
    let watcher_active = health.active.load(Ordering::Relaxed);
    let watcher_degraded = health.degraded.load(Ordering::Relaxed);
    let reconciliation_pending = health.needs_reconciliation();
    Json(StatusResponse {
        service: "tshell-agent",
        version: env!("CARGO_PKG_VERSION"),
        platform: std::env::consts::OS,
        uptime_seconds: state.started.elapsed().as_secs(),
        protection_level: state.protection_level(),
        enforcement_available: crate::ENFORCEMENT_AVAILABLE,
        watcher_active,
        watcher_degraded,
        observation_mode: "periodic_snapshot_diff",
        native_security_api_required: false,
        vendor_verdict_required: false,
        reconciliation_pending,
        reconciliation_running: health.reconcile_running.load(Ordering::Relaxed),
        coverage_losses: health.coverage_losses.load(Ordering::Relaxed),
        reconciliations_completed: health.reconciliations_completed.load(Ordering::Relaxed),
        loaded_signature_rules: state.scanner.rule_count(),
        layers: ProtectionLayers {
            on_demand_static_scanner: true,
            // Observation only counts as a layer when nothing is waiting to be
            // reclassified; otherwise the dashboard would show a green row over
            // a known coverage hole.
            periodic_file_observation: watcher_active && !reconciliation_pending,
            real_time_file_observation: false,
            reversible_quarantine: true,
            // Layers describe what is live in *this* process. `serve` holds no
            // fanotify group, so it blocks nothing even in an `enforce` build;
            // the capability is reported by `enforcement_available` instead.
            pre_execution_blocking: false,
            kernel_sensor: false,
        },
        scope_notice: "Portable MVP: Tshell-owned static analysis, periodic filesystem snapshots, bounded reconciliation, and reversible quarantine. It uses no vendor verdict or native security-event API, cannot guarantee complete malware prevention, and does not block execution.",
    })
}

async fn events(
    State(state): State<AgentState>,
    Query(query): Query<EventQuery>,
) -> Json<Vec<crate::events::EventView>> {
    Json(
        state
            .events
            .snapshot_view(query.limit.unwrap_or(100).min(2_000))
            .await,
    )
}

async fn quarantine_list(
    State(state): State<AgentState>,
    Query(query): Query<QuarantineQuery>,
) -> Result<Json<QuarantineListResponse>, ApiError> {
    let limit = query
        .limit
        .unwrap_or(MAX_QUARANTINE_LIST_LIMIT)
        .clamp(1, MAX_QUARANTINE_LIST_LIMIT);
    let manager = Arc::clone(&state.quarantine);
    let listing = tokio::task::spawn_blocking(move || manager.list_report(limit))
        .await
        .map_err(|error| ApiError::internal(error.to_string()))?
        .map_err(map_quarantine_error)?;
    Ok(Json(QuarantineListResponse {
        entries: listing.entries,
        invalid_entries: listing.invalid_entries,
        truncated: listing.truncated,
    }))
}

/// The API accepts an enumerated operation on an operator-named path. Keeping
/// it absolute and bounded means a request can never be resolved against the
/// agent's working directory or smuggle an interior NUL into a syscall.
fn validate_scan_path(raw: &str) -> Result<&Path, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ApiError::bad_request("path must not be empty"));
    }
    if trimmed.len() > MAX_SCAN_PATH_BYTES {
        return Err(ApiError::bad_request(format!(
            "path must be at most {MAX_SCAN_PATH_BYTES} bytes"
        )));
    }
    if trimmed.contains('\0') {
        return Err(ApiError::bad_request(
            "path must not contain a NUL character",
        ));
    }
    let path = Path::new(trimmed);
    if !path.is_absolute() {
        return Err(ApiError::bad_request(
            "path must be absolute; the API does not resolve paths against the agent working directory",
        ));
    }
    Ok(path)
}

async fn scan(
    State(state): State<AgentState>,
    Json(request): Json<ScanRequest>,
) -> Result<Json<crate::ScanExecution>, ApiError> {
    let path = validate_scan_path(&request.path)?;
    let result = state
        .scan(path, request.quarantine)
        .await
        .map_err(|error| {
            if error.downcast_ref::<ScanBusy>().is_some() {
                ApiError {
                    status: StatusCode::TOO_MANY_REQUESTS,
                    message: error.to_string(),
                }
            } else {
                ApiError::internal(error.to_string())
            }
        })?;
    Ok(Json(result))
}

async fn quarantine_restore(
    State(state): State<AgentState>,
    AxumPath(id): AxumPath<String>,
    Json(_request): Json<RestoreRequest>,
) -> Result<Json<tshell_core::QuarantineEntry>, ApiError> {
    let id = Uuid::parse_str(&id).map_err(|_| ApiError::bad_request("invalid quarantine id"))?;
    let manager = Arc::clone(&state.quarantine);
    let restored = tokio::task::spawn_blocking(move || {
        manager.restore(
            id,
            RestoreOptions {
                // Alternate destinations are a local CLI-only operation. The
                // web API can restore only to the recorded original path.
                destination: None,
                // The web API never overwrites an existing path. A bearer
                // token compromise must not become an arbitrary overwrite.
                overwrite: false,
            },
        )
    })
    .await
    .map_err(|error| ApiError::internal(error.to_string()))?
    .map_err(map_quarantine_error)?;
    state
        .events
        .push(AgentEventKind::Restored {
            entry: restored.clone(),
        })
        .await;
    Ok(Json(restored))
}

fn map_quarantine_error(error: QuarantineError) -> ApiError {
    let status = match error {
        QuarantineError::NotFound(_) => StatusCode::NOT_FOUND,
        QuarantineError::DestinationExists(_) | QuarantineError::NotActive(_) => {
            StatusCode::CONFLICT
        }
        QuarantineError::InvalidId
        | QuarantineError::InvalidDestination(_)
        | QuarantineError::DestinationInsideStore(_)
        | QuarantineError::Symlink(_)
        | QuarantineError::NotRegularFile(_) => StatusCode::UNPROCESSABLE_ENTITY,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    ApiError {
        status,
        message: error.to_string(),
    }
}

async fn api_not_found() -> impl IntoResponse {
    (
        StatusCode::NOT_FOUND,
        Json(ErrorBody {
            error: "API endpoint not found".to_owned(),
        }),
    )
}

async fn non_api_not_found() -> impl IntoResponse {
    (
        StatusCode::NOT_FOUND,
        Json(ErrorBody {
            error: "UI is unavailable; use an /api endpoint".to_owned(),
        }),
    )
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddrV4};

    use axum::http::Request;
    use tempfile::tempdir;
    use tower::ServiceExt;

    use super::*;
    use crate::config::AgentConfig;

    fn request(uri: &str) -> Request<Body> {
        let mut request = Request::builder()
            .uri(uri)
            .header(header::HOST, "127.0.0.1:8765")
            .body(Body::empty())
            .unwrap();
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::LOCALHOST,
                41000,
            ))));
        request
    }

    fn test_state(token: Option<String>) -> (AgentState, ServerConfig) {
        let temp = tempdir().unwrap().keep();
        let mut config = AgentConfig::default();
        config.paths.quarantine_dir = temp.join("quarantine");
        config.paths.rules_file = temp.join("missing-rules.json");
        config.server.ui_dir = None;
        config.server.bearer_token = token;
        let state = AgentState::from_config(&config).unwrap();
        (state, config.server)
    }

    #[tokio::test]
    async fn status_is_honest_and_loopback_only() {
        let (state, server) = test_state(None);
        let runtime = build_app(state, &server, None).unwrap();
        assert!(runtime.generated_token);
        let app = runtime.router;
        let mut status = request("/api/status");
        status.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {}", runtime.bearer_token).parse().unwrap(),
        );
        let response = app.clone().oneshot(status).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let mut external = request("/api/status");
        external.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {}", runtime.bearer_token).parse().unwrap(),
        );
        external.extensions_mut().insert(ConnectInfo(
            "192.0.2.10:41000".parse::<SocketAddr>().unwrap(),
        ));
        let response = app.oneshot(external).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn bearer_and_origin_are_enforced() {
        let token = "a-secure-test-token-with-at-least-32-bytes".to_owned();
        let (state, server) = test_state(Some(token.clone()));
        let runtime = build_app(state, &server, None).unwrap();
        assert!(!runtime.generated_token);
        let app = runtime.router;
        let response = app.clone().oneshot(request("/api/status")).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let mut authenticated = request("/api/status");
        authenticated.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        let response = app.clone().oneshot(authenticated).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let mut evil_origin = request("/api/status");
        evil_origin
            .headers_mut()
            .insert(header::ORIGIN, "https://evil.example".parse().unwrap());
        evil_origin.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        let response = app.oneshot(evil_origin).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn rejects_a_browser_marked_cross_site_request() {
        let token = "a-secure-test-token-with-at-least-32-bytes".to_owned();
        let (state, server) = test_state(Some(token.clone()));
        let app = build_app(state, &server, None).unwrap().router;

        let mut cross_site = request("/api/status");
        cross_site.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        cross_site
            .headers_mut()
            .insert("sec-fetch-site", "cross-site".parse().unwrap());
        let response = app.clone().oneshot(cross_site).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let mut same_origin = request("/api/status");
        same_origin.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        same_origin
            .headers_mut()
            .insert("sec-fetch-site", "same-origin".parse().unwrap());
        let response = app.oneshot(same_origin).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn responses_carry_cache_and_content_policy_headers() {
        let token = "a-secure-test-token-with-at-least-32-bytes".to_owned();
        let (state, server) = test_state(Some(token.clone()));
        let app = build_app(state, &server, None).unwrap().router;

        let mut authenticated = request("/api/status");
        authenticated.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        let response = app.oneshot(authenticated).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let headers = response.headers();
        assert_eq!(
            headers.get(header::CACHE_CONTROL).unwrap(),
            "no-store, max-age=0"
        );
        assert_eq!(
            headers.get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
            "nosniff"
        );
        assert_eq!(headers.get(header::REFERRER_POLICY).unwrap(), "no-referrer");
        assert!(
            headers
                .get(header::CONTENT_SECURITY_POLICY)
                .unwrap()
                .to_str()
                .unwrap()
                .contains("frame-ancestors 'none'")
        );
    }

    #[tokio::test]
    async fn the_dashboard_itself_is_served_with_a_content_security_policy() {
        let ui = tempdir().unwrap();
        std::fs::write(ui.path().join("index.html"), "<p>dashboard</p>").unwrap();
        let (state, server) = test_state(Some(
            "a-secure-test-token-with-at-least-32-bytes".to_owned(),
        ));
        let app = build_app(state, &server, Some(ui.path().to_path_buf()))
            .unwrap()
            .router;

        // The SPA is unauthenticated static content, but it is the page that
        // holds the bootstrap token, so it must carry the policy headers too.
        let response = app.oneshot(request("/index.html")).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(
            response
                .headers()
                .get(header::CONTENT_SECURITY_POLICY)
                .is_some_and(|value| value.to_str().unwrap().contains("default-src 'self'"))
        );
    }

    #[test]
    fn scan_paths_must_be_absolute_and_bounded() {
        assert!(validate_scan_path("   ").is_err());
        assert!(validate_scan_path("relative/path").is_err());
        assert!(validate_scan_path(&"a".repeat(MAX_SCAN_PATH_BYTES + 1)).is_err());
        assert!(validate_scan_path("/tmp/with\0nul").is_err());
        #[cfg(windows)]
        assert!(validate_scan_path("C:\\Windows\\Temp").is_ok());
        #[cfg(not(windows))]
        assert!(validate_scan_path("/tmp/sample").is_ok());
    }

    #[tokio::test]
    async fn status_stays_degraded_while_a_reconciliation_is_pending() {
        let token = "a-secure-test-token-with-at-least-32-bytes".to_owned();
        let (state, server) = test_state(Some(token.clone()));
        // Simulate a healthy sensor that has just lost events.
        state.watcher_health.active.store(true, Ordering::Relaxed);
        state
            .watcher_health
            .degraded
            .store(false, Ordering::Relaxed);
        assert_eq!(state.protection_level(), "audit_only");
        state.watcher_health.record_loss();
        assert_eq!(state.protection_level(), "degraded");

        let app = build_app(state, &server, None).unwrap().router;
        let mut authenticated = request("/api/status");
        authenticated.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        let response = app.oneshot(authenticated).await.unwrap();
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        let status: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(status["protection_level"], "degraded");
        assert_eq!(status["reconciliation_pending"], true);
        assert_eq!(status["layers"]["real_time_file_observation"], false);
    }
}
