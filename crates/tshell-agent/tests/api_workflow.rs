use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{Request, StatusCode, header},
};
use http_body_util::BodyExt;
use tempfile::tempdir;
use tower::ServiceExt;
use tshell_agent::{AgentState, api::build_app, config::AgentConfig};
use tshell_core::EICAR_TEST_FILE;

fn api_request(method: &str, uri: &str, token: &str, body: Body) -> Request<Body> {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, "127.0.0.1:8765")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(body)
        .unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            42000,
        ))));
    request
}

#[tokio::test]
async fn authenticated_api_reports_degraded_and_scans_eicar() {
    let temp = tempdir().unwrap();
    let sample = temp.path().join("eicar.com");
    std::fs::write(&sample, EICAR_TEST_FILE).unwrap();

    let mut config = AgentConfig::default();
    config.paths.quarantine_dir = temp.path().join("quarantine");
    config.paths.rules_file = temp.path().join("missing-rules.json");
    config.server.ui_dir = None;
    let state = AgentState::from_config(&config).unwrap();
    let runtime = build_app(state, &config.server, None).unwrap();
    let app = runtime.router;

    let response = app
        .clone()
        .oneshot(api_request(
            "GET",
            "/api/status",
            &runtime.bearer_token,
            Body::empty(),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let status: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(status["protection_level"], "degraded");
    // The capability must track the build rather than a hardcoded answer, or a
    // build that genuinely can enforce would still report that it cannot. The
    // rule is restated here instead of importing the constant, so that changing
    // the constant alone cannot make this assertion agree with itself.
    assert_eq!(
        status["enforcement_available"],
        cfg!(all(target_os = "linux", feature = "enforce"))
    );
    assert_eq!(status["observation_mode"], "periodic_snapshot_diff");
    assert_eq!(status["native_security_api_required"], false);
    assert_eq!(status["vendor_verdict_required"], false);
    assert_eq!(status["layers"]["periodic_file_observation"], false);
    // `serve` never holds a fanotify group, so the live layer stays false even
    // when the capability above is true.
    assert_eq!(status["layers"]["pre_execution_blocking"], false);
    assert_eq!(status["layers"]["kernel_sensor"], false);
    assert_eq!(status["reconciliation_pending"], false);

    let request_body = serde_json::json!({
        "path": sample.to_string_lossy(),
        "quarantine": true
    });
    let response = app
        .clone()
        .oneshot(api_request(
            "POST",
            "/api/scans",
            &runtime.bearer_token,
            Body::from(request_body.to_string()),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let scan: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(scan["status"], "completed");
    assert_eq!(scan["scanned_files"], 1);
    assert_eq!(scan["detections"], 1);
    assert_eq!(scan["quarantined"].as_array().unwrap().len(), 1);
    assert!(!sample.exists());

    let response = app
        .oneshot(api_request(
            "GET",
            "/api/quarantine",
            &runtime.bearer_token,
            Body::empty(),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let listing: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(listing["entries"].as_array().unwrap().len(), 1);
    assert_eq!(listing["invalid_entries"], 0);
    assert_eq!(listing["truncated"], false);
}

#[tokio::test]
async fn scan_rejects_a_relative_path_instead_of_resolving_it_locally() {
    let temp = tempdir().unwrap();
    let mut config = AgentConfig::default();
    config.paths.quarantine_dir = temp.path().join("quarantine");
    config.paths.rules_file = temp.path().join("missing-rules.json");
    config.server.ui_dir = None;
    let state = AgentState::from_config(&config).unwrap();
    let runtime = build_app(state, &config.server, None).unwrap();

    let response = runtime
        .router
        .oneshot(api_request(
            "POST",
            "/api/scans",
            &runtime.bearer_token,
            Body::from(serde_json::json!({ "path": "../etc" }).to_string()),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}
