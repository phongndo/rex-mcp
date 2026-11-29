use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt as _;
use rex_auth::{AuthStore, OAuthConfig};
use rex_client::{AmbientContext, RexConfig, RexRuntimePool};
use rex_mcp_server::{ExposureMode, RexMcpHandler, build_http_app};
use rex_policy::{AuditLogger, GrantPolicy, OwnershipRegistry, PolicyEngine, Preset, Principal};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt as _;

fn parse_mcp_response_body(raw: &[u8]) -> Value {
    let text = String::from_utf8_lossy(raw);
    if let Ok(v) = serde_json::from_str::<Value>(text.trim()) {
        return v;
    }
    // Streamable HTTP may wrap responses as SSE `data: {...}` frames.
    for line in text.lines() {
        if let Some(payload) = line.strip_prefix("data:").map(str::trim)
            && !payload.is_empty()
            && let Ok(v) = serde_json::from_str::<Value>(payload)
        {
            return v;
        }
    }
    panic!("could not parse JSON or SSE MCP response: {text}");
}

async fn mcp_post(
    app: axum::Router,
    token: Option<&str>,
    session_id: Option<&str>,
    body: Value,
) -> axum::response::Response {
    let mut req = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header(header::HOST, "box.tailnet.ts.net")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream");
    if let Some(t) = token {
        req = req.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    if let Some(sid) = session_id {
        req = req
            .header("mcp-session-id", sid)
            .header("mcp-protocol-version", "2025-11-25");
    }
    app.oneshot(
        req.body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap(),
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn streamable_http_enforces_bearer_auth_and_per_principal_tool_scoping() {
    let dir = tempfile::tempdir().unwrap();
    let store = AuthStore::open(dir.path().join("auth.json")).unwrap();
    let oauth_cfg = OAuthConfig::from_public_base("https://box.tailnet.ts.net");

    let readonly_token = store
        .create_bearer_token(
            "dots-readonly".to_owned(),
            GrantPolicy::from_preset(Preset::ReadOnly),
            Some(oauth_cfg.resource_url.clone()),
            Some(Duration::from_secs(3600)),
        )
        .unwrap();
    let full_token = store
        .create_bearer_token(
            "grok-full".to_owned(),
            GrantPolicy::from_preset(Preset::Full),
            Some(oauth_cfg.resource_url.clone()),
            Some(Duration::from_secs(3600)),
        )
        .unwrap();

    let rex_cfg = RexConfig::with_address("127.0.0.1:1").unwrap();
    let pool = Arc::new(RexRuntimePool::new(rex_cfg));
    let policy = PolicyEngine::new(OwnershipRegistry::new(), AuditLogger::noop());
    let handler = RexMcpHandler::new(
        ExposureMode::Tools,
        pool,
        policy,
        Principal {
            id: "remote:readonly".to_owned(),
            label: "default".to_owned(),
            policy: GrantPolicy::from_preset(Preset::ReadOnly),
        },
        AmbientContext::default(),
    );

    let ct = CancellationToken::new();
    let app = build_http_app(oauth_cfg.clone(), store, handler, ct.clone());

    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": { "name": "test-harness", "version": "0.1.0" }
        }
    });

    // 1. Missing token -> 401 + RFC 9728 WWW-Authenticate header
    let unauth = mcp_post(app.clone(), None, None, init_req.clone()).await;
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
    let www = unauth
        .headers()
        .get(header::WWW_AUTHENTICATE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(www.contains("https://box.tailnet.ts.net/.well-known/oauth-protected-resource"));

    // 2. Invalid token -> 401
    let bad = mcp_post(app.clone(), Some("rex_live_bogus"), None, init_req.clone()).await;
    assert_eq!(bad.status(), StatusCode::UNAUTHORIZED);

    // 3. ReadOnly token initializes and sees ONLY read-scoped tools (no writeLine / pasteFiles / destroy)
    let init_ro = mcp_post(
        app.clone(),
        Some(&readonly_token.token),
        None,
        init_req.clone(),
    )
    .await;
    let init_status = init_ro.status();
    let ro_sid = init_ro
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let init_body = init_ro.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        init_status,
        StatusCode::OK,
        "init_ro failed: {}",
        String::from_utf8_lossy(&init_body)
    );
    let ro_sid = ro_sid.expect("missing mcp-session-id");

    let _ = mcp_post(
        app.clone(),
        Some(&readonly_token.token),
        Some(&ro_sid),
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
    )
    .await;

    let list_ro = mcp_post(
        app.clone(),
        Some(&readonly_token.token),
        Some(&ro_sid),
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
    )
    .await;
    assert_eq!(list_ro.status(), StatusCode::OK);
    let ro_bytes = list_ro.into_body().collect().await.unwrap().to_bytes();
    let ro_json = parse_mcp_response_body(&ro_bytes);
    let ro_tools = ro_json["result"]["tools"].as_array().unwrap();
    let ro_names: Vec<&str> = ro_tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert!(ro_names.contains(&"rex_search"));
    assert!(ro_names.contains(&"rex_terminals_readTail"));
    assert!(ro_names.contains(&"rex_webhooks_subscribe"));
    assert!(!ro_names.contains(&"rex_terminals_writeLine"));
    assert!(!ro_names.contains(&"rex_terminals_pasteFiles"));
    assert!(!ro_names.contains(&"rex_sessions_destroy"));
    for (name, read_only, open_world, destructive) in [
        ("rex_webhooks_list", true, false, false),
        ("rex_webhooks_subscribe", false, true, false),
        ("rex_webhooks_unsubscribe", false, false, true),
    ] {
        let tool = ro_tools.iter().find(|t| t["name"] == name).unwrap();
        assert_eq!(tool["annotations"]["readOnlyHint"], read_only, "{name}");
        assert_eq!(tool["annotations"]["openWorldHint"], open_world, "{name}");
        assert_eq!(
            tool["annotations"]["destructiveHint"], destructive,
            "{name}"
        );
    }

    // 4. Full token sees write, file-transfer, and admin tools on the exact same server instance
    let init_full = mcp_post(app.clone(), Some(&full_token.token), None, init_req).await;
    assert_eq!(init_full.status(), StatusCode::OK);
    let full_sid = init_full
        .headers()
        .get("mcp-session-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let _ = mcp_post(
        app.clone(),
        Some(&full_token.token),
        Some(&full_sid),
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
    )
    .await;
    let list_full = mcp_post(
        app.clone(),
        Some(&full_token.token),
        Some(&full_sid),
        json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {} }),
    )
    .await;
    assert_eq!(list_full.status(), StatusCode::OK);
    let full_bytes = list_full.into_body().collect().await.unwrap().to_bytes();
    let full_json = parse_mcp_response_body(&full_bytes);
    let full_names: Vec<&str> = full_json["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(full_names.contains(&"rex_terminals_writeLine"));
    assert!(full_names.contains(&"rex_terminals_readFile"));
    assert!(full_names.contains(&"rex_terminals_pasteFiles"));
    assert!(full_names.contains(&"rex_webhooks_subscribe"));
    assert!(full_names.contains(&"rex_sessions_destroy"));

    let response = mcp_post(app.clone(), Some(&full_token.token), Some(&full_sid),
        json!({"jsonrpc":"2.0", "id":4, "method":"tools/call","params":{"name":"rex_execute","arguments":{"code":"return 42"}}})).await;
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(parse_mcp_response_body(&bytes)["result"]["isError"], true);
    ct.cancel();
}
