use std::sync::Arc;

use futures_util::{SinkExt, StreamExt};
use rex_client::{AmbientContext, CONTROL_SUBPROTOCOL, RexConfig, RexRuntimePool};
use rex_mcp_server::{RexDispatcher, WebhookBroker, build_catalog};
use rex_policy::{
    AuditLogger, GrantPolicy, OwnershipRegistry, PolicyEngine, Preset, Principal, SessionRule,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_tungstenite::accept_hdr_async;
use tokio_tungstenite::tungstenite::{Message, handshake::server::Response};

#[tokio::test]
#[allow(
    clippy::result_large_err,
    reason = "tungstenite fixes the callback error type"
)]
async fn ordinary_tool_uses_the_current_session_label_and_enforces_ownership() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config =
        RexConfig::with_address(&format!("ws://{}", listener.local_addr().unwrap())).unwrap();
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let mut ws = accept_hdr_async(socket, |_: &_, mut response: Response| {
            response.headers_mut().insert(
                "sec-websocket-protocol",
                CONTROL_SUBPROTOCOL.parse().unwrap(),
            );
            Ok(response)
        })
        .await
        .unwrap();
        ws.next().await.unwrap().unwrap();
        ws.send(Message::text(
            json!({"type":"welcome","protocol":CONTROL_SUBPROTOCOL,"api_revision":18}).to_string(),
        ))
        .await
        .unwrap();
        let mut views = 0;
        while let Some(Ok(Message::Text(text))) = ws.next().await {
            let req: Value = serde_json::from_str(&text).unwrap();
            let result = match req["method"].as_str().unwrap() {
                "session.list" => json!({"sessions":[
                    {"session_id":"session:mine","label":"work-build"},
                    {"session_id":"session:mine-personal","label":"personal"},
                    {"session_id":"session:other","label":"work-test"}]}),
                "target.resolve" => {
                    json!({"results":[{"query":"test","status":"ambiguous","candidates":[
                        {"session_id":"session:other","label":"private"}, {"session_id":"session:mine","label":"visible"}
                    ]}]})
                }
                "session.attach" => json!({}),
                "session.view" => {
                    assert_eq!(req["payload"]["session_id"], "session:mine");
                    views += 1;
                    json!({"label":"work-build"})
                }
                name => panic!("unexpected method {name}"),
            };
            ws.send(Message::text(
                json!({"type":"response","id":req["id"],"payload":result}).to_string(),
            ))
            .await
            .unwrap();
        }
        views
    });
    let mut principal = Principal {
        id: "grant:test".into(),
        label: "bot".into(),
        policy: GrantPolicy {
            sessions: SessionRule::OwnedWithPrefixes {
                prefixes: vec!["work-".into()],
            },
            ..GrantPolicy::from_preset(Preset::Sandboxed)
        },
    };
    principal
        .policy
        .scopes
        .insert(rex_policy::Scope::RexServerAdmin);
    let ownership = OwnershipRegistry::new();
    ownership.record_session(&principal.id, "local", "session:mine");
    ownership.record_session(&principal.id, "local", "session:mine-personal");
    let disp = RexDispatcher::new(
        Arc::new(RexRuntimePool::new(config)),
        Arc::new(build_catalog()),
        PolicyEngine::new(ownership, AuditLogger::noop()),
        principal,
        AmbientContext::default(),
        WebhookBroker::default(),
    );
    let ok = disp
        .dispatch("sessions_view", json!({"sessionId":"session:mine"}))
        .await
        .unwrap();
    assert_eq!(ok["label"], "work-build");
    for args in [
        json!({"sessionId":"session:mine-personal","label":"work-build"}),
        json!({"sessionId":"session:other","label":"work-build"}),
        json!({"sessionId":"session:absent","label":"work-build"}),
    ] {
        assert!(
            disp.dispatch("sessions_view", args)
                .await
                .unwrap_err()
                .is(rex_mcp_server::ErrorCode::PolicyDenied)
        );
    }
    // Disagreeing aliases are rejected before any check, so neither spelling can smuggle a target.
    let ambiguous = disp
        .dispatch(
            "sessions_view",
            json!({"sessionId":"session:mine","session_id":"session:mine-personal"}),
        )
        .await
        .unwrap_err();
    assert!(
        ambiguous.is(rex_mcp_server::ErrorCode::RexInvalidInput),
        "{ambiguous}"
    );
    assert!(
        disp.dispatch(
            "api_call",
            json!({"method":"session.view","sessionId":"session:mine",
        "payload":{"sessionId":"session:mine","session_id":"session:mine-personal"}})
        )
        .await
        .unwrap_err()
        .is(rex_mcp_server::ErrorCode::PolicyDenied)
    );
    let listed = disp.dispatch("sessions_list", json!({})).await.unwrap();
    assert_eq!(
        listed["sessions"],
        // Each ID also has a camelCase copy, for the next call to take as is.
        json!([{"session_id":"session:mine","sessionId":"session:mine","label":"work-build"}])
    );
    let resolved = disp
        .dispatch(
            "targets_resolve",
            json!({"queries":["test"],"kinds":["block"]}),
        )
        .await
        .unwrap();
    assert_eq!(resolved["results"][0]["target"]["label"], "visible");
    for (name, args) in [
        ("events_waitFor", json!({"timeoutMs":10})),
        ("sessions_view", json!({})),
        ("sessions_create", json!({"label":"outside"})),
        (
            "sessions_setLabel",
            json!({"sessionId":"session:mine","label":"outside"}),
        ),
        ("api_call", json!({"method":"session.list"})),
    ] {
        assert!(disp.dispatch(name, args).await.is_err(), "{name}");
    }
    let store = rex_auth::AuthStore::in_memory();
    let token = store
        .create_bearer_token("test", disp.principal().policy.clone(), None, None)
        .unwrap();
    let credential = store.verify_credential(&token.token, None).unwrap();
    let disp = disp.with_credential(Some(credential));
    store.revoke_token(&token.id).unwrap();
    assert!(
        disp.dispatch("sessions_list", json!({}))
            .await
            .unwrap_err()
            .is(rex_mcp_server::ErrorCode::PolicyDenied)
    );
    drop(disp);
    assert_eq!(server.await.unwrap(), 1);
}
