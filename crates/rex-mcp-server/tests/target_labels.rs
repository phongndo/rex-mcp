//! Tools accept a session, block or window by label, window position or ID suffix. rex-mcp
//! resolves it to a full ID before any permission check, and a grant limited to some sessions
//! can only resolve labels of sessions it may use.

use std::sync::{Arc, Mutex};

use futures_util::{SinkExt, StreamExt};
use rex_client::{AmbientContext, CONTROL_SUBPROTOCOL, RexConfig, RexRuntimePool};
use rex_mcp_server::{ErrorCode, RexDispatcher, WebhookBroker, build_catalog};
use rex_policy::{AuditLogger, OwnershipRegistry, PolicyEngine, Preset, Principal};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_tungstenite::accept_hdr_async;
use tokio_tungstenite::tungstenite::{Message, handshake::server::Response};

type Log = Arc<Mutex<Vec<Value>>>;

fn session(id: &str, label: &str) -> Value {
    json!({ "kind": "session", "session_id": id, "label": label })
}

/// What the fake Rex's `target.resolve` answers for each query.
fn resolve(kind: &str, query: &str, scope: &Value) -> Value {
    let found = |target: Value| json!({ "query": query, "status": "resolved", "target": target });
    match (kind, query) {
        ("session", "build") => found(session("session:mine", "build")),
        ("session", "private") => found(session("session:other", "private")),
        ("session", "twin") => json!({ "query": query, "status": "ambiguous", "candidates": [
            session("session:other", "twin"), session("session:mine", "twin"),
        ]}),
        ("session", "pair") => json!({ "query": query, "status": "ambiguous", "candidates": [
            session("session:mine", "pair"), session("session:mine2", "pair"),
        ]}),
        ("block", "tests") => {
            assert_eq!(
                scope["session"], "session:mine",
                "blocks resolve in the call's session"
            );
            found(json!({
                "kind": "block", "session_id": "session:mine", "window_id": "window:w",
                "block_id": "block:tests", "label": "tests", "where": "window 1",
            }))
        }
        ("window", "2") => found(json!({
            "kind": "window", "session_id": "session:mine", "window_id": "window:two",
        })),
        _ => json!({ "query": query, "status": "not_found" }),
    }
}

async fn fake_rex() -> (RexConfig, Log) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config =
        RexConfig::with_address(&format!("ws://{}", listener.local_addr().unwrap())).unwrap();
    let log: Log = Arc::default();
    let served = log.clone();
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            tokio::spawn(serve(socket, served.clone()));
        }
    });
    (config, log)
}

#[allow(
    clippy::result_large_err,
    reason = "tungstenite fixes the callback error type"
)]
async fn serve(socket: tokio::net::TcpStream, log: Log) {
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
    while let Some(Ok(Message::Text(text))) = ws.next().await {
        let req: Value = serde_json::from_str(&text).unwrap();
        log.lock().unwrap().push(req.clone());
        let p = &req["payload"];
        let payload = match req["method"].as_str().unwrap() {
            "target.resolve" => {
                let kind = p["kinds"][0].as_str().unwrap();
                let query = p["queries"][0].as_str().unwrap();
                json!({ "results": [resolve(kind, query, &p["scope"])] })
            }
            "session.attach" | "session.view" | "session.focus_window" => json!({}),
            "block.method" => json!({ "title": "ok" }),
            other => panic!("unexpected Rex method {other}"),
        };
        ws.send(Message::text(
            json!({"type":"response","id":req["id"],"payload":payload}).to_string(),
        ))
        .await
        .unwrap();
    }
}

fn dispatcher(config: RexConfig, preset: Preset, approvals: bool) -> RexDispatcher {
    let mut principal = Principal::local_stdio(preset);
    principal.id = "grant:labels".into();
    principal.policy.approvals = approvals;
    let ownership = OwnershipRegistry::new();
    ownership.record_session(&principal.id, "local", "session:mine");
    let disp = RexDispatcher::new(
        Arc::new(RexRuntimePool::new(config)),
        Arc::new(build_catalog()),
        PolicyEngine::new(ownership, AuditLogger::noop()),
        principal,
        AmbientContext::default(),
        WebhookBroker::default(),
    );
    if approvals {
        disp.with_approvals(Some(rex_auth::AuthStore::in_memory()))
    } else {
        disp
    }
}

/// The payloads of every `method` request the fake Rex received.
fn sent(log: &Log, method: &str) -> Vec<Value> {
    log.lock()
        .unwrap()
        .iter()
        .filter(|r| r["method"] == method)
        .map(|r| r["payload"].clone())
        .collect()
}

#[tokio::test]
async fn labels_resolve_to_full_ids_before_the_call() {
    let (config, log) = fake_rex().await;
    let disp = dispatcher(config, Preset::Full, false);
    disp.dispatch("sessions_view", json!({ "sessionId": "build" }))
        .await
        .unwrap();
    assert_eq!(sent(&log, "session.view")[0]["session_id"], "session:mine");

    disp.dispatch(
        "terminals_title",
        json!({ "sessionId": "build", "blockId": "tests" }),
    )
    .await
    .unwrap();
    let call = &sent(&log, "block.method")[0];
    assert_eq!(
        (&call["session_id"], &call["block_id"]),
        (&json!("session:mine"), &json!("block:tests"))
    );

    disp.dispatch(
        "windows_focus",
        json!({ "sessionId": "build", "windowId": "2" }),
    )
    .await
    .unwrap();
    assert_eq!(
        sent(&log, "session.focus_window")[0]["window_id"],
        "window:two"
    );

    // Full IDs are used as given, without a lookup.
    let lookups = sent(&log, "target.resolve").len();
    disp.dispatch("sessions_view", json!({ "sessionId": "session:mine" }))
        .await
        .unwrap();
    assert_eq!(sent(&log, "target.resolve").len(), lookups);
}

#[tokio::test]
async fn unknown_and_ambiguous_labels_fail_with_clear_codes() {
    let (config, _) = fake_rex().await;
    let disp = dispatcher(config, Preset::Full, false);
    let missing = disp
        .dispatch("sessions_view", json!({ "sessionId": "nowhere" }))
        .await
        .unwrap_err();
    assert!(missing.is(ErrorCode::RexSessionNotFound), "{missing}");
    let ambiguous = disp
        .dispatch("sessions_view", json!({ "sessionId": "pair" }))
        .await
        .unwrap_err();
    assert!(ambiguous.is(ErrorCode::RexInvalidInput), "{ambiguous}");
    assert!(
        ambiguous.message.contains("session:mine2"),
        "lists the candidates: {ambiguous}"
    );
    let no_block = disp
        .dispatch(
            "terminals_title",
            json!({ "sessionId": "build", "blockId": "nope" }),
        )
        .await
        .unwrap_err();
    assert!(no_block.is(ErrorCode::RexNotFound), "{no_block}");
}

#[tokio::test]
async fn confined_grants_only_resolve_sessions_they_may_use() {
    let (config, log) = fake_rex().await;
    let disp = dispatcher(config.clone(), Preset::Sandboxed, false);
    disp.dispatch("sessions_view", json!({ "sessionId": "build" }))
        .await
        .unwrap();

    // Another session's label reads exactly like a label that matches nothing, so a sandboxed
    // agent can't learn which labels exist.
    let private = disp
        .dispatch("sessions_view", json!({ "sessionId": "private" }))
        .await
        .unwrap_err();
    let nowhere = disp
        .dispatch("sessions_view", json!({ "sessionId": "nowhere" }))
        .await
        .unwrap_err();
    assert!(private.is(ErrorCode::RexSessionNotFound), "{private}");
    assert_eq!(
        private.message.replace("private", "X"),
        nowhere.message.replace("nowhere", "X")
    );

    // An ambiguous label with one usable candidate means that one, and names no other.
    disp.dispatch("sessions_view", json!({ "sessionId": "twin" }))
        .await
        .unwrap();
    assert!(
        sent(&log, "session.view")
            .iter()
            .all(|p| p["session_id"] == "session:mine")
    );

    // With approvals, another session's label still reads as not found: it never becomes an
    // approval request, whose record would hold the other session's ID.
    let asking = dispatcher(config, Preset::Sandboxed, true);
    let err = asking
        .dispatch("sessions_view", json!({ "sessionId": "private" }))
        .await
        .unwrap_err();
    assert!(err.is(ErrorCode::RexSessionNotFound), "{err}");
}

#[tokio::test]
async fn confined_grants_never_look_inside_sessions_they_may_not_use() {
    let (config, log) = fake_rex().await;
    let disp = dispatcher(config, Preset::Sandboxed, false);
    for args in [
        json!({ "sessionId": "session:other", "blockId": "tests" }),
        json!({ "sessionId": "session:other", "blockId": "ambiguous-name" }),
    ] {
        let err = disp.dispatch("terminals_title", args).await.unwrap_err();
        assert!(err.is(ErrorCode::PolicyDenied), "{err}");
    }
    let err = disp
        .dispatch(
            "windows_focus",
            json!({ "sessionId": "session:other", "windowId": "1" }),
        )
        .await
        .unwrap_err();
    assert!(err.is(ErrorCode::PolicyDenied), "{err}");
    assert!(
        sent(&log, "target.resolve").is_empty(),
        "no lookup ran in a session the grant may not use"
    );
}

#[tokio::test]
async fn names_in_a_session_the_grant_may_not_use_never_become_approval_requests() {
    let (config, _) = fake_rex().await;
    let asking = dispatcher(config, Preset::Sandboxed, true);
    let err = asking
        .dispatch(
            "terminals_title",
            json!({ "sessionId": "session:other", "blockId": "tests" }),
        )
        .await
        .unwrap_err();
    assert!(err.is(ErrorCode::PolicyDenied), "{err}");
    assert!(err.message.contains("full"), "asks for full IDs: {err}");
    // With full IDs the same call can ask for approval.
    let err = asking
        .dispatch(
            "terminals_title",
            json!({ "sessionId": "session:other", "blockId": "block:tests" }),
        )
        .await
        .unwrap_err();
    assert!(err.is(ErrorCode::ApprovalRequired), "{err}");
}
