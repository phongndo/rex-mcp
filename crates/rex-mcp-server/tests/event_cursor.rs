//! `events_waitFor` keeps its place with a cursor: events that arrive between two waits are
//! still delivered, in order, once each.

use std::sync::Arc;

use futures_util::{SinkExt, StreamExt};
use rex_client::{AmbientContext, CONTROL_SUBPROTOCOL, RexConfig, RexRuntimePool};
use rex_mcp_server::{RexDispatcher, WebhookBroker, build_catalog};
use rex_policy::{AuditLogger, OwnershipRegistry, PolicyEngine, Preset, Principal};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_tungstenite::accept_hdr_async;
use tokio_tungstenite::tungstenite::{Message, handshake::server::Response};

const SESSION: &str = "session:events";

fn exit_event(seq: u64, code: i64) -> String {
    json!({"type":"event","seq":seq,"payload":{"type":"session_event","payload":{
        "session_id": SESSION,
        "event": {"type":"block_event","payload":{
            "name":"child_exited","block_id":"block:b","payload":{"exit_code":code}
        }}
    }}})
    .to_string()
}

/// A fake Rex that answers the attach and then reports three exits at once.
#[allow(
    clippy::result_large_err,
    reason = "tungstenite fixes the callback error type"
)]
async fn fake_rex() -> RexConfig {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config =
        RexConfig::with_address(&format!("ws://{}", listener.local_addr().unwrap())).unwrap();
    tokio::spawn(async move {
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
        while let Some(Ok(Message::Text(text))) = ws.next().await {
            let req: Value = serde_json::from_str(&text).unwrap();
            assert_eq!(req["method"], "session.attach");
            ws.send(Message::text(
                json!({"type":"response","id":req["id"],"payload":{}}).to_string(),
            ))
            .await
            .unwrap();
            for (seq, code) in [(1, 1), (2, 2), (3, 3)] {
                ws.send(Message::text(exit_event(seq, code))).await.unwrap();
            }
        }
    });
    config
}

#[tokio::test]
async fn a_cursor_returns_every_event_after_it_once() {
    let disp = RexDispatcher::new(
        Arc::new(RexRuntimePool::new(fake_rex().await)),
        Arc::new(build_catalog()),
        PolicyEngine::new(OwnershipRegistry::new(), AuditLogger::noop()),
        Principal::local_stdio(Preset::Full),
        AmbientContext::default(),
        WebhookBroker::default(),
    );
    let wait = |after: Option<&str>| {
        let mut args = json!({ "sessionId": SESSION, "type": "child_exited", "timeoutMs": 2000 });
        if let Some(after) = after {
            args["after"] = json!(after);
        }
        disp.dispatch("events_waitFor", args)
    };
    // All three exits arrive together, while the first wait is answering.
    let first = wait(None).await.unwrap();
    let code = |r: &Value| {
        r.pointer("/event/payload/payload/event/payload/payload/exit_code")
            .cloned()
    };
    assert_eq!(code(&first), Some(json!(1)), "{first}");
    assert_eq!(first["gap"], false);
    let second = wait(first["cursor"].as_str()).await.unwrap();
    assert_eq!(
        code(&second),
        Some(json!(2)),
        "found although it arrived before this wait"
    );
    let third = wait(second["cursor"].as_str()).await.unwrap();
    assert_eq!(code(&third), Some(json!(3)));

    // Nothing more: the wait times out and keeps the place.
    let mut args = json!({ "sessionId": SESSION, "type": "child_exited", "timeoutMs": 50 });
    args["after"] = third["cursor"].clone();
    let idle = disp.dispatch("events_waitFor", args).await.unwrap();
    assert_eq!(idle["timedOut"], true);
    assert_eq!(idle["cursor"], third["cursor"]);

    // A cursor from another rex-mcp process starts from the oldest kept event, with a gap.
    let stale = wait(Some("0badc0de:7")).await.unwrap();
    assert_eq!(code(&stale), Some(json!(1)));
    assert_eq!(stale["gap"], true);
}
