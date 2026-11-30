//! Reading the end of a long terminal output pages through Rex's `blob_read`, whose pages hold
//! their text in `data` and may be shorter than asked.

use std::sync::Arc;

use futures_util::{SinkExt, StreamExt};
use rex_client::{AmbientContext, CONTROL_SUBPROTOCOL, RexConfig, RexRuntimePool};
use rex_mcp_server::{RexDispatcher, WebhookBroker, build_catalog};
use rex_policy::{AuditLogger, OwnershipRegistry, PolicyEngine, Preset, Principal};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_tungstenite::accept_hdr_async;
use tokio_tungstenite::tungstenite::{Message, handshake::server::Response};

/// The whole output: 2000 numbered lines.
fn output() -> String {
    (1..=2000).map(|n| format!("line {n}\n")).collect()
}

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
        let text = output();
        while let Some(Ok(Message::Text(frame))) = ws.next().await {
            let req: Value = serde_json::from_str(&frame).unwrap();
            let args = &req["payload"]["args"];
            let payload = match req["payload"]["method"].as_str() {
                Some("format") => {
                    let first = &text[..100];
                    json!({ "content": first, "id": 9, "total": text.len(), "eof": false })
                }
                // Pages of at most 64 bytes, however many were asked for.
                Some("blob_read") => {
                    let offset = args["offset"].as_u64().unwrap() as usize;
                    let end = (offset + 64).min(text.len());
                    json!({ "id": 9, "data": &text[offset..end], "total": text.len(), "eof": end == text.len() })
                }
                _ => json!({}),
            };
            ws.send(Message::text(
                json!({"type":"response","id":req["id"],"payload":payload}).to_string(),
            ))
            .await
            .unwrap();
        }
    });
    config
}

#[tokio::test]
async fn read_tail_reaches_the_last_line() {
    let disp = RexDispatcher::new(
        Arc::new(RexRuntimePool::new(fake_rex().await)),
        Arc::new(build_catalog()),
        PolicyEngine::new(OwnershipRegistry::new(), AuditLogger::noop()),
        Principal::local_stdio(Preset::Full),
        AmbientContext::default(),
        WebhookBroker::default(),
    );
    let tail = disp
        .dispatch(
            "terminals_readTail",
            json!({ "sessionId": "session:s", "blockId": "block:b", "maxBytes": 300 }),
        )
        .await
        .unwrap();
    let lines: Vec<&str> = tail["lines"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .filter(|l| !l.is_empty())
        .collect();
    assert_eq!(lines.last(), Some(&"line 2000"), "{tail}");
    assert!(lines.len() > 10, "{tail}");
    assert_eq!(tail["truncated"], true);
}
