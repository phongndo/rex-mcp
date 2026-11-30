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

fn clipboard_event(seq: u64) -> String {
    json!({"type":"event","seq":seq,"payload":{"type":"session_event","payload":{
        "session_id": SESSION,
        "event": {"type":"block_event","payload":{
            "name":"clipboard_written","block_id":"block:b",
            "payload":{"text":"hunter2","id":7,"bytes":7}
        }}
    }}})
    .to_string()
}

/// A copy reported as a session-level event rather than a block event.
fn session_copy_event(seq: u64) -> String {
    json!({"type":"event","seq":seq,"payload":{"type":"session_event","payload":{
        "session_id": SESSION,
        "event": {"type":"selection_copied","payload":{"text":"s3cret","bytes":6}}
    }}})
    .to_string()
}

/// A fake Rex that answers the attach, then reports three exits and a clipboard copy at once.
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
            ws.send(Message::text(clipboard_event(4))).await.unwrap();
            ws.send(Message::text(session_copy_event(5))).await.unwrap();
        }
    });
    config
}

fn dispatcher(config: RexConfig, preset: Preset) -> RexDispatcher {
    RexDispatcher::new(
        Arc::new(RexRuntimePool::new(config)),
        Arc::new(build_catalog()),
        PolicyEngine::new(OwnershipRegistry::new(), AuditLogger::noop()),
        Principal::local_stdio(preset),
        AmbientContext::default(),
        WebhookBroker::default(),
    )
}

#[tokio::test]
async fn a_cursor_returns_every_event_after_it_once() {
    let disp = dispatcher(fake_rex().await, Preset::Full);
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
    assert_eq!(idle["gap"], false);
    // The cursor moved past the clipboard event, which didn't match, and stays usable.
    let mut again = json!({ "sessionId": SESSION, "type": "child_exited", "timeoutMs": 50 });
    again["after"] = idle["cursor"].clone();
    assert_eq!(
        disp.dispatch("events_waitFor", again).await.unwrap()["timedOut"],
        true
    );

    // A cursor from another rex-mcp process starts from the oldest kept event, with a gap.
    let stale = wait(Some("0badc0de:7")).await.unwrap();
    assert_eq!(code(&stale), Some(json!(1)));
    assert_eq!(stale["gap"], true);
}

#[tokio::test]
async fn a_wait_that_times_out_still_reports_a_gap() {
    let disp = dispatcher(fake_rex().await, Preset::Full);
    let idle = disp
        .dispatch(
            "events_waitFor",
            json!({
                "sessionId": SESSION, "type": "no_such_event", "timeoutMs": 50,
                "after": "0badc0de:7",
            }),
        )
        .await
        .unwrap();
    assert_eq!(idle["timedOut"], true);
    assert_eq!(
        idle["gap"], true,
        "the stale cursor's gap is reported once: {idle}"
    );
}

#[tokio::test]
async fn copied_text_needs_permission_to_read_files() {
    let wait = |preset| async move {
        let disp = dispatcher(fake_rex().await, preset);
        disp.dispatch(
            "events_waitFor",
            json!({ "sessionId": SESSION, "type": "clipboard_written", "timeoutMs": 2000 }),
        )
        .await
        .unwrap()
    };
    let copy = |r: &Value| {
        r.pointer("/event/payload/payload/event/payload/payload")
            .cloned()
            .unwrap()
    };
    let full = wait(Preset::Full).await;
    assert_eq!(copy(&full)["text"], "hunter2");
    let readonly = wait(Preset::ReadOnly).await;
    let withheld = copy(&readonly);
    assert!(withheld.get("text").is_none(), "{readonly}");
    assert_eq!(withheld["bytes"], 7, "the size and id are still there");
    assert!(withheld["text_withheld"].is_string());
}

#[tokio::test]
async fn copied_text_is_withheld_however_the_event_is_shaped() {
    let disp = dispatcher(fake_rex().await, Preset::ReadOnly);
    let r = disp
        .dispatch(
            "events_waitFor",
            json!({ "sessionId": SESSION, "type": "selection_copied", "timeoutMs": 2000 }),
        )
        .await
        .unwrap();
    assert_eq!(r["timedOut"], false, "{r}");
    assert!(!r.to_string().contains("s3cret"), "{r}");
    assert!(r.to_string().contains("text_withheld"), "{r}");
}

/// Serves `connections` in turn: each answers the attach, sends one exit event, then closes.
#[allow(
    clippy::result_large_err,
    reason = "tungstenite fixes the callback error type"
)]
async fn flaky_rex(connections: u64) -> RexConfig {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config =
        RexConfig::with_address(&format!("ws://{}", listener.local_addr().unwrap())).unwrap();
    tokio::spawn(async move {
        for n in 1..=connections {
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
                json!({"type":"welcome","protocol":CONTROL_SUBPROTOCOL,"api_revision":18})
                    .to_string(),
            ))
            .await
            .unwrap();
            let Some(Ok(Message::Text(text))) = ws.next().await else {
                return;
            };
            let req: Value = serde_json::from_str(&text).unwrap();
            ws.send(Message::text(
                json!({"type":"response","id":req["id"],"payload":{}}).to_string(),
            ))
            .await
            .unwrap();
            ws.send(Message::text(exit_event(1, n as i64)))
                .await
                .unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            let _ = ws.close(None).await;
        }
    });
    config
}

#[tokio::test]
async fn a_dropped_connection_is_reported_as_a_gap() {
    let disp = dispatcher(flaky_rex(2).await, Preset::Full);
    let wait = |after: Value| {
        disp.dispatch(
            "events_waitFor",
            json!({ "sessionId": SESSION, "type": "child_exited", "timeoutMs": 2000, "after": after }),
        )
    };
    let first = wait(Value::Null).await.unwrap();
    assert_eq!(first["gap"], false);
    // The first connection closes; the next wait reconnects and gets the second exit, after
    // the end of the first connection, so events in between may be lost.
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    let second = wait(first["cursor"].clone()).await.unwrap();
    assert_eq!(second["timedOut"], false, "{second}");
    assert_eq!(second["gap"], true, "{second}");
}

/// Sends an unrelated event every few milliseconds, forever.
#[allow(
    clippy::result_large_err,
    reason = "tungstenite fixes the callback error type"
)]
async fn chatty_rex() -> RexConfig {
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
        let Some(Ok(Message::Text(text))) = ws.next().await else {
            return;
        };
        let req: Value = serde_json::from_str(&text).unwrap();
        ws.send(Message::text(
            json!({"type":"response","id":req["id"],"payload":{}}).to_string(),
        ))
        .await
        .unwrap();
        for seq in 1.. {
            if ws.send(Message::text(clipboard_event(seq))).await.is_err() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        }
    });
    config
}

#[tokio::test]
async fn unrelated_events_do_not_stretch_the_deadline() {
    let disp = dispatcher(chatty_rex().await, Preset::Full);
    let started = std::time::Instant::now();
    let r = disp
        .dispatch(
            "events_waitFor",
            json!({ "sessionId": SESSION, "type": "child_exited", "timeoutMs": 200 }),
        )
        .await
        .unwrap();
    assert_eq!(r["timedOut"], true);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
}
