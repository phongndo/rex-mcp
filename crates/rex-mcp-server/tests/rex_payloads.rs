//! Tools whose arguments differ from the Rex method they call send Rex what it expects, and
//! refuse calls that would act on whatever happens to be focused.

use std::sync::{Arc, Mutex};

use futures_util::{SinkExt, StreamExt};
use rex_client::{AmbientContext, CONTROL_SUBPROTOCOL, RexConfig, RexRuntimePool};
use rex_mcp_server::{RexDispatcher, WebhookBroker, build_catalog};
use rex_policy::{AuditLogger, OwnershipRegistry, PolicyEngine, Preset, Principal};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_tungstenite::accept_hdr_async;
use tokio_tungstenite::tungstenite::{Message, handshake::server::Response};

type Sent = Arc<Mutex<Vec<Value>>>;

#[allow(
    clippy::result_large_err,
    reason = "tungstenite fixes the callback error type"
)]
async fn fake_rex() -> (RexConfig, Sent) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config =
        RexConfig::with_address(&format!("ws://{}", listener.local_addr().unwrap())).unwrap();
    let sent = Sent::default();
    let log = sent.clone();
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
        while let Some(Ok(Message::Text(frame))) = ws.next().await {
            let req: Value = serde_json::from_str(&frame).unwrap();
            log.lock().unwrap().push(req.clone());
            ws.send(Message::text(
                json!({"type":"response","id":req["id"],"payload":{}}).to_string(),
            ))
            .await
            .unwrap();
        }
    });
    (config, sent)
}

async fn setup() -> (RexDispatcher, Sent) {
    let (config, sent) = fake_rex().await;
    let disp = RexDispatcher::new(
        Arc::new(RexRuntimePool::new(config)),
        Arc::new(build_catalog()),
        PolicyEngine::new(OwnershipRegistry::new(), AuditLogger::noop()),
        Principal::local_stdio(Preset::Full),
        AmbientContext::default(),
        WebhookBroker::default(),
    );
    (disp, sent)
}

/// The payload of the last request for `method`.
fn last(sent: &Sent, method: &str) -> Option<Value> {
    sent.lock()
        .unwrap()
        .iter()
        .rev()
        .find(|r| r["method"] == method)
        .map(|r| r["payload"].clone())
}

#[tokio::test]
async fn zoom_sends_rex_its_flag_and_needs_a_target() {
    let (disp, sent) = setup().await;
    disp.dispatch(
        "blocks_zoom",
        json!({ "sessionId": "session:s", "blockId": "block:b", "zoomed": false }),
    )
    .await
    .unwrap();
    let p = last(&sent, "session.zoom_block").unwrap();
    assert_eq!(p["zoom"], false, "{p}");
    assert!(p.get("zoomed").is_none(), "{p}");

    disp.dispatch(
        "blocks_zoom",
        json!({ "sessionId": "session:s", "windowId": "window:w" }),
    )
    .await
    .unwrap();
    let p = last(&sent, "session.zoom_block").unwrap();
    assert_eq!(p["window_id"], "window:w", "{p}");
    assert!(p.get("block_id").is_none(), "{p}");

    for args in [
        json!({ "sessionId": "session:s" }),
        json!({ "sessionId": "session:s", "blockId": "block:b", "windowId": "window:w" }),
    ] {
        let before = sent.lock().unwrap().len();
        let err = disp.dispatch("blocks_zoom", args).await.unwrap_err();
        assert!(err.to_string().contains("RexInvalidInput"), "{err}");
        assert_eq!(sent.lock().unwrap().len(), before, "nothing reaches Rex");
    }
}

#[tokio::test]
async fn closing_a_window_needs_its_id() {
    let (disp, sent) = setup().await;
    let err = disp
        .dispatch("windows_close", json!({ "sessionId": "session:s" }))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("windowId"), "{err}");
    assert!(last(&sent, "session.close_window").is_none());
}

#[tokio::test]
async fn resolve_defaults_to_every_target_kind() {
    let (disp, sent) = setup().await;
    for kinds in [None, Some(Value::Null), Some(json!([]))] {
        let mut args = json!({ "queries": ["build"] });
        if let Some(k) = kinds {
            args["kinds"] = k;
        }
        disp.dispatch("targets_resolve", args).await.unwrap();
        let p = last(&sent, "target.resolve").unwrap();
        assert_eq!(p["kinds"], json!(["session", "window", "block"]), "{p}");
    }
    disp.dispatch(
        "targets_resolve",
        json!({ "queries": ["mac"], "kinds": ["client"] }),
    )
    .await
    .unwrap();
    assert_eq!(
        last(&sent, "target.resolve").unwrap()["kinds"],
        json!(["client"])
    );
}

#[tokio::test]
async fn list_dir_asks_rex_for_files_by_its_name() {
    let (disp, sent) = setup().await;
    let base = json!({ "sessionId": "session:s", "blockId": "block:b", "path": "/tmp" });
    let mut with_files = base.clone();
    with_files["includeFiles"] = json!(true);
    disp.dispatch("terminals_listDir", with_files)
        .await
        .unwrap();
    let args = last(&sent, "block.method").unwrap()["args"].clone();
    assert_eq!(args["files"], true, "{args}");
    assert!(args.get("include_files").is_none(), "{args}");

    let mut null_files = base;
    null_files["includeFiles"] = Value::Null;
    disp.dispatch("terminals_listDir", null_files)
        .await
        .unwrap();
    let args = last(&sent, "block.method").unwrap()["args"].clone();
    assert!(args.get("files").is_none(), "{args}");
}

#[tokio::test]
async fn resize_sends_the_border_rex_expects() {
    let (disp, sent) = setup().await;
    disp.dispatch(
        "blocks_resize",
        json!({
            "sessionId": "session:s", "direction": "vertical",
            "beforeBlockId": "block:top", "afterBlockId": "block:bottom", "ratio": 0.3
        }),
    )
    .await
    .unwrap();
    let p = last(&sent, "session.resize_pane").unwrap();
    assert_eq!(p["direction"], "vertical");
    assert_eq!(p["before_block_id"], "block:top");
    assert_eq!(p["after_block_id"], "block:bottom");
    assert_eq!(p["ratio"], 0.3);
    let err = disp
        .dispatch(
            "blocks_resize",
            json!({ "sessionId": "session:s", "blockId": "block:top", "direction": "right", "delta": 0.1 }),
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("RexInvalidInput"), "{err}");
}
