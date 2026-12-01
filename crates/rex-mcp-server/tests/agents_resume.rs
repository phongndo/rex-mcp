//! An agent's resume command (OSC 7577) can hold a secret, so only a grant that may read files
//! gets it: from agents_list, terminals_resumeRecords, and events.

use std::sync::Arc;

use futures_util::{SinkExt, StreamExt};
use rex_client::{AmbientContext, CONTROL_SUBPROTOCOL, RexConfig, RexRuntimePool};
use rex_mcp_server::{RexDispatcher, WebhookBroker, build_catalog};
use rex_policy::{AuditLogger, OwnershipRegistry, PolicyEngine, Preset, Principal};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_tungstenite::accept_hdr_async;
use tokio_tungstenite::tungstenite::{Message, handshake::server::Response};

#[allow(
    clippy::result_large_err,
    reason = "tungstenite fixes the callback error type"
)]
async fn fake_rex() -> RexConfig {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config =
        RexConfig::with_address(&format!("ws://{}", listener.local_addr().unwrap())).unwrap();
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            tokio::spawn(async move {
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
                while let Some(Ok(Message::Text(frame))) = ws.next().await {
                    let req: Value = serde_json::from_str(&frame).unwrap();
                    let payload = match req["method"].as_str().unwrap() {
                        "session.list" => {
                            json!({ "sessions": [{ "session_id": "session:s", "label": "work" }] })
                        }
                        "session.list_blocks" => json!({ "blocks": [
                            { "block_id": "block:a", "label": "worker", "creator_name": "com.superlogical.terminal" },
                            { "block_id": "block:web", "creator_name": "com.superlogical.browser" },
                        ] }),
                        "block.method" => match req["payload"]["method"].as_str().unwrap() {
                            "program_status" => json!({ "records": [
                                { "state": "blocked", "kind": "permission", "app": "claude-code",
                                  "msg": "approve Bash: ls", "updated_at": "2026-11-30T00:00:00Z" },
                            ] }),
                            "program_resume_records" => json!({ "records": [
                                { "program": "claude", "command": ["claude", "--resume", "abc", "--token", "s3cret"],
                                  "cwd": "/work", "chosen": true, "trusted": true, "rule": "claude",
                                  "reported_at": "2026-11-30T00:00:00Z", "owner": { "pid": 1, "name": "claude" } },
                            ] }),
                            other => panic!("unexpected block method {other}"),
                        },
                        _ => json!({}),
                    };
                    let reply = json!({"type":"response","id":req["id"],"payload":payload});
                    if ws.send(Message::text(reply.to_string())).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    config
}

async fn dispatcher(preset: Preset) -> RexDispatcher {
    RexDispatcher::new(
        Arc::new(RexRuntimePool::new(fake_rex().await)),
        Arc::new(build_catalog()),
        PolicyEngine::new(OwnershipRegistry::new(), AuditLogger::noop()),
        Principal::local_stdio(preset),
        AmbientContext::default(),
        WebhookBroker::default(),
    )
}

#[tokio::test]
async fn a_grant_that_may_read_files_gets_the_resume_command() {
    let listed = dispatcher(Preset::Full)
        .await
        .dispatch("agents_list", json!({}))
        .await
        .unwrap();
    let agents = listed["agents"].as_array().unwrap();
    // Only the terminal, not the browser block.
    assert_eq!(agents.len(), 1, "{listed}");
    let agent = &agents[0];
    assert_eq!(agent["state"], "blocked");
    assert_eq!(agent["kind"], "permission");
    assert_eq!(agent["label"], "worker");
    assert_eq!(agent["app"], "claude-code");
    assert_eq!(agent["resume"]["command"][2], "abc", "{agent}");
    assert_eq!(agent["resume"]["cwd"], "/work");
    assert!(agent.get("resumeWithheld").is_none_or(Value::is_null));
}

#[tokio::test]
async fn a_grant_without_rex_files_never_sees_the_resume_command() {
    let disp = dispatcher(Preset::ReadOnly).await;
    let listed = disp
        .dispatch("agents_list", json!({ "sessionId": "session:s" }))
        .await
        .unwrap();
    let agent = &listed["agents"][0];
    assert!(agent.get("resume").is_none_or(Value::is_null), "{agent}");
    assert_eq!(
        agent["resumeWithheld"],
        "reading resume commands needs rex:files"
    );
    assert!(!listed.to_string().contains("s3cret"));
    let err = disp
        .dispatch(
            "terminals_resumeRecords",
            json!({ "sessionId": "session:s", "blockId": "block:a" }),
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("PolicyDenied"), "{err}");
}
