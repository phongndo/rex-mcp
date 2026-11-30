//! End-to-end tests against a real Rex server.
//!
//! They create (and always destroy) a uniquely labelled scratch session on the server that
//! `REX_SERVER` or the default socket points at. Run them explicitly:
//!
//! ```sh
//! REX_MCP_LIVE=1 cargo test -p rex-mcp-server --test live_rex -- --ignored --nocapture
//! ```

use std::sync::Arc;
use std::time::Duration;

use rex_client::{AmbientContext, RexConfig, RexRuntimePool};
use rex_mcp_server::{RexDispatcher, WebhookBroker, build_catalog};
use rex_policy::{AuditLogger, OwnershipRegistry, PolicyEngine, Preset, Principal};
use serde_json::{Value, json};

struct Live {
    full: RexDispatcher,
    sandboxed: RexDispatcher,
    /// A sandboxed grant that may ask for approval, backed by `store`.
    asking: RexDispatcher,
    store: rex_auth::AuthStore,
}

fn live() -> Option<Live> {
    if std::env::var("REX_MCP_LIVE").as_deref() != Ok("1") {
        eprintln!("skipping: set REX_MCP_LIVE=1 to run against the real Rex server");
        return None;
    }
    let pool = Arc::new(RexRuntimePool::new(
        RexConfig::from_env().expect("Rex config"),
    ));
    let catalog = Arc::new(build_catalog());
    let policy = PolicyEngine::new(OwnershipRegistry::new(), AuditLogger::noop());
    let make = |principal: Principal| {
        RexDispatcher::new(
            pool.clone(),
            catalog.clone(),
            policy.clone(),
            principal,
            AmbientContext::default(),
            WebhookBroker::default(),
        )
    };
    let mut sandboxed = Principal::local_stdio(Preset::Sandboxed);
    sandboxed.id = "live:sandboxed".into();
    let mut asking = Principal::local_stdio(Preset::Sandboxed);
    asking.id = "live:asking".into();
    asking.policy.approvals = true;
    let store = rex_auth::AuthStore::in_memory();
    Some(Live {
        full: make(Principal::local_stdio(Preset::Full)),
        sandboxed: make(sandboxed),
        asking: make(asking).with_approvals(Some(store.clone())),
        store,
    })
}

/// Runs `body` with a scratch session (and its first terminal), destroying it afterwards even
/// when the body panics.
async fn with_session<F, Fut>(live: Live, body: F)
where
    F: FnOnce(Arc<Live>, String, String) -> Fut,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let live = Arc::new(live);
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("hello.txt"), "hello from rex-mcp\n").unwrap();
    let label = format!("rex-mcp-live-{}", uuid::Uuid::new_v4().simple());
    let created = live
        .full
        .dispatch(
            "sessions_create",
            json!({ "label": label, "cwd": dir.path().to_str().unwrap() }),
        )
        .await
        .expect("create scratch session");
    let session = created["session_id"].as_str().unwrap().to_owned();
    let block = created
        .pointer("/initial_windows/0/block_ids/0")
        .and_then(Value::as_str)
        .expect("scratch terminal")
        .to_owned();
    let outcome = tokio::spawn(body(live.clone(), session.clone(), block)).await;
    let _ = live
        .full
        .dispatch("sessions_destroy", json!({ "sessionId": session }))
        .await;
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic.into_panic());
    }
}

async fn follow_until(
    live: &Live,
    session: &str,
    block: &str,
    cursor: &mut String,
    want: &[&str],
) -> Vec<String> {
    let mut seen = Vec::new();
    for _ in 0..20 {
        let step = live
            .full
            .dispatch(
                "terminals_follow",
                json!({ "sessionId": session, "blockId": block, "cursor": cursor, "timeoutMs": 3000 }),
            )
            .await
            .expect("follow");
        *cursor = step["cursor"].as_str().unwrap().to_owned();
        assert_ne!(step["alignment"], "unaligned", "unexpected reset: {step}");
        seen.extend(
            step["lines"]
                .as_array()
                .unwrap()
                .iter()
                .map(|l| l.as_str().unwrap().to_owned()),
        );
        if want.iter().all(|w| seen.iter().any(|l| l == w)) {
            return seen;
        }
    }
    panic!("never saw {want:?}; saw {seen:?}");
}

#[tokio::test]
#[ignore = "needs a real Rex server; set REX_MCP_LIVE=1"]
async fn wait_for_exit_reports_exit_codes_and_timeouts_as_results() {
    let Some(live) = live() else { return };
    with_session(live, |live, session, shell| async move {
        // The scratch shell keeps running: the wait times out, which is a result.
        let running = live
            .full
            .dispatch(
                "terminals_waitForExit",
                json!({ "sessionId": session, "blockId": shell, "timeoutMs": 300 }),
            )
            .await
            .unwrap();
        assert_eq!(running, json!({ "timedOut": true }));

        let split = live
            .full
            .dispatch(
                "blocks_splitBeside",
                json!({
                    "sessionId": session, "anchorId": shell, "placement": "right",
                    "command": ["sh", "-c", "sleep 0.5; exit 1"],
                }),
            )
            .await
            .unwrap();
        let failing = split["block_ids"][0].as_str().expect("new block").to_owned();
        let exited = live
            .full
            .dispatch(
                "terminals_waitForExit",
                json!({ "sessionId": session, "blockId": failing, "timeoutMs": 10000 }),
            )
            .await
            .unwrap();
        assert_eq!(
            exited,
            json!({ "timedOut": false, "exit": { "exitCode": 1, "error": null } })
        );

        let missing = live
            .full
            .dispatch(
                "terminals_waitForExit",
                json!({ "sessionId": session, "blockId": "block:00000000-0000-0000-0000-000000000000", "timeoutMs": 300 }),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(
                missing.code,
                rex_mcp_server::ErrorCode::RexNotFound | rex_mcp_server::ErrorCode::RexBadRequest
            ),
            "{missing}"
        );
    })
    .await;
}

#[tokio::test]
#[ignore = "needs a real Rex server; set REX_MCP_LIVE=1"]
async fn follow_streams_new_lines_once_and_shares_the_data_connection() {
    let Some(live) = live() else { return };
    with_session(live, |live, session, block| async move {
        let start = live
            .full
            .dispatch(
                "terminals_follow",
                json!({ "sessionId": session, "blockId": block }),
            )
            .await
            .unwrap();
        assert_eq!(start["alignment"], "start");
        let mut cursor = start["cursor"].as_str().unwrap().to_owned();
        live.full
            .dispatch(
                "terminals_writeLine",
                json!({ "sessionId": session, "blockId": block, "text": "printf 'alpha\\nbeta\\n'" }),
            )
            .await
            .unwrap();
        let seen = follow_until(&live, &session, &block, &mut cursor, &["alpha", "beta"]).await;
        assert_eq!(seen.iter().filter(|l| *l == "alpha").count(), 1, "{seen:?}");

        // Two live waits on one terminal used to fail: Rex allows one data connection per block.
        let quiet = live.full.dispatch(
            "terminals_waitForQuiet",
            json!({ "sessionId": session, "blockId": block, "quietForMs": 300, "timeoutMs": 5000 }),
        );
        let follow = live.full.dispatch(
            "terminals_follow",
            json!({ "sessionId": session, "blockId": block, "cursor": cursor, "timeoutMs": 1000 }),
        );
        let (quiet, follow) = tokio::join!(quiet, follow);
        quiet.expect("concurrent waitForQuiet");
        follow.expect("concurrent follow");
    })
    .await;
}

#[tokio::test]
#[ignore = "needs a real Rex server; set REX_MCP_LIVE=1"]
async fn tunnels_reach_a_dev_server_in_the_session() {
    let Some(live) = live() else { return };
    with_session(live, |live, session, block| async move {
        live.full
            .dispatch(
                "terminals_writeLine",
                json!({
                    "sessionId": session,
                    "blockId": block,
                    "text": "python3 -m http.server 0 --bind 127.0.0.1",
                }),
            )
            .await
            .unwrap();
        let found = live
            .full
            .dispatch(
                "terminals_waitForOutput",
                json!({
                    "sessionId": session,
                    "blockId": block,
                    "match": { "type": "regex", "value": "port (\\d+)" },
                    "timeoutMs": 15000,
                }),
            )
            .await
            .unwrap();
        let port: u16 = found["match"]["groups"][0]
            .as_str()
            .expect("server port")
            .parse()
            .unwrap();

        let fetched = live
            .full
            .dispatch(
                "tunnels_fetch",
                json!({ "sessionId": session, "port": port, "path": "/hello.txt" }),
            )
            .await
            .unwrap();
        assert_eq!(fetched["status"], 200, "{fetched}");
        assert_eq!(fetched["body"], "hello from rex-mcp\n");
        let missing = live
            .full
            .dispatch(
                "tunnels_fetch",
                json!({ "sessionId": session, "port": port, "path": "/nope" }),
            )
            .await
            .unwrap();
        assert_eq!(missing["status"], 404);

        let forward = live
            .full
            .dispatch(
                "tunnels_forward",
                json!({ "sessionId": session, "port": port }),
            )
            .await
            .unwrap();
        let address = forward["address"].as_str().unwrap();
        let body = reqwest::get(format!("http://{address}/hello.txt"))
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(body, "hello from rex-mcp\n");
        let listed = live.full.dispatch("tunnels_list", json!({})).await.unwrap();
        let entry = &listed["forwards"][0];
        assert_eq!(entry["active"], true, "{listed}");
        assert!(entry["connections"].as_u64().unwrap() >= 1);
        live.full
            .dispatch(
                "tunnels_close",
                json!({ "forwardId": forward["forwardId"] }),
            )
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(reqwest::get(format!("http://{address}/")).await.is_err());

        // A forward whose tunnel block disappears stops for good and says why.
        let doomed = live
            .full
            .dispatch(
                "tunnels_forward",
                json!({ "sessionId": session, "port": port }),
            )
            .await
            .unwrap();
        live.full
            .dispatch(
                "blocks_close",
                json!({ "sessionId": session, "blockId": doomed["blockId"] }),
            )
            .await
            .unwrap();
        let _ = reqwest::get(format!("http://{}/", doomed["address"].as_str().unwrap())).await;
        let mut stopped = Value::Null;
        for _ in 0..20 {
            let listed = live.full.dispatch("tunnels_list", json!({})).await.unwrap();
            let entry = listed["forwards"]
                .as_array()
                .unwrap()
                .iter()
                .find(|f| f["forwardId"] == doomed["forwardId"])
                .cloned()
                .unwrap();
            if entry["active"] == false {
                stopped = entry;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(
            stopped["stopped"].is_string(),
            "forward never stopped: {stopped}"
        );
        live.full
            .dispatch("tunnels_close", json!({ "forwardId": doomed["forwardId"] }))
            .await
            .unwrap();

        // A sandboxed grant cannot tunnel into a session it did not create.
        let denied = live
            .sandboxed
            .dispatch(
                "tunnels_fetch",
                json!({ "sessionId": session, "port": port }),
            )
            .await
            .unwrap_err();
        assert!(
            denied.is(rex_mcp_server::ErrorCode::PolicyDenied),
            "{denied}"
        );

        live.full
            .dispatch(
                "terminals_write",
                json!({ "sessionId": session, "blockId": block, "data": "\u{3}" }),
            )
            .await
            .unwrap();
    })
    .await;
}

#[tokio::test]
#[ignore = "needs a real Rex server; set REX_MCP_LIVE=1"]
async fn an_approved_call_runs_once_and_remember_grants_the_session() {
    let Some(live) = live() else { return };
    with_session(live, |live, session, block| async move {
        let args = json!({ "sessionId": session, "blockId": block, "text": "echo approved-run" });
        let error = live
            .asking
            .dispatch("terminals_writeLine", args.clone())
            .await
            .unwrap_err();
        assert!(
            error.is(rex_mcp_server::ErrorCode::ApprovalRequired),
            "{error}"
        );
        let id = error.details["approvalId"].as_str().unwrap();
        live.store.decide_approval(id, true, true).unwrap();
        let ran = live
            .asking
            .dispatch(
                "approvals_wait",
                json!({ "approvalId": id, "timeoutMs": 2000 }),
            )
            .await
            .unwrap();
        assert_eq!(ran["status"], "approved", "{ran}");
        assert!(ran["result"]["markId"].is_string(), "{ran}");
        live.full
            .dispatch(
                "terminals_waitForOutput",
                json!({
                    "sessionId": session,
                    "blockId": block,
                    "match": { "type": "substring", "value": "approved-run" },
                    "since": ran["result"]["markId"],
                    "timeoutMs": 5000,
                }),
            )
            .await
            .unwrap();
        // --remember granted ownership, so the next write needs no approval.
        live.asking
            .dispatch("terminals_writeLine", args)
            .await
            .expect("remembered session");
    })
    .await;
}

#[tokio::test]
#[ignore = "needs a real Rex server; set REX_MCP_LIVE=1"]
async fn run_returns_exit_codes_and_output_for_quick_and_slow_programs() {
    let Some(live) = live() else { return };
    with_session(live, |live, session, block| async move {
        let run = |args: Value| {
            let live = live.clone();
            async move { live.full.dispatch("terminals_run", args).await.unwrap() }
        };
        // A program that exits at once still reports its code and keeps its output.
        for (script, code) in [("true", 0), ("false", 1), ("printf 'a\\nb\\n'; exit 7", 7)] {
            let r = run(json!({
                "sessionId": session, "anchorId": block, "script": script, "timeoutMs": 10000,
            }))
            .await;
            assert_eq!(r["exitCode"], code, "{script}: {r}");
            assert_eq!(r["closed"], true, "{script}");
            if code == 7 {
                assert_eq!(r["output"], "a\nb", "{r}");
            }
        }
        // `command` runs without a shell line, and keepOpen leaves the pane to read.
        let kept = run(json!({
            "sessionId": session, "anchorId": block, "command": ["echo", "kept"],
            "keepOpen": true, "timeoutMs": 10000,
        }))
        .await;
        assert_eq!(
            (&kept["exitCode"], &kept["closed"]),
            (&json!(0), &json!(false))
        );
        let tail = live
            .full
            .dispatch(
                "terminals_readTail",
                json!({ "sessionId": session, "blockId": kept["blockId"] }),
            )
            .await
            .unwrap();
        assert!(tail["lines"].to_string().contains("kept"), "{tail}");
        // A program still running at the deadline keeps running in its pane.
        let slow = run(json!({
            "sessionId": session, "anchorId": block, "script": "sleep 30",
            "timeoutMs": 300,
        }))
        .await;
        assert_eq!(slow["timedOut"], true, "{slow}");
        assert_eq!(slow["closed"], false);
        let process = live
            .full
            .dispatch(
                "terminals_process",
                json!({ "sessionId": session, "blockId": slow["blockId"] }),
            )
            .await
            .unwrap();
        assert!(process.to_string().contains("sleep"), "{process}");
        // The sandboxed grant can run commands only in sessions it owns.
        let denied = live
            .sandboxed
            .dispatch(
                "terminals_run",
                json!({ "sessionId": session, "script": "true", "timeoutMs": 1000 }),
            )
            .await
            .unwrap_err();
        assert!(
            denied.is(rex_mcp_server::ErrorCode::PolicyDenied),
            "{denied}"
        );
    })
    .await;
}

#[tokio::test]
#[ignore = "needs a real Rex server; set REX_MCP_LIVE=1"]
async fn tools_accept_labels_and_confined_grants_cannot_resolve_others() {
    let Some(live) = live() else { return };
    with_session(live, |live, session, block| async move {
        let view = live
            .full
            .dispatch("sessions_view", json!({ "sessionId": session }))
            .await
            .unwrap();
        let label = view["label"].as_str().unwrap().to_owned();
        live.full
            .dispatch(
                "blocks_setLabel",
                json!({ "sessionId": label, "blockId": block, "label": "scratch-shell" }),
            )
            .await
            .unwrap();
        // The session by label and the block by label reach the same terminal.
        let by_label = live
            .full
            .dispatch(
                "terminals_pwd",
                json!({ "sessionId": label, "blockId": "scratch-shell" }),
            )
            .await
            .unwrap();
        let by_id = live
            .full
            .dispatch(
                "terminals_pwd",
                json!({ "sessionId": session, "blockId": block }),
            )
            .await
            .unwrap();
        assert_eq!(by_label, by_id);
        // So does the end of the block's ID.
        let suffix = &block[block.len() - 8..];
        live.full
            .dispatch(
                "terminals_pwd",
                json!({ "sessionId": label, "blockId": suffix }),
            )
            .await
            .unwrap();
        // A sandboxed grant doesn't own this session, so its label reads as not found.
        let hidden = live
            .sandboxed
            .dispatch("sessions_view", json!({ "sessionId": label }))
            .await
            .unwrap_err();
        assert!(
            hidden.is(rex_mcp_server::ErrorCode::RexSessionNotFound),
            "{hidden}"
        );
    })
    .await;
}
