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
    pool: Arc<RexRuntimePool>,
    catalog: Arc<Vec<rex_mcp_server::OperationSpec>>,
    policy: PolicyEngine,
}

impl Live {
    /// A full grant whose own pane (`here`) is `block` in `session`.
    fn at(&self, session: &str, block: &str) -> RexDispatcher {
        RexDispatcher::new(
            self.pool.clone(),
            self.catalog.clone(),
            self.policy.clone(),
            Principal::local_stdio(Preset::Full),
            AmbientContext {
                session_id: Some(session.to_owned()),
                block_id: Some(block.to_owned()),
                ..AmbientContext::default()
            },
            WebhookBroker::default(),
        )
    }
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
        pool,
        catalog,
        policy,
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
async fn wait_for_output_reports_a_program_that_exits_first_as_a_result() {
    let Some(live) = live() else { return };
    with_session(live, |live, session, shell| async move {
        let open = |command: &'static str| {
            let live = &live;
            let session = session.clone();
            let shell = shell.clone();
            async move {
                let split = live
                    .full
                    .dispatch(
                        "blocks_splitBeside",
                        json!({
                            "sessionId": session, "anchorId": shell, "placement": "right",
                            "command": ["sh", "-c", command], "keepOpen": true,
                        }),
                    )
                    .await
                    .unwrap();
                split["block_ids"][0].as_str().expect("new block").to_owned()
            }
        };
        let wait = |block: String, text: &'static str| {
            let live = &live;
            let session = session.clone();
            async move {
                live.full
                    .dispatch(
                        "terminals_waitForOutput",
                        json!({ "sessionId": session, "blockId": block, "match": text, "timeoutMs": 10000 }),
                    )
                    .await
                    .unwrap()
            }
        };

        // The program stops without ever printing the line: the exit ends the wait.
        let stops = open("sleep 0.5; echo shutting down; exit 3").await;
        assert_eq!(
            wait(stops, "Listening on").await,
            json!({ "timedOut": false, "exit": { "exitCode": 3, "error": null } })
        );

        // A line printed before the exit still matches.
        let prints = open("echo Listening on 8080; sleep 0.3; exit 0").await;
        let matched = wait(prints, "Listening on").await;
        assert_eq!(matched["timedOut"], false);
        assert_eq!(matched["match"]["text"], "Listening on", "{matched}");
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
        assert_eq!(missing["refused"], false, "{missing}");
        // A port nothing listens on is an answer, not a failure: as after stopping a server.
        let idle = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let free = idle.local_addr().unwrap().port();
        drop(idle);
        let refused = live
            .full
            .dispatch(
                "tunnels_fetch",
                json!({ "sessionId": session, "port": free }),
            )
            .await
            .unwrap();
        assert_eq!(refused["refused"], true, "{refused}");
        assert!(refused.get("status").is_none(), "{refused}");
        // Found in review: Rex closes a connection a server accepted and reset before answering
        // just as it closes one nothing accepted. That server is listening: it's no refusal.
        let resetting = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let reset_port = resetting.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for conn in resetting.incoming().flatten() {
                std::thread::spawn(move || {
                    // Closing with the request unread resets the connection.
                    std::thread::sleep(Duration::from_millis(300));
                    drop(conn);
                });
            }
        });
        let reset = live
            .full
            .dispatch(
                "tunnels_fetch",
                json!({ "sessionId": session, "port": reset_port }),
            )
            .await
            .unwrap_err();
        assert_eq!(reset.code.as_str(), "RexTunnelFailed", "{reset}");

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
        // Long output: the tail reaches the real last line.
        let long = run(json!({
            "sessionId": session, "anchorId": block, "script": "seq 1 20000",
            "maxBytes": 200, "timeoutMs": 20000,
        }))
        .await;
        assert!(
            long["output"].as_str().unwrap().ends_with("20000"),
            "{long}"
        );
        assert_eq!(long["truncated"], true);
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

#[tokio::test]
#[ignore = "needs a real Rex server; set REX_MCP_LIVE=1"]
async fn keys_layers_moves_sizes_and_the_clipboard_work_in_rex() {
    let Some(live) = live() else { return };
    with_session(live, |live, session, block| async move {
        let call = |name: &'static str, args: Value| {
            let live = live.clone();
            // Boxed, so the test body doesn't hold every call's future inline and overflow the
            // stack of a debug build.
            Box::pin(async move {
                live.full
                    .dispatch(name, args)
                    .await
                    .unwrap_or_else(|e| panic!("{name}: {e}"))
            })
        };
        // Keys: type into `cat`, see it echo, then stop it with ctrl+c.
        let cat = call(
            "blocks_splitBeside",
            json!({
                "sessionId": session, "anchorId": block, "placement": "right",
                "command": ["cat"], "keepOpen": true, "focus": false, "label": "cat",
            }),
        )
        .await["block_ids"][0]
            .as_str()
            .unwrap()
            .to_owned();
        call(
            "terminals_waitForQuiet",
            json!({ "sessionId": session, "blockId": cat, "quietForMs": 300, "timeoutMs": 5000 }),
        )
        .await;
        let sent = call(
            "terminals_sendKeys",
            json!({ "sessionId": session, "blockId": "cat", "keys": ["H", "i", "?", "enter"] }),
        )
        .await;
        assert_eq!(sent["sent"], 4);
        let echoed = call(
            "terminals_waitForOutput",
            json!({
                "sessionId": session, "blockId": cat, "timeoutMs": 5000,
                "match": { "type": "substring", "value": "Hi?" },
            }),
        )
        .await;
        assert_eq!(echoed["timedOut"], false, "{echoed}");
        call(
            "terminals_sendKeys",
            json!({ "sessionId": session, "blockId": cat, "keys": ["ctrl+c"] }),
        )
        .await;
        let exit = call(
            "terminals_waitForExit",
            json!({ "sessionId": session, "blockId": cat, "timeoutMs": 5000 }),
        )
        .await;
        assert_eq!(exit["timedOut"], false, "ctrl+c stops cat: {exit}");
        let bad = live
            .full
            .dispatch(
                "terminals_sendKeys",
                json!({ "sessionId": session, "blockId": block, "keys": ["a", "hyper+x"] }),
            )
            .await
            .unwrap_err();
        assert!(bad.is(rex_mcp_server::ErrorCode::RexInvalidInput), "{bad}");

        // Swap, detach and move the two panes back.
        call("blocks_swap", json!({ "sessionId": session, "blockId": block, "otherBlockId": cat })).await;
        call("blocks_detach", json!({ "sessionId": session, "blockId": cat })).await;
        let blocks = call("sessions_listBlocks", json!({ "sessionId": session })).await;
        assert!(blocks.to_string().contains("detached"), "{blocks}");
        call(
            "blocks_move",
            json!({ "sessionId": session, "blockId": cat, "anchorBlockId": block, "placement": "below" }),
        )
        .await;

        // A floating terminal: create, minimize, move, raise, close.
        let layer = call(
            "layers_create",
            json!({ "sessionId": session, "bounds": [0.5, 0.5, 0.4, 0.4], "command": ["sleep", "60"] }),
        )
        .await;
        let view = call("sessions_view", json!({ "sessionId": session })).await;
        let layer_id = view["windows"][0]["layers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|l| l["kind"] == "floating")
            .and_then(|l| l["layer_id"].as_str())
            .unwrap_or_else(|| panic!("a floating layer: {layer} {view}"))
            .to_owned();
        let target = json!({ "sessionId": session, "layerId": layer_id });
        let with = |extra: Value| {
            let mut args = target.clone();
            args.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            args
        };
        call("layers_setState", with(json!({ "state": "minimized" }))).await;
        call("layers_setState", with(json!({ "state": "normal" }))).await;
        call("layers_resize", with(json!({ "bounds": [0.1, 0.1, 0.3, 0.3] }))).await;
        call("layers_raise", target.clone()).await;
        call("layers_lower", target.clone()).await;
        call("layers_close", target.clone()).await;
        let view = call("sessions_view", json!({ "sessionId": session })).await;
        assert!(!view.to_string().contains(&layer_id), "the layer closed");

        // Float the cat pane, then close its window position by moving windows around.
        call(
            "layers_float",
            json!({ "sessionId": session, "blockId": cat, "bounds": [0.2, 0.2, 0.5, 0.5] }),
        )
        .await;
        let second = call("windows_create", json!({ "sessionId": session, "label": "second" })).await;
        let second_id = second["window_id"].as_str().unwrap().to_owned();
        call("windows_move", json!({ "sessionId": session, "windowId": "second", "beforeWindowId": "1" })).await;
        let view = call("sessions_view", json!({ "sessionId": session })).await;
        assert_eq!(view["windows"][0]["window_id"], second_id.as_str(), "{view}");
        assert_eq!(view["windows"][0]["label"], "second");

        // Size, and a resize this connection may not own: Rex accepts the request either way.
        let size = call("terminals_size", json!({ "sessionId": session, "blockId": block })).await;
        assert!(size.to_string().contains("columns"), "{size}");
        call(
            "terminals_resize",
            json!({ "sessionId": session, "blockId": block, "columns": 100, "rows": 30 }),
        )
        .await;

        // The clipboard: a program copies with OSC 52, and the copy is read back.
        let copied = call(
            "terminals_run",
            json!({
                "sessionId": session, "anchorId": block, "keepOpen": true, "timeoutMs": 10000,
                "script": "printf '\\033]52;c;%s\\007' \"$(printf rex-clip | base64)\"; sleep 0.5",
            }),
        )
        .await;
        let clip = call(
            "terminals_clipboardRead",
            json!({ "sessionId": session, "blockId": copied["blockId"] }),
        )
        .await;
        assert!(clip.to_string().contains("rex-clip"), "{clip}");
        let denied = live
            .sandboxed
            .dispatch(
                "terminals_clipboardRead",
                json!({ "sessionId": session, "blockId": copied["blockId"] }),
            )
            .await
            .unwrap_err();
        assert!(denied.is(rex_mcp_server::ErrorCode::PolicyDenied), "{denied}");
    })
    .await;
}

#[tokio::test]
#[ignore = "needs a real Rex server; set REX_MCP_LIVE=1"]
async fn an_event_between_two_waits_is_not_lost() {
    let Some(live) = live() else { return };
    with_session(live, |live, session, block| async move {
        let wait = |args: Value| {
            let live = live.clone();
            Box::pin(async move { live.full.dispatch("events_waitFor", args).await.unwrap() })
        };
        // Take a place in the event stream, then let a program exit while nobody waits.
        let idle =
            wait(json!({ "sessionId": session, "type": "child_exited", "timeoutMs": 100 })).await;
        assert_eq!(idle["timedOut"], true);
        let ran = live
            .full
            .dispatch(
                "terminals_run",
                json!({
                    "sessionId": session, "anchorId": block, "script": "exit 5",
                    "keepOpen": true, "timeoutMs": 10000,
                }),
            )
            .await
            .unwrap();
        let caught = wait(json!({
            "sessionId": session, "type": "child_exited", "timeoutMs": 2000,
            "after": idle["cursor"],
        }))
        .await;
        assert_eq!(caught["timedOut"], false, "the exit was kept: {caught}");
        assert_eq!(caught["gap"], false);
        assert!(
            caught["event"]
                .to_string()
                .contains(ran["blockId"].as_str().unwrap()),
            "{caught}"
        );
    })
    .await;
}

/// The agents tools drive a program that reports its status with OSC 7501, here a stand-in for
/// a coding agent: start it, send prompts, approve its permission prompt, wait on two of them
/// with a cursor, and see it exit.
#[tokio::test]
#[ignore = "needs a real Rex server; set REX_MCP_LIVE=1"]
async fn agents_tools_drive_a_program_that_reports_its_status() {
    let Some(live) = live() else { return };
    with_session(live, |live, session, _| async move {
        let fake = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/fake_agent.sh");
        let call = |name: &'static str, args: Value| {
            let live = live.clone();
            // Boxed: each call is a large future, and this test makes many of them.
            Box::pin(async move { live.full.dispatch(name, args).await.unwrap_or_else(|e| panic!("{name}: {e}")) })
        };
        let started = call(
            "agents_start",
            json!({ "sessionId": session, "command": ["sh", fake], "label": "agent-a" }),
        )
        .await;
        assert_eq!(started["agent"]["state"], "idle", "{started}");
        assert_eq!(started["agent"]["app"], "fake-agent");
        let a = started["agent"]["blockId"].as_str().unwrap().to_owned();

        // A cursor this process didn't hand out means events may have been missed: the wait
        // says so and answers from a fresh look at every agent instead.
        let stale = call(
            "agents_waitFor",
            json!({ "sessionId": session, "blockIds": [a], "states": ["idle"],
                    "after": "0123abcd:1", "timeoutMs": 2000 }),
        )
        .await;
        assert_eq!(stale["gap"], true, "{stale}");
        assert_eq!(stale["agents"][0]["blockId"], a.as_str(), "{stale}");

        // A prompt is pasted, submitted, and confirmed by the status that follows.
        let acted = call(
            "agents_act",
            json!({ "sessionId": session, "blockId": a, "paste": "hello there",
                    "when": ["idle", "done"], "expect": ["done"], "timeoutMs": 10000 }),
        )
        .await;
        assert_eq!((acted["sent"].as_bool(), acted["confirmed"].as_bool()), (Some(true), Some(true)), "{acted}");

        // A permission prompt shows as blocked, with what it waits for.
        let asked = call(
            "agents_act",
            json!({ "sessionId": session, "blockId": a, "paste": "please ask first",
                    "when": ["idle", "done"], "expect": ["blocked"], "timeoutMs": 10000 }),
        )
        .await;
        assert_eq!(asked["agent"]["kind"], "permission", "{asked}");
        assert_eq!(asked["agent"]["msg"], "approve: rm -rf build");
        let waited = call(
            "agents_waitFor",
            json!({ "sessionId": session, "states": ["blocked"], "timeoutMs": 5000 }),
        )
        .await;
        assert_eq!(waited["agents"][0]["blockId"], a.as_str(), "{waited}");
        let approved = call(
            "agents_act",
            json!({ "sessionId": session, "blockId": a, "keys": ["enter"],
                    "when": ["blocked"], "expect": ["done"], "timeoutMs": 10000 }),
        )
        .await;
        assert_eq!(approved["confirmed"], true, "{approved}");

        // Approving one prompt that leads straight to another is still a confirmed change.
        call(
            "agents_act",
            json!({ "sessionId": session, "blockId": a, "paste": "do it twice",
                    "when": ["idle", "done"], "expect": ["blocked"], "timeoutMs": 10000 }),
        )
        .await;
        let first = call(
            "agents_act",
            json!({ "sessionId": session, "blockId": a, "keys": ["enter"],
                    "when": ["blocked"], "timeoutMs": 10000 }),
        )
        .await;
        assert_eq!(first["confirmed"], true, "{first}");
        assert_eq!(first["agent"]["msg"], "approve: rm -rf dist", "{first}");
        call(
            "agents_act",
            json!({ "sessionId": session, "blockId": a, "keys": ["enter"],
                    "when": ["blocked"], "expect": ["done"], "timeoutMs": 10000 }),
        )
        .await;

        // A whole turn between two waits (done, working, done) still counts as a change.
        let done = call(
            "agents_waitFor",
            json!({ "sessionId": session, "blockIds": [a], "states": ["done"], "timeoutMs": 2000 }),
        )
        .await;
        assert_eq!(done["agents"][0]["state"], "done", "{done}");
        let more = call(
            "agents_act",
            json!({ "sessionId": session, "blockId": a, "paste": "one more",
                    "expect": ["done"], "timeoutMs": 10000 }),
        )
        .await;
        assert_eq!(more["confirmed"], true, "{more}");
        let again = call(
            "agents_waitFor",
            json!({ "sessionId": session, "blockIds": [a], "states": ["done"],
                    "after": done["cursor"], "timeoutMs": 3000 }),
        )
        .await;
        assert_eq!(again["timedOut"], false, "the finished turn was missed: {again}");

        // Two agents: a fresh wait returns every one already done, and a wait after its cursor
        // only the next to finish.
        let second = call(
            "agents_start",
            json!({ "sessionId": session, "command": ["sh", fake], "label": "agent-b" }),
        )
        .await;
        let b = second["agent"]["blockId"].as_str().unwrap().to_owned();
        let now = call(
            "agents_waitFor",
            json!({ "sessionId": session, "blockIds": [a, b], "states": ["done"], "timeoutMs": 1000 }),
        )
        .await;
        assert_eq!(now["agents"].as_array().unwrap().len(), 1, "{now}");
        call(
            "agents_act",
            json!({ "sessionId": session, "blockId": b, "paste": "second", "expect": ["working"], "timeoutMs": 5000 }),
        )
        .await;
        let next = call(
            "agents_waitFor",
            json!({ "sessionId": session, "blockIds": [a, b], "states": ["done"],
                    "after": now["cursor"], "timeoutMs": 10000 }),
        )
        .await;
        assert_eq!(next["agents"][0]["blockId"], b.as_str(), "{next}");

        let listed = call("agents_list", json!({ "sessionId": session })).await;
        assert_eq!(listed["agents"].as_array().unwrap().len(), 2, "{listed}");

        // The reply is the end of its screen.
        let reply = call(
            "terminals_readTail",
            json!({ "sessionId": session, "blockId": b, "trim": true }),
        )
        .await;
        assert!(reply.to_string().contains("REPLY: second"), "{reply}");

        // A prompt can wait for the whole turn; `clear` works without a profile.
        let turn = call(
            "agents_act",
            json!({ "sessionId": session, "blockId": b, "paste": "third", "clearInput": true,
                    "finish": true, "timeoutMs": 10000 }),
        )
        .await;
        assert_eq!(turn["finished"], true, "{turn}");

        // A turn that reports done before it paints its reply still reads back whole once
        // finish returns.
        let late = call(
            "agents_act",
            json!({ "sessionId": session, "blockId": b, "paste": "reply late", "finish": true, "timeoutMs": 10000 }),
        )
        .await;
        assert_eq!(late["finished"], true, "{late}");
        let tail = call("terminals_readTail", json!({ "sessionId": session, "blockId": b, "trim": true })).await;
        assert!(tail.to_string().contains("REPLY: reply late"), "{tail}");

        // Exiting is a state too, and a wait on a quiet agent times out as a result.
        let exited = call(
            "agents_act",
            json!({ "sessionId": session, "blockId": b, "paste": "/exit", "expect": ["exited"], "timeoutMs": 10000 }),
        )
        .await;
        assert_eq!(exited["agent"]["state"], "exited", "{exited}");
        let quiet = call(
            "agents_waitFor",
            json!({ "sessionId": session, "blockIds": [a], "states": ["exited"], "timeoutMs": 300 }),
        )
        .await;
        assert_eq!(quiet["timedOut"], true);

        // A sandboxed grant sees none of another grant's agents.
        let theirs = live.sandboxed.dispatch("agents_list", json!({})).await.unwrap();
        assert_eq!(theirs["agents"], json!([]));
    })
    .await;
}

/// A pane started on a program closes when the program exits. A wait or close on it after
/// that, from the grant that started it, answers with the exit rather than "not found".
#[tokio::test]
#[ignore = "needs a real Rex server; set REX_MCP_LIVE=1"]
async fn a_program_pane_that_closed_on_exit_still_answers_its_starter() {
    let Some(live) = live() else { return };
    with_session(live, |live, session, scratch| async move {
        // An agent in the session, which leaves the session out as agents do.
        let agent = live.at(&session, &scratch);
        let split = agent
            .dispatch(
                "blocks_splitBeside",
                json!({ "sessionId": session, "label": "repl",
                    "command": ["sh", "-c", "read line; exit 0"] }),
            )
            .await
            .unwrap();
        let block = split["block_ids"][0].as_str().unwrap().to_owned();
        let typed = agent
            .dispatch(
                "terminals_writeLine",
                json!({ "blockId": block, "text": "quit" }),
            )
            .await
            .unwrap();
        // As agents do: wait on a line that never comes, to learn it exited, then tidy up.
        let waited = agent
            .dispatch(
                "terminals_waitForOutput",
                json!({ "blockId": block, "match": "never printed",
                    "since": typed["markId"], "timeoutMs": 5000 }),
            )
            .await
            .unwrap();
        assert_eq!(waited["exit"]["exitCode"], 0, "{waited}");
        let exited = agent
            .dispatch(
                "terminals_waitForExit",
                json!({ "blockId": block, "timeoutMs": 5000 }),
            )
            .await
            .unwrap();
        assert_eq!(exited["exit"]["exitCode"], 0, "{exited}");
        let closed = agent
            .dispatch("blocks_close", json!({ "blockId": block }))
            .await
            .unwrap();
        assert_eq!(closed["already_closed"], true, "{closed}");

        // Found in review: a pane named by its label, as agents name them, and a program that
        // exits at once, before its create call has returned, answer too.
        agent
            .dispatch(
                "blocks_splitBeside",
                json!({ "sessionId": session, "label": "quick", "command": ["true"] }),
            )
            .await
            .unwrap();
        let exited = agent
            .dispatch(
                "terminals_waitForExit",
                json!({ "blockId": "quick", "timeoutMs": 5000 }),
            )
            .await
            .unwrap();
        assert_eq!(exited["exit"]["exitCode"], 0, "{exited}");
        let closed = agent
            .dispatch("blocks_close", json!({ "blockId": "quick" }))
            .await
            .unwrap();
        assert_eq!(closed["already_closed"], true, "{closed}");

        // Named in another session, the pane is gone there: its own session's record doesn't
        // answer for it.
        let elsewhere = agent
            .dispatch(
                "sessions_create",
                json!({ "label": format!("{scratch}-elsewhere"), "initialWindows": [] }),
            )
            .await
            .unwrap();
        let elsewhere = elsewhere["session_id"].as_str().unwrap().to_owned();
        let wrong = agent
            .dispatch(
                "terminals_waitForExit",
                json!({ "sessionId": elsewhere, "blockId": block, "timeoutMs": 2000 }),
            )
            .await;
        let _ = agent
            .dispatch("sessions_destroy", json!({ "sessionId": elsewhere }))
            .await;
        let error = wrong.unwrap_err();
        assert_eq!(error.code.as_str(), "RexNotFound", "{error}");

        // Another grant didn't start it: the pane is just gone.
        let other = &live.full;
        let error = other
            .dispatch(
                "terminals_waitForExit",
                json!({ "sessionId": session, "blockId": block, "timeoutMs": 2000 }),
            )
            .await
            .unwrap_err();
        assert_eq!(error.code.as_str(), "RexNotFound", "{error}");
        let error = other
            .dispatch(
                "blocks_close",
                json!({ "sessionId": session, "blockId": block }),
            )
            .await
            .unwrap_err();
        assert_eq!(error.code.as_str(), "RexNotFound", "{error}");
    })
    .await;
}

/// `agents_waitFor` with `blockIds` and no session takes the caller's own session, but never
/// one the grant may not read: a sandboxed grant in a pane of another's session can't watch
/// the agents there by leaving the session out.
#[tokio::test]
#[ignore = "needs a real Rex server; set REX_MCP_LIVE=1"]
async fn a_session_filled_in_for_agents_wait_for_is_checked_like_a_named_one() {
    let Some(live) = live() else { return };
    with_session(live, |live, session, scratch| async move {
        let mut principal = Principal::local_stdio(Preset::Sandboxed);
        principal.id = "live:sandboxed-here".into();
        let sandboxed = RexDispatcher::new(
            live.pool.clone(),
            live.catalog.clone(),
            live.policy.clone(),
            principal,
            AmbientContext {
                session_id: Some(session.clone()),
                block_id: Some(scratch.clone()),
                ..AmbientContext::default()
            },
            WebhookBroker::default(),
        );
        let wait = json!({ "blockIds": [scratch], "states": ["none", "idle"], "timeoutMs": 300 });
        let error = sandboxed
            .dispatch("agents_waitFor", wait.clone())
            .await
            .unwrap_err();
        assert!(
            matches!(error.code.as_str(), "PolicyDenied" | "RexInvalidInput"),
            "{error}"
        );
        // A grant that may read the session gets its own session filled in.
        let waited = live
            .at(&session, &scratch)
            .dispatch("agents_waitFor", wait)
            .await
            .unwrap();
        assert!(waited.get("timedOut").is_some(), "{waited}");
    })
    .await;
}

/// Without a command, a restart reruns the running program's own command line, read from
/// /proc, for a pane another server started; and it refuses when that might not rerun it.
#[tokio::test]
#[ignore = "needs a real Rex server; set REX_MCP_LIVE=1"]
async fn a_pane_started_elsewhere_restarts_with_its_running_command() {
    let Some(live) = live() else { return };
    if !std::path::Path::new("/proc/self/cmdline").exists() {
        eprintln!("skipping: no /proc on this machine");
        return;
    }
    with_session(live, |live, session, scratch| async move {
        let other = live.at(&session, &scratch);
        for (label, args) in [
            ("dev", json!({ "command": ["sleep", "60"], "cwd": "/tmp" })),
            ("script", json!({ "command": ["sh", "-c", "sleep 60; :"] })),
            (
                "quick",
                json!({ "command": ["sh", "-c", "exit 3"], "keepOpen": true }),
            ),
            ("login", json!({})),
        ] {
            let mut args = args;
            args["sessionId"] = json!(session);
            args["label"] = json!(label);
            other.dispatch("blocks_splitBeside", args).await.unwrap();
        }
        live.full
            .dispatch(
                "terminals_waitForExit",
                json!({ "sessionId": session, "blockId": "quick", "timeoutMs": 10000 }),
            )
            .await
            .unwrap();

        let restarted = live
            .full
            .dispatch(
                "terminals_restart",
                json!({ "sessionId": session, "blockId": "dev" }),
            )
            .await
            .unwrap();
        // A program found on PATH reruns from where it was found, which the new pane's PATH
        // might not find first.
        let command = restarted["command"].as_array().unwrap();
        assert!(
            command[0]
                .as_str()
                .is_some_and(|p| p.starts_with('/') && p.ends_with("/sleep"))
                && command[1..] == [json!("60")]
                && restarted["commandFrom"] == "process",
            "{restarted}"
        );
        let process = live
            .full
            .dispatch(
                "terminals_process",
                json!({ "sessionId": session, "blockId": "dev" }),
            )
            .await
            .unwrap();
        assert_eq!(process["child"]["cwd"], "/tmp", "{process}");

        for (label, why) in [
            ("script", "runs a shell"),
            ("quick", "has exited"),
            ("login", "runs a shell"),
        ] {
            let error = live
                .full
                .dispatch(
                    "terminals_restart",
                    json!({ "sessionId": session, "blockId": label }),
                )
                .await
                .unwrap_err();
            assert!(
                error.message.contains("pass `command`") && error.message.contains(why),
                "{label}: {error}"
            );
        }
    })
    .await;
}

/// A restarted terminal takes the old one's place, label and zoom, keeps its directory while
/// its program runs, and hands back what an exited program printed.
#[tokio::test]
#[ignore = "needs a real Rex server; set REX_MCP_LIVE=1"]
async fn a_restarted_terminal_takes_the_old_ones_place() {
    let Some(live) = live() else { return };
    with_session(live, |live, session, scratch| async move {
        let call = |name: &'static str, args: Value| {
            let live = live.clone();
            Box::pin(async move { live.full.dispatch(name, args).await })
        };
        // Another server starts it, so this one doesn't know the directory it started in.
        let split = live
            .at(&session, &scratch)
            .dispatch(
                "blocks_splitBeside",
                json!({ "sessionId": session, "label": "dev", "placement": "right",
            "cwd": "/tmp", "command": ["sh", "-c", "echo first run; exit 4"], "keepOpen": true }),
            )
            .await
            .unwrap();
        let first = split["block_ids"][0].as_str().unwrap().to_owned();
        call(
            "terminals_waitForExit",
            json!({ "sessionId": session, "blockId": first, "timeoutMs": 10000 }),
        )
        .await
        .unwrap();

        // Its program exited, so its directory is gone: the call says to pass one.
        let error = call(
            "terminals_restart",
            json!({ "sessionId": session, "blockId": "dev",
            "script": "echo second run; sleep 60" }),
        )
        .await
        .unwrap_err();
        assert!(error.message.contains("cwd"), "{error}");

        let second = call(
            "terminals_restart",
            json!({ "sessionId": session, "blockId": "dev",
            "script": "echo second run; sleep 60", "cwd": "/tmp" }),
        )
        .await
        .unwrap();
        assert_eq!(
            (&second["previousExitCode"], &second["label"]),
            (&json!(4), &json!("dev")),
            "{second}"
        );
        assert!(
            second["previousOutput"]
                .as_str()
                .unwrap()
                .contains("first run"),
            "{second}"
        );
        let second_id = second["blockId"].as_str().unwrap().to_owned();
        call(
            "terminals_waitForOutput",
            json!({ "sessionId": session, "blockId": "dev",
            "match": "second run", "timeoutMs": 10000 }),
        )
        .await
        .unwrap();
        // The user's focus stays where it was.
        let view = call("sessions_view", json!({ "sessionId": session }))
            .await
            .unwrap();
        assert_eq!(
            view["windows"][0]["focused_block_id"],
            scratch.as_str(),
            "{view}"
        );

        // Running, it keeps its directory and zoom, and its program is stopped.
        call(
            "blocks_zoom",
            json!({ "sessionId": session, "blockId": "dev", "zoomed": true }),
        )
        .await
        .unwrap();
        let third = call(
            "terminals_restart",
            json!({ "sessionId": session, "blockId": "dev",
            "script": "pwd; sleep 60" }),
        )
        .await
        .unwrap();
        assert_eq!(third["previousExitCode"], Value::Null, "{third}");
        assert_eq!(third["previousBlockId"], second_id.as_str());
        let third_id = third["blockId"].as_str().unwrap().to_owned();
        let matched = call(
            "terminals_waitForOutput",
            json!({ "sessionId": session, "blockId": "dev",
            "match": "/tmp", "timeoutMs": 10000 }),
        )
        .await
        .unwrap();
        assert_eq!(matched["timedOut"], false, "{matched}");
        let view = call("sessions_view", json!({ "sessionId": session }))
            .await
            .unwrap();
        let zoomed: Vec<&Value> = view["windows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| &w["zoomed_block_id"])
            .collect();
        assert!(zoomed.contains(&&json!(third_id)), "{view}");
        let listed = call("sessions_listBlocks", json!({ "sessionId": session }))
            .await
            .unwrap();
        let ids: Vec<&str> = listed["blocks"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|b| b["block_id"].as_str())
            .collect();
        assert!(
            !ids.contains(&first.as_str()) && !ids.contains(&second_id.as_str()),
            "{listed}"
        );
        let labelled = listed["blocks"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|b| b["label"] == "dev")
            .count();
        assert_eq!(labelled, 1, "{listed}");
    })
    .await;
}

/// Found in review: Rex says nothing of a closed pane's label, so a label could answer for an
/// older pane after another pane took it and closed. The panes this server opens and closes
/// itself, for a fetch, a run or a restart, don't stop a label answering; a pane closed that
/// it doesn't know does, and the error gives the ID that still answers.
#[tokio::test]
#[ignore = "needs a real Rex server; set REX_MCP_LIVE=1"]
async fn a_closed_panes_label_answers_only_while_no_unknown_pane_has_closed_since() {
    let Some(live) = live() else { return };
    with_session(live, |live, session, scratch| async move {
        let call = |name: &'static str, args: Value| {
            let live = live.clone();
            Box::pin(async move { live.full.dispatch(name, args).await })
        };
        let gone = |label: &'static str| {
            let session = session.clone();
            async move {
                for _ in 0..50 {
                    let listed = call("sessions_listBlocks", json!({ "sessionId": session }))
                        .await
                        .unwrap();
                    let open = listed["blocks"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|b| b["label"] == label);
                    if !open {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                panic!("`{label}` didn't close");
            }
        };
        let split = call(
            "blocks_splitBeside",
            // A quick failure would keep it open.
            json!({ "sessionId": session, "anchorId": scratch, "label": "build",
            "command": ["true"] }),
        )
        .await
        .unwrap();
        let build = split["block_ids"][0].as_str().unwrap().to_owned();
        gone("build").await;

        // This server's own panes open and close.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let fetched = call(
            "tunnels_fetch",
            json!({ "sessionId": session, "port": port }),
        )
        .await
        .unwrap();
        assert_eq!(fetched["refused"], true, "{fetched}");
        call(
            "terminals_run",
            json!({ "sessionId": session, "anchorId": scratch, "script": "true",
            "timeoutMs": 10000 }),
        )
        .await
        .unwrap();
        call(
            "blocks_splitBeside",
            json!({ "sessionId": session, "anchorId": scratch, "label": "srv",
            "command": ["sleep", "60"], "keepOpen": true }),
        )
        .await
        .unwrap();
        call(
            "terminals_restart",
            json!({ "sessionId": session, "blockId": "srv" }),
        )
        .await
        .unwrap();
        let wait = json!({ "sessionId": session, "blockId": "build", "timeoutMs": 5000 });
        let exited = call("terminals_waitForExit", wait.clone()).await.unwrap();
        assert_eq!(exited["exit"]["exitCode"], 0, "{exited}");

        // Another server's pane closes: it may have had the label.
        live.at(&session, &scratch)
            .dispatch(
                "blocks_splitBeside",
                json!({ "sessionId": session, "label": "elsewhere", "command": ["true"] }),
            )
            .await
            .unwrap();
        gone("elsewhere").await;
        let error = call("terminals_waitForExit", wait).await.unwrap_err();
        assert!(error.is(rex_mcp_server::ErrorCode::RexNotFound), "{error}");
        assert!(error.message.contains(&build), "{error}");
        // By its ID, it still answers, even without the session, which Rex can't look up.
        let exited = call(
            "terminals_waitForExit",
            json!({ "blockId": build, "timeoutMs": 5000 }),
        )
        .await
        .unwrap();
        assert_eq!(exited["exit"]["exitCode"], 0, "{exited}");

        // Renamed elsewhere, a pane this server started is still open under another label:
        // its old label names nothing, so closing by it closes nothing.
        let split = call(
            "blocks_splitBeside",
            json!({ "sessionId": session, "anchorId": scratch, "label": "renamed",
            "command": ["sleep", "60"] }),
        )
        .await
        .unwrap();
        let renamed = split["block_ids"][0].as_str().unwrap().to_owned();
        live.at(&session, &scratch)
            .dispatch(
                "blocks_setLabel",
                json!({ "sessionId": session, "blockId": renamed, "label": "moved" }),
            )
            .await
            .unwrap();
        let error = call(
            "blocks_close",
            json!({ "sessionId": session, "blockId": "renamed" }),
        )
        .await
        .unwrap_err();
        assert!(error.is(rex_mcp_server::ErrorCode::RexNotFound), "{error}");
        let listed = call("sessions_listBlocks", json!({ "sessionId": session }))
            .await
            .unwrap();
        assert!(
            listed["blocks"]
                .as_array()
                .unwrap()
                .iter()
                .any(|b| b["block_id"] == renamed.as_str()),
            "{listed}"
        );
    })
    .await;
}

/// Found in review: the new pane opened while the old program still ran, so a server that
/// took a moment to let go of its port left its replacement unable to listen. The old
/// program now stops first; and when the new one then can't start, the error says so.
#[tokio::test]
#[ignore = "needs a real Rex server; set REX_MCP_LIVE=1"]
async fn a_restart_stops_the_old_program_before_starting_the_new_one() {
    let Some(live) = live() else { return };
    with_session(live, |live, session, scratch| async move {
        let call = |name: &'static str, args: Value| {
            let live = live.clone();
            Box::pin(async move { live.full.dispatch(name, args).await })
        };
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
            .to_string();
        // Holds its port for a second after it is told to stop.
        let server = "import signal, socket, sys, time\n\
                      s = socket.socket()\n\
                      s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n\
                      s.bind(('127.0.0.1', int(sys.argv[1])))\n\
                      s.listen()\n\
                      def stop(*_):\n    time.sleep(1)\n    sys.exit(0)\n\
                      signal.signal(signal.SIGHUP, stop)\n\
                      signal.signal(signal.SIGTERM, stop)\n\
                      print('listening', flush=True)\n\
                      while True:\n    s.accept()[0].close()\n";
        call(
            "blocks_splitBeside",
            json!({ "sessionId": session, "anchorId": scratch, "label": "slow",
            "placement": "right", "command": ["python3", "-c", server, port],
            "keepOpen": true, "focus": true }),
        )
        .await
        .unwrap();
        let listening = json!({ "sessionId": session, "blockId": "slow",
            "match": "listening", "timeoutMs": 10000 });
        let matched = call("terminals_waitForOutput", listening.clone())
            .await
            .unwrap();
        assert_eq!(matched["timedOut"], false, "{matched}");

        let restarted = call(
            "terminals_restart",
            json!({ "sessionId": session, "blockId": "slow" }),
        )
        .await
        .unwrap();
        let new = restarted["blockId"].as_str().unwrap().to_owned();
        let matched = call("terminals_waitForOutput", listening).await.unwrap();
        assert_eq!(matched["timedOut"], false, "{matched}");
        let exited = call(
            "terminals_waitForExit",
            json!({ "sessionId": session, "blockId": new, "timeoutMs": 1500 }),
        )
        .await
        .unwrap();
        assert_eq!(exited["timedOut"], true, "the new server exited: {exited}");
        // It had the focus, so its replacement has it; the placeholder is gone.
        let view = call("sessions_view", json!({ "sessionId": session }))
            .await
            .unwrap();
        assert_eq!(
            view["windows"][0]["focused_block_id"],
            new.as_str(),
            "{view}"
        );
        let panes = |listed: &Value| -> Vec<(String, String)> {
            listed["blocks"]
                .as_array()
                .unwrap()
                .iter()
                .map(|b| {
                    let text = |key: &str| b[key].as_str().unwrap_or_default().to_owned();
                    (text("flavor"), text("label"))
                })
                .collect()
        };
        let listed = call("sessions_listBlocks", json!({ "sessionId": session }))
            .await
            .unwrap();
        let listed = panes(&listed);
        assert!(
            listed.iter().all(|(flavor, _)| flavor.contains("terminal")),
            "{listed:?}"
        );
        assert_eq!(
            listed.iter().filter(|(_, label)| label == "slow").count(),
            1,
            "{listed:?}"
        );

        // A program that can't start: the old one is stopped all the same, and nothing is
        // left in its place.
        let error = call(
            "terminals_restart",
            json!({ "sessionId": session, "blockId": "slow", "shell": "none",
            "command": ["rex-mcp-no-such-program"] }),
        )
        .await
        .unwrap_err();
        assert!(
            error.is(rex_mcp_server::ErrorCode::RexProgramNotFound),
            "{error}"
        );
        assert!(error.message.contains("stopped first"), "{error}");
        assert_eq!(
            error.details["command"],
            json!(["rex-mcp-no-such-program"]),
            "{error:?}"
        );
        let listed = call("sessions_listBlocks", json!({ "sessionId": session }))
            .await
            .unwrap();
        let listed = panes(&listed);
        assert_eq!(listed.len(), 1, "only the scratch pane: {listed:?}");
    })
    .await;
}

/// Found in use: `/new` changes no state, so `agents_act` waited 15 s to confirm it and the
/// calling script ran out of time.
#[tokio::test]
#[ignore = "needs a real Rex server; set REX_MCP_LIVE=1"]
async fn a_slash_command_is_confirmed_by_the_screen_without_waiting_out_the_window() {
    let Some(live) = live() else { return };
    with_session(live, |live, session, _| async move {
        let fake = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/fake_agent.sh");
        let call = |name: &'static str, args: Value| {
            let live = live.clone();
            Box::pin(async move {
                live.full
                    .dispatch(name, args)
                    .await
                    .unwrap_or_else(|e| panic!("{name}: {e}"))
            })
        };
        let started = call(
            "agents_start",
            json!({ "sessionId": session, "command": ["sh", fake], "label": "agent-slash" }),
        )
        .await;
        let a = started["agent"]["blockId"].as_str().unwrap().to_owned();

        let begun = std::time::Instant::now();
        let acted = call(
            "agents_act",
            json!({ "sessionId": session, "blockId": a, "paste": "/new", "finish": true,
                    "settleMs": 0, "timeoutMs": 30000 }),
        )
        .await;
        assert_eq!(
            (acted["sent"].as_bool(), acted["confirmed"].as_bool()),
            (Some(true), Some(true)),
            "{acted}"
        );
        assert_eq!(acted["finished"], true, "it started no turn: {acted}");
        assert!(
            begun.elapsed() < std::time::Duration::from_secs(6),
            "{:?}",
            begun.elapsed()
        );

        // `expect: []` says the same of any input.
        let acted = call(
            "agents_act",
            json!({ "sessionId": session, "blockId": a, "paste": "/new", "expect": [],
                    "settleMs": 0, "timeoutMs": 30000 }),
        )
        .await;
        assert_eq!(acted["confirmed"], true, "{acted}");

        // One that starts a turn is waited for, like a prompt.
        let reviewed = call(
            "agents_act",
            json!({ "sessionId": session, "blockId": a, "paste": "/review", "finish": true,
                    "settleMs": 0, "timeoutMs": 30000 }),
        )
        .await;
        assert_eq!(
            (
                reviewed["confirmed"].as_bool(),
                reviewed["finished"].as_bool()
            ),
            (Some(true), Some(true)),
            "{reviewed}"
        );
        let tail = call(
            "terminals_readTail",
            json!({ "sessionId": session, "blockId": a, "trim": true }),
        )
        .await;
        assert!(tail.to_string().contains("REPLY: /review"), "{tail}");

        // Found against Claude Code: /clear goes to working, then back to idle, and `finish`
        // waited out its whole timeout for a done that never came.
        let begun = std::time::Instant::now();
        let reset = call(
            "agents_act",
            json!({ "sessionId": session, "blockId": a, "paste": "/reset", "finish": true,
                    "settleMs": 0, "timeoutMs": 30000 }),
        )
        .await;
        assert_eq!(
            (reset["confirmed"].as_bool(), reset["finished"].as_bool()),
            (Some(true), Some(true)),
            "{reset}"
        );
        assert_eq!(reset["agent"]["state"], "idle", "{reset}");
        assert!(
            begun.elapsed() < std::time::Duration::from_secs(6),
            "{:?}",
            begun.elapsed()
        );

        // A turn that shows a moment late is still waited for.
        let slow = call(
            "agents_act",
            json!({ "sessionId": session, "blockId": a, "paste": "/slow", "finish": true,
                    "settleMs": 0, "timeoutMs": 30000 }),
        )
        .await;
        assert_eq!(
            (slow["finished"].as_bool(), &slow["agent"]["state"]),
            (Some(true), &json!("done")),
            "{slow}"
        );
        let tail = call(
            "terminals_readTail",
            json!({ "sessionId": session, "blockId": a, "trim": true }),
        )
        .await;
        assert!(tail.to_string().contains("REPLY: /slow"), "{tail}");
    })
    .await;
}

#[tokio::test]
#[ignore = "needs a real Rex server; set REX_MCP_LIVE=1"]
async fn a_dropped_run_still_closes_its_pane_once_the_program_exits() {
    let Some(live) = live() else { return };
    with_session(live, |live, session, _| async move {
        let count = |live: Arc<Live>, session: String| async move {
            let listed = live
                .full
                .dispatch("sessions_listBlocks", json!({ "sessionId": session }))
                .await
                .expect("list blocks");
            listed["blocks"].as_array().map_or(0, Vec::len)
        };
        let before = count(live.clone(), session.clone()).await;
        // Dropped while the program runs, as when a sibling call in a script throws.
        let run = live.full.dispatch(
            "terminals_run",
            json!({ "sessionId": session, "script": "sleep 1", "newWindow": true, "timeoutMs": 30000 }),
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(400), run)
                .await
                .is_err(),
            "the run finished before it could be dropped"
        );
        assert!(count(live.clone(), session.clone()).await > before, "the pane opened");
        for _ in 0..50 {
            if count(live.clone(), session.clone()).await == before {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("the dropped run's pane was never closed");
    })
    .await;
}

/// Input an agent never takes (a paste into a TUI that wasn't ready) comes back unconfirmed
/// within seconds, not after the whole timeout.
#[tokio::test]
#[ignore = "needs a real Rex server; set REX_MCP_LIVE=1"]
async fn input_an_agent_never_takes_is_reported_unconfirmed_without_waiting_out_the_timeout() {
    let Some(live) = live() else { return };
    with_session(live, |live, session, _| async move {
        // Reports idle once, then ignores everything.
        let deaf = r"printf '\033]7501;state=idle:app=deaf-agent\033\\'; exec sleep 120";
        let started = live
            .full
            .dispatch(
                "agents_start",
                json!({ "sessionId": session, "command": ["sh", "-c", deaf] }),
            )
            .await
            .expect("start");
        assert_eq!(started["agent"]["state"], "idle", "{started}");
        let block = started["agent"]["blockId"].as_str().unwrap().to_owned();
        let begun = std::time::Instant::now();
        let acted = live
            .full
            .dispatch(
                "agents_act",
                json!({ "sessionId": session, "blockId": block, "paste": "hello",
                        "finish": true, "timeoutMs": 120000 }),
            )
            .await
            .expect("act");
        let took = begun.elapsed();
        assert_eq!(
            (&acted["sent"], &acted["confirmed"], &acted["finished"]),
            (&json!(true), &json!(false), &json!(false)),
            "{acted}"
        );
        assert!(
            took > Duration::from_secs(14) && took < Duration::from_secs(30),
            "{took:?}"
        );
    })
    .await;
}

/// A plain terminal that exits isn't an agent: a session-wide wait for agents to exit
/// ignores it.
#[tokio::test]
#[ignore = "needs a real Rex server; set REX_MCP_LIVE=1"]
async fn a_plain_terminal_exiting_is_not_an_agent_exiting() {
    let Some(live) = live() else { return };
    with_session(live, |live, session, _| async move {
        let wait = live.full.dispatch(
            "agents_waitFor",
            json!({ "sessionId": session, "states": ["exited"], "timeoutMs": 4000 }),
        );
        let run = async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            live.full
                .dispatch(
                    "terminals_run",
                    json!({ "sessionId": session, "script": "sleep 0.5", "newWindow": true,
                            "keepOpen": true, "timeoutMs": 10000 }),
                )
                .await
        };
        let (waited, ran) = tokio::join!(wait, run);
        assert_eq!(ran.expect("run")["exitCode"], 0);
        let waited = waited.expect("wait");
        assert_eq!(waited["timedOut"], true, "{waited}");
    })
    .await;
}

/// Each fix from the 12-03 usage report, against a real Rex. The scratch session's terminal is
/// the caller's own pane (`here`).
#[tokio::test]
#[ignore = "needs a real Rex server; set REX_MCP_LIVE=1"]
async fn fixes_from_real_use_hold_against_rex() {
    let Some(live) = live() else { return };
    with_session(live, |live, session, block| async move {
        let me = live.at(&session, &block);

        // A session made with a label alone has a terminal, IDs come back in camelCase too,
        // and a run in a windowless session opens a window for itself.
        let label = format!("rex-mcp-live-{}", uuid::Uuid::new_v4().simple());
        let plain = me
            .dispatch("sessions_create", json!({ "label": label }))
            .await
            .unwrap();
        let bare = me
            .dispatch(
                "sessions_create",
                json!({ "label": format!("{label}-bare"), "initialWindows": [] }),
            )
            .await
            .unwrap();
        // Clean up by Rex's own field, so a missing copy fails the test without leaking.
        let scratch = [plain["session_id"].clone(), bare["session_id"].clone()];
        let checks = async {
            assert_eq!(plain["sessionId"], plain["session_id"], "{plain}");
            assert!(
                plain.pointer("/initial_windows/0/blockIds/0").is_some(),
                "{plain}"
            );
            let run = me
                .dispatch(
                    "terminals_run",
                    json!({ "sessionId": bare["session_id"], "script": "echo ran-alone", "timeoutMs": 20000 }),
                )
                .await
                .unwrap();
            assert_eq!(run["exitCode"], 0, "{run}");
            assert!(run["output"].as_str().unwrap().contains("ran-alone"), "{run}");
        };
        let outcome = futures_util::FutureExt::catch_unwind(std::panic::AssertUnwindSafe(checks)).await;
        for id in scratch.iter().filter(|id| id.is_string()) {
            let _ = live
                .full
                .dispatch("sessions_destroy", json!({ "sessionId": id }))
                .await;
        }
        if let Err(panic) = outcome {
            std::panic::resume_unwind(panic);
        }

        // Leaving out sessionId acts on your own session, or on the named block's.
        let run = me
            .dispatch("terminals_run", json!({ "script": "echo from-here", "timeoutMs": 20000 }))
            .await
            .unwrap();
        assert!(run["output"].as_str().unwrap().contains("from-here"), "{run}");
        live.full
            .dispatch("terminals_readTail", json!({ "blockId": block }))
            .await
            .expect("a full block ID names its session");
        let destroy = me.dispatch("sessions_destroy", json!({})).await.unwrap_err();
        assert!(destroy.is(rex_mcp_server::ErrorCode::RexInvalidInput), "{destroy}");

        // Several file reads at once all finish.
        let reads = futures_util::future::join_all((0..4).map(|_| {
            me.dispatch(
                "terminals_readFile",
                json!({ "blockId": block, "path": "hello.txt" }),
            )
        }))
        .await;
        for read in reads {
            assert_eq!(read.unwrap()["content"], "hello from rex-mcp\n");
        }

        // Data operations on one pane at once share its data connection (fixed in 0.2.1).
        let mark = me
            .dispatch("terminals_writeLine", json!({ "blockId": block, "text": "echo concurrent-ok" }))
            .await
            .unwrap();
        let (matched, followed, tail) = tokio::join!(
            me.dispatch(
                "terminals_waitForOutput",
                json!({ "blockId": block, "since": mark["markId"],
                        "match": { "type": "substring", "value": "concurrent-ok" }, "timeoutMs": 10000 }),
            ),
            me.dispatch("terminals_follow", json!({ "blockId": block, "timeoutMs": 2000 })),
            me.dispatch("terminals_readTail", json!({ "blockId": block })),
        );
        assert_eq!(matched.unwrap()["timedOut"], false);
        followed.unwrap();
        tail.unwrap();

        // Labels, resizing and closing take the documented arguments (fixed in 0.2.1).
        let split = me
            .dispatch("blocks_splitBeside", json!({ "anchorId": block, "placement": "right" }))
            .await
            .unwrap();
        let pane = split["blockIds"][0].as_str().unwrap().to_owned();
        let view = me.dispatch("sessions_view", json!({})).await.unwrap();
        let window = view["windows"][0]["windowId"].clone();
        me.dispatch("windows_setLabel", json!({ "windowId": window, "label": "live-window" }))
            .await
            .unwrap();
        me.dispatch("blocks_setLabel", json!({ "blockId": pane, "label": "live-pane" }))
            .await
            .unwrap();
        me.dispatch(
            "blocks_resize",
            json!({ "direction": "horizontal", "beforeBlockId": block, "afterBlockId": pane, "ratio": 0.6 }),
        )
        .await
        .unwrap();
        me.dispatch("blocks_close", json!({ "blockId": "live-pane" }))
            .await
            .unwrap();
    })
    .await;
}
