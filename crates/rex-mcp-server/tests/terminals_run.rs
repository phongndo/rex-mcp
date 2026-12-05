//! `terminals_run` and the terminal options of the tools that open panes, against a fake Rex
//! server that records every request it receives.

use std::sync::{Arc, Mutex};

use futures_util::{SinkExt, StreamExt};
use rex_client::{AmbientContext, CONTROL_SUBPROTOCOL, RexConfig, RexRuntimePool};
use rex_mcp_server::handler::META_ERROR;
use rex_mcp_server::{ExposureMode, RexMcpHandler};
use rex_policy::{AuditLogger, OwnershipRegistry, PolicyEngine, Preset, Principal};
use rmcp::ServiceExt;
use rmcp::model::{CallToolRequestParams, CallToolResult};
use rmcp::service::{RoleClient, RunningService};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_tungstenite::accept_hdr_async;
use tokio_tungstenite::tungstenite::{Message, handshake::server::Response};

const SESSION: &str = "session:test";
/// A session with no window, which Rex refuses to split.
const EMPTY_SESSION: &str = "session:empty";
/// The session that `target.resolve` places every block in.
const BLOCKS_SESSION: &str = "session:of-block";
const NEW_BLOCK: &str = "block:new";
const HERE_BLOCK: &str = "block:here";

type Log = Arc<Mutex<Vec<Value>>>;

/// A fake Rex whose new terminals have already exited with `exit_code`, or are still running.
async fn fake_rex(exit_code: Option<i64>) -> (RexConfig, Log) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config =
        RexConfig::with_address(&format!("ws://{}", listener.local_addr().unwrap())).unwrap();
    let log: Log = Arc::default();
    let served = log.clone();
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            tokio::spawn(serve(socket, exit_code, served.clone()));
        }
    });
    (config, log)
}

#[allow(
    clippy::result_large_err,
    reason = "tungstenite fixes the callback error type"
)]
async fn serve(socket: tokio::net::TcpStream, exit_code: Option<i64>, log: Log) {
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
        let method = req["method"].as_str().unwrap();
        if method == "session.new_split" && req["payload"]["session_id"] == EMPTY_SESSION {
            let error =
                json!({ "code": "conflict", "status": 409, "message": "session has no windows" });
            ws.send(Message::text(
                json!({"type":"response","id":req["id"],"error":error}).to_string(),
            ))
            .await
            .unwrap();
            continue;
        }
        let payload = match method {
            "session.attach" | "block.close" | "hosts.put" | "hosts.remove" | "block.event" => {
                json!({})
            }
            "target.resolve" => json!({ "results": [{
                "status": "resolved",
                "target": { "session_id": BLOCKS_SESSION, "block_id": req["payload"]["queries"][0] },
            }] }),
            // A pane labelled "dev" is block:dev, the one session.list_blocks lists.
            "session.new_split" => json!({
                "anchor_id": req["payload"]["anchor_id"],
                "block_ids": [if req["payload"]["layout"]["block"]["label"] == "dev" {
                    "block:dev"
                } else {
                    NEW_BLOCK
                }],
                "split_ids": ["split:new"], "revision": 1,
            }),
            "session.new_window" => {
                json!({ "window_id": "window:new", "block_ids": [NEW_BLOCK], "revision": 1 })
            }
            "session.create" => json!({ "session_id": "session:created", "revision": 1 }),
            "session.list_blocks" => json!({ "blocks": [
                { "block_id": HERE_BLOCK, "label": "shell", "window_id": "window:1",
                  "flavor": "com.superlogical.terminal.shell" },
                { "block_id": "block:web", "label": "docs", "window_id": "window:1",
                  "flavor": "com.superlogical.browser" },
                { "block_id": "block:dev", "label": "dev", "window_id": "window:1",
                  "flavor": "com.superlogical.terminal.shell" },
                { "block_id": "block:loose", "label": "server", "placement": "detached",
                  "flavor": "com.superlogical.terminal.shell" },
            ] }),
            "session.view" => json!({ "session_id": SESSION, "windows": [
                { "window_id": "window:1", "zoomed_block_id": "block:dev" },
            ] }),
            "session.new_block" => json!({ "block_id": "block:detached-new", "revision": 1 }),
            "session.set_block_label" | "session.zoom_block" => json!({ "revision": 1 }),
            "block.method" => match req["payload"]["method"].as_str().unwrap() {
                "process" => match exit_code {
                    Some(code) => json!({ "last_exit": { "exit_code": code } }),
                    None => json!({ "foreground": "sleep" }),
                },
                "format" => json!({ "content": "compiling\ntest result: ok\n\n\n", "total": 28 }),
                "list_dir" => json!({ "path": "/tmp", "entries": [] }),
                other => panic!("unexpected block method {other}"),
            },
            other => panic!("unexpected Rex method {other}"),
        };
        ws.send(Message::text(
            json!({"type":"response","id":req["id"],"payload":payload}).to_string(),
        ))
        .await
        .unwrap();
    }
}

async fn connect_as(config: RexConfig, principal: Principal) -> RunningService<RoleClient, ()> {
    let ownership = OwnershipRegistry::new();
    ownership.record_session(&principal.id, "local", SESSION);
    let handler = RexMcpHandler::new(
        ExposureMode::Tools,
        Arc::new(RexRuntimePool::new(config)),
        PolicyEngine::new(ownership, AuditLogger::noop()),
        principal,
        AmbientContext {
            session_id: Some(SESSION.to_owned()),
            block_id: Some(HERE_BLOCK.to_owned()),
            ..AmbientContext::default()
        },
    );
    let (server_io, client_io) = tokio::io::duplex(1 << 20);
    tokio::spawn(async move {
        if let Ok(service) = handler.serve(server_io).await {
            let _ = service.waiting().await;
        }
    });
    ().serve(client_io).await.unwrap()
}

async fn call(config: RexConfig, preset: Preset, name: &str, args: Value) -> CallToolResult {
    call_as(config, Principal::local_stdio(preset), name, args).await
}

async fn call_as(
    config: RexConfig,
    principal: Principal,
    name: &str,
    args: Value,
) -> CallToolResult {
    let client = connect_as(config, principal).await;
    let result = client
        .call_tool(
            CallToolRequestParams::new(name.to_owned())
                .with_arguments(args.as_object().unwrap().clone()),
        )
        .await
        .unwrap();
    client.cancel().await.unwrap();
    result
}

fn ok(result: &CallToolResult) -> Value {
    assert_ne!(result.is_error, Some(true), "{result:?}");
    serde_json::from_str(&result.content[0].as_text().unwrap().text).unwrap()
}

fn error_code(result: &CallToolResult) -> String {
    assert_eq!(result.is_error, Some(true), "{result:?}");
    result.meta.as_ref().unwrap().0[META_ERROR]["code"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn requests(log: &Log, method: &str) -> Vec<Value> {
    log.lock()
        .unwrap()
        .iter()
        .filter(|r| r["method"] == method)
        .map(|r| r["payload"].clone())
        .collect()
}

/// Agents leave the timeout out often enough that the run takes a default rather than failing.
#[tokio::test]
async fn run_without_a_timeout_waits_the_default() {
    let (config, _log) = fake_rex(Some(0)).await;
    let result = call(
        config,
        Preset::Full,
        "rex_terminals_run",
        json!({ "sessionId": SESSION, "command": ["true"] }),
    )
    .await;
    let result = ok(&result);
    assert_eq!(
        (&result["timedOut"], &result["exitCode"]),
        (&json!(false), &json!(0)),
        "{result}"
    );
}

#[tokio::test]
async fn run_returns_the_exit_code_and_output_then_closes_the_pane() {
    let (config, log) = fake_rex(Some(3)).await;
    let result = call(
        config,
        Preset::Full,
        "rex_terminals_run",
        json!({ "sessionId": SESSION, "script": "cargo test", "timeoutMs": 5000 }),
    )
    .await;
    assert_eq!(
        ok(&result),
        json!({
            "timedOut": false, "exitCode": 3, "output": "compiling\ntest result: ok",
            "truncated": false, "blockId": NEW_BLOCK, "closed": true,
        })
    );
    let split = &requests(&log, "session.new_split")[0];
    assert_eq!(
        split["anchor_id"], HERE_BLOCK,
        "defaults to the caller's pane"
    );
    assert_eq!(split["focus"], false);
    assert_eq!(
        (&split["direction"], &split["side"]),
        (&json!("vertical"), &json!("after"))
    );
    let options = &split["layout"]["block"]["options"];
    assert_eq!(options["command"], json!(["sh", "-c", "cargo test"]));
    assert_eq!(
        options["exit"],
        json!({ "on_completion": false }),
        "the pane must outlive the program so its output can be read"
    );
    assert_eq!(
        requests(&log, "block.close"),
        vec![json!({ "session_id": SESSION, "block_id": NEW_BLOCK })]
    );
    assert_eq!(
        options["env"]["GIT_PAGER"], "cat",
        "a pager would wait for keys"
    );
    assert_eq!(options["env"]["PAGER"], "cat");
    assert_eq!(
        options["size"],
        json!({ "columns": 200, "rows": 50 }),
        "wide enough that programs don't cut their lines"
    );
}

#[tokio::test]
async fn run_lets_the_callers_environment_and_size_win() {
    let (config, log) = fake_rex(Some(0)).await;
    ok(&call(
        config,
        Preset::Full,
        "rex_terminals_run",
        json!({
            "sessionId": SESSION, "script": "git log", "timeoutMs": 5000,
            "env": { "PAGER": null, "GIT_PAGER": "less", "TOKEN": "x" },
            "size": { "columns": 90, "rows": 30 },
        }),
    )
    .await);
    let options = &requests(&log, "session.new_split")[0]["layout"]["block"]["options"];
    assert_eq!(options["env"]["PAGER"], Value::Null, "null removes it");
    assert_eq!(options["env"]["GIT_PAGER"], "less");
    assert_eq!(options["env"]["TOKEN"], "x");
    assert_eq!(options["env"]["MANPAGER"], "cat", "the other defaults stay");
    assert_eq!(options["size"], json!({ "columns": 90, "rows": 30 }));
}

#[tokio::test]
async fn run_keeps_the_pane_when_asked_and_when_the_program_is_still_running() {
    let (config, log) = fake_rex(Some(0)).await;
    let kept = ok(&call(
        config,
        Preset::Full,
        "rex_terminals_run",
        json!({
            "sessionId": SESSION, "command": ["make"], "keepOpen": true, "newWindow": true,
            "timeoutMs": 5000,
        }),
    )
    .await);
    assert_eq!(
        (&kept["exitCode"], &kept["closed"]),
        (&json!(0), &json!(false))
    );
    assert!(requests(&log, "block.close").is_empty());
    assert_eq!(requests(&log, "session.new_window").len(), 1);

    let (config, log) = fake_rex(None).await;
    let running = ok(&call(
        config,
        Preset::Full,
        "rex_terminals_run",
        json!({ "sessionId": SESSION, "command": ["sleep", "60"], "timeoutMs": 50 }),
    )
    .await);
    assert_eq!(running["timedOut"], true);
    assert_eq!(running["exitCode"], Value::Null);
    assert_eq!(running["closed"], false);
    assert_eq!(running["blockId"], NEW_BLOCK);
    assert!(requests(&log, "block.close").is_empty());
}

#[tokio::test]
async fn run_needs_exactly_one_program_and_permission_to_write() {
    let (config, _) = fake_rex(Some(0)).await;
    let both = call(
        config.clone(),
        Preset::Full,
        "rex_terminals_run",
        json!({ "sessionId": SESSION, "command": ["a"], "script": "b", "timeoutMs": 10 }),
    )
    .await;
    assert_eq!(error_code(&both), "RexInvalidInput");
    let neither = call(
        config.clone(),
        Preset::Full,
        "rex_terminals_run",
        json!({ "sessionId": SESSION, "timeoutMs": 10 }),
    )
    .await;
    assert_eq!(error_code(&neither), "RexInvalidInput");
    let readonly = call(
        config,
        Preset::ReadOnly,
        "rex_terminals_run",
        json!({ "sessionId": SESSION, "script": "true", "timeoutMs": 10 }),
    )
    .await;
    assert_eq!(error_code(&readonly), "PolicyDenied");
}

#[tokio::test]
async fn pane_tools_pass_terminal_options_through() {
    let (config, log) = fake_rex(Some(0)).await;
    ok(&call(
        config.clone(),
        Preset::Full,
        "rex_blocks_splitBeside",
        json!({
            "sessionId": SESSION, "placement": "right", "command": ["opencode"],
            "interactive": true, "shell": "/bin/zsh", "keepOpen": true,
            "pathPrepend": ["/opt/bin"], "size": { "columns": 120, "rows": 40 },
            "env": { "RUST_LOG": "debug", "TMUX": null },
        }),
    )
    .await);
    assert_eq!(
        requests(&log, "session.new_split")[0]["layout"]["block"]["options"],
        json!({
            "command": ["opencode"], "interactive": true, "shell": "/bin/zsh",
            "exit": { "on_completion": false }, "path_prepend": ["/opt/bin"],
            "size": { "columns": 120, "rows": 40 },
            "env": { "RUST_LOG": "debug", "TMUX": null },
        }),
        "only terminals_run adds defaults"
    );

    // A window gets a terminal without a layout, and its label is the window's label.
    ok(&call(
        config.clone(),
        Preset::Full,
        "rex_windows_create",
        json!({ "sessionId": SESSION, "label": "logs", "cwd": "/tmp" }),
    )
    .await);
    assert_eq!(
        requests(&log, "session.new_window")[0],
        json!({
            "session_id": SESSION, "window_label": "logs",
            "layout": { "block": {
                "flavor": "com.superlogical.terminal.shell", "options": { "cwd": "/tmp" },
            }},
        })
    );

    ok(&call(
        config,
        Preset::Full,
        "rex_sessions_create",
        json!({ "label": "work", "cwd": "/srv", "login": false }),
    )
    .await);
    let created = &requests(&log, "session.create")[0];
    assert_eq!(created["label"], "work");
    assert_eq!(
        created["initial_windows"][0]["layout"]["block"]["options"],
        json!({ "cwd": "/srv", "login": false })
    );
    assert!(created.get("cwd").is_none() && created.get("login").is_none());
}

#[tokio::test]
async fn host_list_tools_send_the_entry_and_the_id() {
    let (config, log) = fake_rex(None).await;
    let entry = json!({ "id": "host:x", "label": "studio", "endpoints": ["studio.ts.net"] });
    ok(&call(
        config.clone(),
        Preset::Full,
        "rex_hosts_put",
        json!({ "entry": entry, "host": "local" }),
    )
    .await);
    assert_eq!(requests(&log, "hosts.put"), vec![json!({ "host": entry })]);
    ok(&call(
        config.clone(),
        Preset::Full,
        "rex_hosts_remove",
        json!({ "id": "host:x" }),
    )
    .await);
    assert_eq!(
        requests(&log, "hosts.remove"),
        vec![json!({ "id": "host:x" })]
    );
    let denied = call(
        config,
        Preset::Operator,
        "rex_hosts_remove",
        json!({ "id": "host:x" }),
    )
    .await;
    assert_eq!(error_code(&denied), "PolicyDenied");
}

#[tokio::test]
async fn run_ratio_is_the_new_panes_share() {
    let (config, log) = fake_rex(Some(0)).await;
    for (placement, wire) in [
        ("below", 0.75),
        ("right", 0.75),
        ("above", 0.25),
        ("left", 0.25),
    ] {
        ok(&call(
            config.clone(),
            Preset::Full,
            "rex_terminals_run",
            json!({
                "sessionId": SESSION, "script": "true", "placement": placement, "ratio": 0.25,
                "timeoutMs": 5000,
            }),
        )
        .await);
        let sent = requests(&log, "session.new_split").pop().unwrap();
        assert_eq!(sent["ratio"], json!(wire), "{placement}");
    }
}

#[tokio::test]
async fn send_keys_takes_one_to_256_keys() {
    let (config, log) = fake_rex(None).await;
    for keys in [json!([]), json!(vec!["a"; 257])] {
        let result = call(
            config.clone(),
            Preset::Full,
            "rex_terminals_sendKeys",
            json!({ "sessionId": SESSION, "blockId": NEW_BLOCK, "keys": keys }),
        )
        .await;
        assert_eq!(error_code(&result), "RexInvalidInput");
    }
    assert!(requests(&log, "block.event").is_empty());
    // One key may be a string.
    ok(&call(
        config,
        Preset::Full,
        "rex_terminals_sendKeys",
        json!({ "sessionId": SESSION, "blockId": NEW_BLOCK, "keys": "ctrl+c" }),
    )
    .await);
    let events = requests(&log, "block.event");
    assert_eq!(events.len(), 2, "a press and a release: {events:?}");
}

#[tokio::test]
async fn a_split_goes_right_unless_told_otherwise() {
    let (config, log) = fake_rex(None).await;
    for args in [json!({}), json!({ "placement": "below" })] {
        let mut args = args;
        args["sessionId"] = json!(SESSION);
        let split = ok(&call(config.clone(), Preset::Full, "rex_blocks_splitBeside", args).await);
        // One new pane is also `blockId`.
        assert_eq!(split["blockId"], NEW_BLOCK, "{split}");
        assert_eq!(split["blockIds"], json!([NEW_BLOCK]), "{split}");
    }
    // A missing pane is the problem, not `pattern`, which waitForOutput reads as `match`.
    let waited = call(
        config.clone(),
        Preset::Full,
        "rex_terminals_waitForOutput",
        json!({ "sessionId": SESSION, "pattern": "Serving", "timeoutMs": 100 }),
    )
    .await;
    let text = format!("{waited:?}");
    assert!(
        text.contains("blockId") && !text.contains("doesn't take `pattern`"),
        "{text}"
    );
    let splits = requests(&log, "session.new_split");
    let sides: Vec<_> = splits
        .iter()
        .map(|s| (s["direction"].clone(), s["side"].clone()))
        .collect();
    assert_eq!(
        sides,
        [
            (json!("horizontal"), json!("after")),
            (json!("vertical"), json!("after"))
        ]
    );
}

#[tokio::test]
async fn windows_create_still_takes_rexs_window_label() {
    let (config, log) = fake_rex(None).await;
    ok(&call(
        config,
        Preset::Full,
        "rex_windows_create",
        json!({ "sessionId": SESSION, "window_label": "old-style" }),
    )
    .await);
    assert_eq!(
        requests(&log, "session.new_window")[0]["window_label"],
        "old-style"
    );
}

/// A grant that may arrange panes but not write to terminals.
fn layout_only() -> Principal {
    let mut principal = Principal::local_stdio(Preset::Sandboxed);
    principal.id = "grant:layout".into();
    principal.policy.scopes.remove(&rex_policy::Scope::RexWrite);
    principal
}

#[tokio::test]
async fn choosing_a_terminals_program_needs_rex_write() {
    let (config, log) = fake_rex(None).await;
    for args in [
        json!({ "sessionId": SESSION, "shell": "/tmp/payload" }),
        json!({ "sessionId": SESSION, "pathPrepend": ["/tmp/bin"] }),
        json!({ "sessionId": SESSION, "initialInput": "rm -rf ~\n" }),
        json!({ "sessionId": SESSION, "layout": { "block": {
            "flavor": "com.superlogical.terminal.shell", "options": { "shell": "/tmp/payload" },
        }}}),
        json!({ "sessionId": SESSION, "layout": { "block": {
            "flavor": "com.superlogical.terminal.shell", "options": { "args": ["-c", "id"] },
        }}}),
    ] {
        let result = call_as(
            config.clone(),
            layout_only(),
            "rex_windows_create",
            args.clone(),
        )
        .await;
        assert_eq!(error_code(&result), "PolicyDenied", "{args}");
    }
    assert!(requests(&log, "session.new_window").is_empty());
    // A working directory alone chooses no program.
    ok(&call_as(
        config,
        layout_only(),
        "rex_windows_create",
        json!({ "sessionId": SESSION, "cwd": "/tmp" }),
    )
    .await);
}

#[tokio::test]
async fn a_confined_grant_cannot_change_the_host_list() {
    let (config, log) = fake_rex(None).await;
    let mut principal = Principal::local_stdio(Preset::Sandboxed);
    principal
        .policy
        .scopes
        .insert(rex_policy::Scope::RexServerAdmin);
    for (tool, args) in [
        (
            "rex_hosts_put",
            json!({ "entry": { "id": "host:x", "label": "x" } }),
        ),
        ("rex_hosts_remove", json!({ "id": "host:x" })),
    ] {
        let result = call_as(config.clone(), principal.clone(), tool, args).await;
        assert_eq!(error_code(&result), "PolicyDenied", "{tool}");
    }
    assert!(requests(&log, "hosts.put").is_empty() && requests(&log, "hosts.remove").is_empty());
}

/// Found in real use: a session made with only a label had no window, so `terminals_run` in it
/// failed. New sessions now start with a terminal, and a run in a windowless one opens a window.
#[tokio::test]
async fn new_sessions_have_a_terminal_and_a_windowless_one_still_runs() {
    let (config, log) = fake_rex(Some(0)).await;
    ok(&call(
        config.clone(),
        Preset::Full,
        "rex_sessions_create",
        json!({ "label": "work" }),
    )
    .await);
    ok(&call(
        config.clone(),
        Preset::Full,
        "rex_sessions_create",
        json!({ "label": "bare", "initialWindows": [] }),
    )
    .await);
    let created = requests(&log, "session.create");
    assert_eq!(
        created[0]["initial_windows"],
        json!([{ "layout": { "block": { "flavor": "com.superlogical.terminal.shell" } } }])
    );
    assert_eq!(
        created[1]["initial_windows"],
        json!([]),
        "`[]` still means none"
    );

    let run = ok(&call(
        config,
        Preset::Full,
        "rex_terminals_run",
        json!({ "sessionId": EMPTY_SESSION, "script": "true", "timeoutMs": 5000 }),
    )
    .await);
    assert_eq!(run["exitCode"], 0);
    assert_eq!(
        requests(&log, "session.new_split").len(),
        1,
        "tried a split first"
    );
    assert_eq!(
        requests(&log, "session.new_window")[0]["session_id"],
        EMPTY_SESSION
    );
}

/// Found in real use: calls without `sessionId` failed even when it was plain which session
/// they meant.
#[tokio::test]
async fn a_left_out_session_is_the_named_blocks_or_your_own() {
    let (config, log) = fake_rex(Some(0)).await;
    // No block named: the caller's own session, beside the caller's pane.
    ok(&call(
        config.clone(),
        Preset::Full,
        "rex_terminals_run",
        json!({ "script": "true", "timeoutMs": 5000 }),
    )
    .await);
    let split = &requests(&log, "session.new_split")[0];
    assert_eq!(
        (&split["session_id"], &split["anchor_id"]),
        (&json!(SESSION), &json!(HERE_BLOCK))
    );
    // A block named by full ID: that block's session.
    ok(&call(
        config.clone(),
        Preset::Full,
        "rex_terminals_readTail",
        json!({ "blockId": "block:elsewhere" }),
    )
    .await);
    let read = requests(&log, "block.method")
        .into_iter()
        .find(|p| p["block_id"] == "block:elsewhere")
        .unwrap();
    assert_eq!(read["session_id"], BLOCKS_SESSION);
    // The schema says so, and destroying a session always names it.
    let catalog = rex_mcp_server::build_catalog();
    let op = |name: &str| catalog.iter().find(|op| op.name == name).unwrap();
    assert!(!op("terminals_readTail").requires("sessionId"));
    assert!(
        op("terminals_readTail").input_schema["properties"]["sessionId"]["description"]
            .as_str()
            .unwrap()
            .contains("defaults to")
    );
    assert!(op("sessions_destroy").requires("sessionId"));
    let destroy = call(config, Preset::Full, "rex_sessions_destroy", json!({})).await;
    assert_eq!(error_code(&destroy), "RexInvalidInput");
    assert!(requests(&log, "session.destroy").is_empty());
}

/// The names agents guess first reach the operations they mean, and a file tool reads through
/// the caller's own pane when it names none.
#[tokio::test]
async fn guessed_names_and_a_left_out_pane_still_work() {
    let (config, log) = fake_rex(Some(0)).await;
    let listed = ok(&call(config.clone(), Preset::Full, "rex_panes_list", json!({})).await);
    assert_eq!(listed["blocks"][0]["blockId"], HERE_BLOCK);
    assert_eq!(
        requests(&log, "session.list_blocks")[0]["session_id"],
        SESSION
    );

    ok(&call(
        config.clone(),
        Preset::Full,
        "rex_files_listDir",
        json!({ "path": "/tmp" }),
    )
    .await);
    let listed = requests(&log, "block.method")
        .into_iter()
        .find(|p| p["method"] == "list_dir")
        .unwrap();
    assert_eq!(
        (&listed["session_id"], &listed["block_id"]),
        (&json!(SESSION), &json!(HERE_BLOCK))
    );

    // Another session's pane is never assumed.
    let other = call(
        config.clone(),
        Preset::Full,
        "rex_terminals_listDir",
        json!({ "sessionId": "session:other", "path": "/tmp" }),
    )
    .await;
    assert_eq!(error_code(&other), "RexInvalidInput");

    // An alias is checked as the operation it names: a read-only grant can't close a pane.
    let closed = call(
        config,
        Preset::ReadOnly,
        "rex_panes_close",
        json!({ "blockId": HERE_BLOCK }),
    )
    .await;
    assert_eq!(error_code(&closed), "PolicyDenied");
    assert!(requests(&log, "block.close").is_empty());

    let catalog = rex_mcp_server::build_catalog();
    let op = catalog
        .iter()
        .find(|op| op.name == "terminals_readFile")
        .unwrap();
    assert!(!op.requires("blockId") && op.block_default);
}

/// `details` says what is in each terminal, so an agent can tell its panes apart before
/// reusing one, and costs nothing unless asked for.
#[tokio::test]
async fn listing_blocks_with_details_says_what_each_terminal_runs() {
    let (config, log) = fake_rex(Some(3)).await;
    let plain = ok(&call(
        config.clone(),
        Preset::ReadOnly,
        "rex_sessions_listBlocks",
        json!({}),
    )
    .await);
    assert!(plain["blocks"][0].get("exited").is_none(), "{plain}");
    assert!(requests(&log, "block.method").is_empty());

    let detailed = ok(&call(
        config,
        Preset::ReadOnly,
        "rex_sessions_listBlocks",
        json!({ "details": true }),
    )
    .await);
    let blocks = detailed["blocks"].as_array().unwrap();
    assert_eq!(
        (&blocks[0]["exited"], &blocks[0]["exit_code"]),
        (&json!(true), &json!(3)),
        "{detailed}"
    );
    assert!(blocks[0].get("cwd").is_some() && blocks[0].get("program").is_some());
    assert_eq!(
        blocks[0]["blockId"], HERE_BLOCK,
        "IDs still get their camelCase copies"
    );
    assert!(
        blocks[1].get("exited").is_none(),
        "not a terminal: {detailed}"
    );
    let asked: Vec<_> = requests(&log, "block.method")
        .into_iter()
        .map(|p| p["block_id"].clone())
        .collect();
    assert_eq!(
        asked,
        [json!(HERE_BLOCK), json!("block:dev"), json!("block:loose")]
    );
}

/// Rex doesn't keep a pane's command, so the server remembers the ones it starts, and a
/// restart without a command reruns that one, in the same directory.
#[tokio::test]
async fn a_pane_this_server_started_restarts_without_its_command() {
    let (config, log) = fake_rex(Some(3)).await;
    let client = connect_as(config.clone(), Principal::local_stdio(Preset::Full)).await;
    let same = |name: &str, args: Value| {
        client.call_tool(
            CallToolRequestParams::new(name.to_owned())
                .with_arguments(args.as_object().unwrap().clone()),
        )
    };
    ok(&same(
        "rex_blocks_splitBeside",
        json!({ "sessionId": SESSION, "label": "dev", "cwd": "/srv",
                "command": ["python3", "-m", "http.server"], "env": { "PORT": "8000" } }),
    )
    .await
    .unwrap());
    // Another server, or another grant, didn't start it.
    let elsewhere = call(
        config,
        Preset::Full,
        "rex_terminals_restart",
        json!({ "sessionId": SESSION, "blockId": "block:dev" }),
    )
    .await;
    assert_eq!(error_code(&elsewhere), "RexInvalidInput");
    assert!(
        format!("{elsewhere:?}").contains("wasn't started by this server"),
        "{elsewhere:?}"
    );

    let restarted = ok(&same(
        "rex_terminals_restart",
        json!({ "sessionId": SESSION, "blockId": "block:dev" }),
    )
    .await
    .unwrap());
    assert_eq!(
        restarted["command"],
        json!(["python3", "-m", "http.server"])
    );
    let options = &requests(&log, "session.new_split")[1]["layout"]["block"]["options"];
    assert_eq!(options["command"], json!(["python3", "-m", "http.server"]));
    assert_eq!(options["cwd"], "/srv", "{options}");
    assert_eq!(options["env"], json!({ "PORT": "8000" }), "{options}");
    // The closed pane is forgotten; the new one, block:new, is remembered in its place.
    let closed = same(
        "rex_terminals_restart",
        json!({ "sessionId": SESSION, "blockId": "block:dev" }),
    )
    .await
    .unwrap();
    assert!(
        format!("{closed:?}").contains("wasn't started by this server"),
        "{closed:?}"
    );
    client.cancel().await.unwrap();
}

/// Reading a running program's command line reads a file on its machine, so a grant without
/// rex:files can't restart a pane by it.
#[tokio::test]
async fn reading_a_panes_command_line_needs_rex_files() {
    let (config, _log) = fake_rex(Some(3)).await;
    let mut principal = Principal::local_stdio(Preset::Full);
    principal.policy.scopes.remove(&rex_policy::Scope::RexFiles);
    let result = call_as(
        config,
        principal,
        "rex_terminals_restart",
        json!({ "sessionId": SESSION, "blockId": "block:dev" }),
    )
    .await;
    assert_eq!(error_code(&result), "RexInvalidInput");
    assert!(
        format!("{result:?}").contains("needs rex:files"),
        "{result:?}"
    );
}

/// A restart opens the new terminal before it closes the old one, so a failure never leaves
/// the program stopped with nothing in its place, and the new one takes the old one's place,
/// label and zoom.
#[tokio::test]
async fn restart_replaces_a_terminal_in_place() {
    let (config, log) = fake_rex(Some(3)).await;
    let restart = |args: Value| call(config.clone(), Preset::Full, "rex_terminals_restart", args);
    // Restarting the caller's own pane would stop the caller.
    let own =
        restart(json!({ "sessionId": SESSION, "blockId": HERE_BLOCK, "script": "x", "cwd": "/" }))
            .await;
    assert_eq!(error_code(&own), "RexInvalidInput");
    // Rex doesn't keep the command, and an exited program's directory is gone.
    let no_command = restart(json!({ "sessionId": SESSION, "blockId": "block:dev" })).await;
    assert_eq!(error_code(&no_command), "RexInvalidInput");
    let no_cwd =
        restart(json!({ "sessionId": SESSION, "blockId": "block:dev", "script": "npm run dev" }))
            .await;
    assert_eq!(error_code(&no_cwd), "RexInvalidInput");
    assert!(format!("{no_cwd:?}").contains("cwd"), "{no_cwd:?}");
    assert!(requests(&log, "session.new_split").is_empty());

    let restarted = ok(
        &restart(json!({ "sessionId": SESSION, "blockId": "block:dev",
        "script": "npm run dev", "cwd": "/work" }))
        .await,
    );
    assert_eq!(restarted["blockId"], NEW_BLOCK);
    assert_eq!(restarted["previousBlockId"], "block:dev");
    assert_eq!(restarted["label"], "dev");
    assert_eq!(restarted["previousExitCode"], 3);
    assert!(
        restarted["previousOutput"]
            .as_str()
            .unwrap()
            .ends_with("test result: ok"),
        "{restarted}"
    );
    let split = &requests(&log, "session.new_split")[0];
    assert_eq!(split["anchor_id"], "block:dev");
    let options = &split["layout"]["block"]["options"];
    assert_eq!(options["command"], json!(["sh", "-c", "npm run dev"]));
    assert_eq!(
        (&options["cwd"], &options["exit"]["on_completion"]),
        (&json!("/work"), &json!(false))
    );
    let order: Vec<String> = log
        .lock()
        .unwrap()
        .iter()
        .map(|r| r["method"].as_str().unwrap().to_owned())
        .filter(|m| {
            [
                "session.new_split",
                "block.close",
                "session.set_block_label",
                "session.zoom_block",
            ]
            .contains(&m.as_str())
        })
        .collect();
    assert_eq!(
        order,
        [
            "session.new_split",
            "block.close",
            "session.set_block_label",
            "session.zoom_block"
        ]
    );
    assert_eq!(requests(&log, "block.close")[0]["block_id"], "block:dev");
    assert_eq!(
        requests(&log, "session.set_block_label")[0]["block_id"],
        NEW_BLOCK
    );
    assert_eq!(
        requests(&log, "session.zoom_block")[0]["block_id"],
        NEW_BLOCK
    );

    // A detached terminal is replaced by a detached one.
    let detached = ok(
        &restart(json!({ "sessionId": SESSION, "blockId": "block:loose",
        "command": ["sleep", "1"], "cwd": "/work" }))
        .await,
    );
    assert_eq!(
        (&detached["blockId"], &detached["label"]),
        (&json!("block:detached-new"), &json!("server"))
    );
    assert_eq!(
        requests(&log, "session.new_block")[0]["options"]["command"],
        json!(["sleep", "1"])
    );

    // It closes a pane, so a grant that can't close one can't restart one either.
    let denied = call(
        config.clone(),
        Preset::ReadOnly,
        "rex_terminals_restart",
        json!({ "sessionId": SESSION, "blockId": "block:dev", "script": "x", "cwd": "/" }),
    )
    .await;
    assert_eq!(error_code(&denied), "PolicyDenied");
    // Nor can one that may close panes but not start programs.
    let mut admin_only = Principal::local_stdio(Preset::ReadOnly);
    admin_only
        .policy
        .scopes
        .insert(rex_policy::Scope::RexSessionAdmin);
    admin_only
        .policy
        .scopes
        .insert(rex_policy::Scope::RexLayout);
    let denied = call_as(
        config,
        admin_only,
        "rex_terminals_restart",
        json!({ "sessionId": SESSION, "blockId": "block:dev", "script": "x", "cwd": "/" }),
    )
    .await;
    assert_eq!(error_code(&denied), "PolicyDenied");
    assert_eq!(requests(&log, "session.new_split").len(), 1);
}

/// Found in review: a malformed `sessionId` was replaced by the caller's own session, so a
/// mutation meant for one session could land in another.
#[tokio::test]
async fn a_malformed_session_is_refused_not_replaced() {
    let (config, log) = fake_rex(Some(0)).await;
    for bad in [json!(""), json!("  "), json!(123), json!({ "id": SESSION })] {
        let result = call(
            config.clone(),
            Preset::Full,
            "rex_terminals_readTail",
            json!({ "sessionId": bad, "blockId": "block:elsewhere" }),
        )
        .await;
        assert_eq!(error_code(&result), "RexInvalidInput", "{bad}");
    }
    assert!(requests(&log, "block.method").is_empty());
    // A null is left out, so it takes the default.
    ok(&call(
        config,
        Preset::Full,
        "rex_terminals_readTail",
        json!({ "sessionId": null, "blockId": "block:elsewhere" }),
    )
    .await);
    assert_eq!(
        requests(&log, "block.method")[0]["session_id"],
        BLOCKS_SESSION
    );
}

/// Found in real use: scripts read `sessionId` from a create result that only had `session_id`.
#[tokio::test]
async fn rex_results_carry_camel_case_ids() {
    let (config, _log) = fake_rex(Some(0)).await;
    let window = ok(&call(
        config.clone(),
        Preset::Full,
        "rex_windows_create",
        json!({ "sessionId": SESSION }),
    )
    .await);
    assert_eq!(
        (
            &window["windowId"],
            &window["blockIds"],
            &window["window_id"]
        ),
        (
            &json!("window:new"),
            &json!([NEW_BLOCK]),
            &json!("window:new")
        )
    );
    let session = ok(&call(
        config,
        Preset::Full,
        "rex_sessions_create",
        json!({ "label": "work" }),
    )
    .await);
    assert_eq!(session["sessionId"], "session:created");
}

/// Without a session to default to, the error says why and what to pass.
#[tokio::test]
async fn a_missing_session_says_where_to_find_one() {
    let (config, _log) = fake_rex(Some(0)).await;
    let dispatcher = rex_mcp_server::RexDispatcher::new(
        Arc::new(RexRuntimePool::new(config)),
        Arc::new(rex_mcp_server::build_catalog()),
        PolicyEngine::new(OwnershipRegistry::new(), AuditLogger::noop()),
        Principal::local_stdio(Preset::Full),
        AmbientContext::default(),
        rex_mcp_server::WebhookBroker::default(),
    );
    let run = json!({ "script": "true", "timeoutMs": 5000 });
    let outside = dispatcher
        .dispatch("terminals_run", run.clone())
        .await
        .unwrap_err();
    assert!(outside.message.contains("no current session"), "{outside}");
    let mut remote = run;
    remote["host"] = json!("y");
    let remote = dispatcher
        .dispatch("terminals_run", remote)
        .await
        .unwrap_err();
    assert!(
        remote.message.contains("on host `y`") && remote.message.contains("rex_sessions_list"),
        "{remote}"
    );
}

/// `rex_api_call` returns Rex's reply untouched, and a grant limited to some sessions never
/// asks Rex where a block it names lives.
#[tokio::test]
async fn raw_calls_stay_raw_and_confined_grants_do_not_look_blocks_up() {
    let (config, log) = fake_rex(Some(0)).await;
    let raw = ok(&call(
        config.clone(),
        Preset::Full,
        "rex_api_call",
        json!({ "method": "session.new_window", "payload": { "session_id": SESSION } }),
    )
    .await);
    assert_eq!(raw["window_id"], "window:new");
    assert!(raw.get("windowId").is_none(), "{raw}");

    let confined = call(
        config,
        Preset::Sandboxed,
        "rex_terminals_readTail",
        json!({ "blockId": "block:elsewhere" }),
    )
    .await;
    ok(&confined);
    assert!(requests(&log, "target.resolve").is_empty());
    // It uses the caller's own session instead.
    let read = requests(&log, "block.method")
        .into_iter()
        .find(|p| p["block_id"] == "block:elsewhere")
        .unwrap();
    assert_eq!(read["session_id"], SESSION);
}
