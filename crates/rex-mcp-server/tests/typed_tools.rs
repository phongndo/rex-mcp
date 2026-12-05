//! Code Mode and Tools mode expose the same typed tools: the same schemas, the same results and
//! the same error codes, because both run through one dispatcher.
//!
//! A scripted fake Rex server stands in for Rex, so `waitForExit` can be driven to each outcome:
//! the program exits with code 1, the wait times out, or the connection to Rex drops.

use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use rex_client::{AmbientContext, CONTROL_SUBPROTOCOL, RexConfig, RexRuntimePool};
use rex_mcp_server::handler::{META_ERROR, META_ERRORS};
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
const BLOCK: &str = "block:test";

#[derive(Clone, Copy, Debug)]
enum Script {
    /// The program is running; `child_exited` with code 1 arrives right after the wait starts.
    ExitsWithOne,
    /// The program keeps running.
    KeepsRunning,
    /// Rex closes the control connection once the wait has started.
    DropsConnection,
}

/// A fake Rex control server that serves every connection with `script`.
async fn fake_rex(script: Script) -> RexConfig {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config =
        RexConfig::with_address(&format!("ws://{}", listener.local_addr().unwrap())).unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(serve_connection(socket, script));
        }
    });
    config
}

#[allow(
    clippy::result_large_err,
    reason = "tungstenite fixes the callback error type"
)]
async fn serve_connection(socket: tokio::net::TcpStream, script: Script) {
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
        let method = req["method"].as_str().unwrap();
        let payload = match method {
            "session.attach" => json!({}),
            "session.list_blocks" => json!({ "blocks": [] }),
            "block.method" => {
                assert_eq!(req["payload"]["method"], "process");
                json!({ "foreground": "sleep" })
            }
            other => panic!("unexpected Rex method {other}"),
        };
        ws.send(Message::text(
            json!({"type":"response","id":req["id"],"payload":payload}).to_string(),
        ))
        .await
        .unwrap();
        // The wait has subscribed and checked the last exit; now play the script.
        if method == "block.method" {
            match script {
                Script::ExitsWithOne => {
                    let event = json!({"type":"session_event","payload":{
                        "session_id": SESSION,
                        "event": {"type":"block_event","payload":{
                            "name":"child_exited","block_id": BLOCK,"payload":{"exit_code":1}
                        }}
                    }});
                    ws.send(Message::text(
                        json!({"type":"event","seq":1,"payload":event}).to_string(),
                    ))
                    .await
                    .unwrap();
                }
                Script::KeepsRunning => {}
                Script::DropsConnection => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    let _ = ws.close(None).await;
                    return;
                }
            }
        }
    }
}

async fn connect(
    mode: ExposureMode,
    config: RexConfig,
    preset: Preset,
) -> RunningService<RoleClient, ()> {
    let handler = RexMcpHandler::new(
        mode,
        Arc::new(RexRuntimePool::new(config)),
        PolicyEngine::new(OwnershipRegistry::new(), AuditLogger::noop()),
        Principal::local_stdio(preset),
        AmbientContext::default(),
    );
    let (server_io, client_io) = tokio::io::duplex(1 << 20);
    tokio::spawn(async move {
        if let Ok(service) = handler.serve(server_io).await {
            let _ = service.waiting().await;
        }
    });
    ().serve(client_io).await.unwrap()
}

async fn call(client: &RunningService<RoleClient, ()>, name: &str, args: Value) -> CallToolResult {
    client
        .call_tool(
            CallToolRequestParams::new(name.to_owned())
                .with_arguments(args.as_object().unwrap().clone()),
        )
        .await
        .unwrap()
}

/// What one call produced, in a form both modes can be compared by.
#[derive(Debug, PartialEq)]
enum Outcome {
    Ok(Value),
    Err(Value),
}

/// Calls a tool directly, as a Tools-mode MCP client does.
async fn direct(config: RexConfig, preset: Preset, tool: &str, args: Value) -> Outcome {
    let client = connect(ExposureMode::Tools, config, preset).await;
    let result = call(&client, tool, args).await;
    let text = result.content[0].as_text().unwrap().text.clone();
    let outcome = if result.is_error == Some(true) {
        let error = result.meta.as_ref().unwrap().0[META_ERROR].clone();
        assert_eq!(
            error["message"], text,
            "the text is the tagged error's message"
        );
        assert!(text.starts_with(&format!("{}: ", error["code"].as_str().unwrap())));
        Outcome::Err(error)
    } else {
        let value: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(result.structured_content.as_ref(), Some(&value));
        Outcome::Ok(value)
    };
    client.cancel().await.unwrap();
    outcome
}

/// Calls the same tool from a `rex_execute` script, catching what it throws.
async fn scripted(config: RexConfig, preset: Preset, tool: &str, args: Value) -> Outcome {
    let client = connect(ExposureMode::CodeMode, config, preset).await;
    let code = format!(
        r#"
        try {{
            return {{ ok: await tools.{tool}({args}) }};
        }} catch (e) {{
            if (!(e instanceof RexToolError) || !(e instanceof Error)) throw e;
            return {{ err: {{ ...e, message: e.message }} }};
        }}
        "#
    );
    let result = call(&client, "rex_execute", json!({ "code": code })).await;
    assert_ne!(result.is_error, Some(true), "{result:?}");
    let out = result.structured_content.unwrap();
    client.cancel().await.unwrap();
    match out["value"].get("ok") {
        Some(value) => Outcome::Ok(value.clone()),
        None => Outcome::Err(out["value"]["err"].clone()),
    }
}

/// Calls the same tool through Code Mode's `rex_call`, which runs one operation without a script.
async fn called(config: RexConfig, preset: Preset, tool: &str, args: Value) -> Outcome {
    let client = connect(ExposureMode::CodeMode, config, preset).await;
    let result = call(&client, "rex_call", json!({ "name": tool, "args": args })).await;
    client.cancel().await.unwrap();
    outcome(&result)
}

/// A call's result as an Outcome: the tagged error, or the value its text holds.
fn outcome(result: &CallToolResult) -> Outcome {
    let text = result.content[0].as_text().unwrap().text.clone();
    if result.is_error == Some(true) {
        let error = result.meta.as_ref().unwrap().0[META_ERROR].clone();
        assert_eq!(
            error["message"], text,
            "the text is the tagged error's message"
        );
        Outcome::Err(error)
    } else {
        Outcome::Ok(serde_json::from_str(&text).unwrap())
    }
}

async fn both(script: Script, preset: Preset, tool: &str, args: Value) -> Outcome {
    let direct = direct(fake_rex(script).await, preset, tool, args.clone()).await;
    let scripted = scripted(fake_rex(script).await, preset, tool, args.clone()).await;
    assert_eq!(direct, scripted, "Tools mode and Code Mode disagree");
    let called = called(fake_rex(script).await, preset, tool, args).await;
    assert_eq!(direct, called, "Tools mode and rex_call disagree");
    direct
}

fn wait_args(timeout_ms: u64) -> Value {
    json!({ "sessionId": SESSION, "blockId": BLOCK, "timeoutMs": timeout_ms })
}

#[tokio::test]
async fn wait_for_exit_reports_a_failing_exit_code_as_a_result() {
    let outcome = both(
        Script::ExitsWithOne,
        Preset::Full,
        "rex_terminals_waitForExit",
        wait_args(5_000),
    )
    .await;
    assert_eq!(
        outcome,
        Outcome::Ok(json!({ "timedOut": false, "exit": { "exitCode": 1, "error": null } }))
    );
}

#[tokio::test]
async fn wait_for_exit_reports_a_timeout_as_a_result() {
    let outcome = both(
        Script::KeepsRunning,
        Preset::Full,
        "rex_terminals_waitForExit",
        wait_args(200),
    )
    .await;
    assert_eq!(outcome, Outcome::Ok(json!({ "timedOut": true })));
}

#[tokio::test]
async fn wait_for_exit_fails_with_connection_lost_when_rex_drops() {
    let Outcome::Err(error) = both(
        Script::DropsConnection,
        Preset::Full,
        "rex_terminals_waitForExit",
        wait_args(5_000),
    )
    .await
    else {
        panic!("a dropped connection must not look like a result");
    };
    assert_eq!(error["code"], "RexConnectionLost");
    assert_eq!(error["_tag"], "RexConnectionLost");
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .starts_with("RexConnectionLost: ")
    );
}

/// Agents guess `rex_panes_list` or `rex.panes.list` first, in scripts as well as in tools
/// mode; an alias is checked as the operation it names.
#[tokio::test]
async fn guessed_names_work_in_both_modes() {
    let listed = both(
        Script::KeepsRunning,
        Preset::ReadOnly,
        "rex_panes_list",
        json!({ "sessionId": SESSION }),
    )
    .await;
    assert_eq!(listed, Outcome::Ok(json!({ "blocks": [] })));
    let Outcome::Err(error) = both(
        Script::KeepsRunning,
        Preset::ReadOnly,
        "rex_panes_close",
        json!({ "sessionId": SESSION, "blockId": BLOCK }),
    )
    .await
    else {
        panic!("a read-only grant must not close a pane");
    };
    assert_eq!(error["code"], "PolicyDenied");

    let config = fake_rex(Script::KeepsRunning).await;
    let client = connect(ExposureMode::CodeMode, config, Preset::ReadOnly).await;
    let code = format!("return await rex.panes.list({{ sessionId: '{SESSION}' }});");
    let result = call(&client, "rex_execute", json!({ "code": code })).await;
    assert_eq!(
        result.structured_content.unwrap()["value"],
        json!({ "blocks": [] })
    );
    // A name that is no tool explains Rex's words.
    let code = "return await tools.rex_panes_explode({});";
    let missing = call(&client, "rex_execute", json!({ "code": code })).await;
    let text = &missing.content[0].as_text().unwrap().text;
    assert!(text.contains("a pane is a block (rex_blocks_*)"), "{text}");
    // So does one rex_describe doesn't know, after its suggestions.
    let unknown = call(
        &client,
        "rex_describe",
        json!({ "names": ["rex_blocks_readTail", "rex_terminals_explode"] }),
    )
    .await;
    let text = &unknown.content[0].as_text().unwrap().text;
    let unknown: Value = serde_json::from_str(text).unwrap();
    for tool in unknown["tools"].as_array().unwrap() {
        let error = tool["error"].as_str().unwrap();
        assert!(
            error.contains("a pane is a block (rex_blocks_*)"),
            "{error}"
        );
        assert!(!error.contains("?.") && !error.contains(".."), "{error}");
    }
    // Names written as a JSON string, a search, and a script sent to rex_describe.
    let listed = call(
        &client,
        "rex_describe",
        json!({ "names": "[\"rex_sessions_view\",\"rex_terminals_readTail\"]" }),
    )
    .await;
    let listed: Value = serde_json::from_str(&listed.content[0].as_text().unwrap().text).unwrap();
    let described: Vec<&str> = listed["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(described, ["rex_sessions_view", "rex_terminals_readTail"]);
    let searched = call(&client, "rex_describe", json!({ "query": "tail" })).await;
    let searched: Value =
        serde_json::from_str(&searched.content[0].as_text().unwrap().text).unwrap();
    assert!(
        searched["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["name"] == "rex_terminals_readTail" && t.get("inputSchema").is_some()),
        "{searched}"
    );
    // Dotted names are how scripts write tools.
    let dotted = call(
        &client,
        "rex_describe",
        json!({ "paths": ["sessions.view", "rex.terminals.readTail"] }),
    )
    .await;
    let dotted: Value = serde_json::from_str(&dotted.content[0].as_text().unwrap().text).unwrap();
    let names: Vec<&str> = dotted["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap_or("?"))
        .collect();
    assert_eq!(
        names,
        ["rex_sessions_view", "rex_terminals_readTail"],
        "{dotted}"
    );
    // `script` is read as rex_execute's `code`.
    let ran = call(&client, "rex_execute", json!({ "script": "return 6 * 7" })).await;
    let ran: Value = serde_json::from_str(&ran.content[0].as_text().unwrap().text).unwrap();
    assert_eq!(ran["value"], 42, "{ran}");
    let script = call(&client, "rex_describe", json!({ "code": "return 1" })).await;
    assert_eq!(script.is_error, Some(true));
    let text = &script.content[0].as_text().unwrap().text;
    assert!(text.contains("call rex_execute({ code })"), "{text}");
    // An operation is found in its own namespace, whichever one it was guessed in.
    let error = unknown["tools"][0]["error"].as_str().unwrap();
    assert!(
        error.contains("did you mean `rex_terminals_readTail`?"),
        "{error}"
    );
    let described = call(
        &client,
        "rex_describe",
        json!({ "name": "rex_blocks_list" }),
    )
    .await;
    let text = &described.content[0].as_text().unwrap().text;
    let described: Value = serde_json::from_str(text).unwrap();
    assert_eq!(
        described["tools"][0]["name"], "rex_sessions_listBlocks",
        "{described}"
    );
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn invalid_arguments_and_denials_carry_the_same_codes() {
    let Outcome::Err(error) = both(
        Script::KeepsRunning,
        Preset::Full,
        "rex_terminals_waitForExit",
        json!({ "sessionId": SESSION, "blockId": BLOCK }),
    )
    .await
    else {
        panic!("missing timeoutMs must fail");
    };
    assert_eq!(error["code"], "RexInvalidInput");
    assert!(error["message"].as_str().unwrap().contains("timeoutMs"));

    let Outcome::Err(error) = both(
        Script::KeepsRunning,
        Preset::ReadOnly,
        "rex_terminals_writeLine",
        json!({ "sessionId": SESSION, "blockId": BLOCK, "text": "rm -rf /" }),
    )
    .await
    else {
        panic!("a read-only grant must not type");
    };
    assert_eq!(error["code"], "PolicyDenied");
}

#[tokio::test]
async fn tools_list_and_rex_describe_expose_the_same_schemas_and_errors() {
    let config = fake_rex(Script::KeepsRunning).await;
    let tools_client = connect(ExposureMode::Tools, config.clone(), Preset::Full).await;
    let listed = tools_client.list_all_tools().await.unwrap();
    let code_client = connect(ExposureMode::CodeMode, config, Preset::Full).await;
    let code_tools = code_client.list_all_tools().await.unwrap();
    assert_eq!(
        code_tools
            .iter()
            .map(|t| t.name.as_ref())
            .collect::<Vec<_>>(),
        ["rex_search", "rex_describe", "rex_call", "rex_execute"],
        "Code Mode stays the four meta tools"
    );

    let names: Vec<String> = listed
        .iter()
        .map(|t| t.name.to_string())
        .filter(|n| n != "rex_search")
        .collect();
    // Describing every tool is larger than the structuredContent budget, so read the text.
    let described: Value = serde_json::from_str(
        &call(&code_client, "rex_describe", json!({ "names": names }))
            .await
            .content[0]
            .as_text()
            .unwrap()
            .text,
    )
    .unwrap();
    let shared = &described["sharedErrors"];
    let described = described["tools"].as_array().unwrap();
    assert_eq!(described.len(), names.len());
    for (tool, desc) in listed
        .iter()
        .filter(|t| t.name != "rex_search")
        .zip(described)
    {
        assert_eq!(desc["name"], tool.name.as_ref());
        assert_eq!(
            desc["inputSchema"],
            Value::Object((*tool.input_schema).clone()),
            "{}",
            tool.name
        );
        let meta = &tool.meta.as_ref().unwrap().0;
        // `errors` holds the tool's own codes; the shared groups are listed once per response.
        let mut codes: Vec<&Value> = desc["errors"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| &e["code"])
            .collect();
        for group in desc["sharedErrors"].as_array().unwrap() {
            for shared in shared[group.as_str().unwrap()].as_array().unwrap() {
                if !codes.contains(&&shared["code"]) {
                    codes.push(&shared["code"]);
                }
            }
        }
        assert_eq!(
            meta[META_ERRORS]
                .as_array()
                .unwrap()
                .iter()
                .collect::<Vec<_>>(),
            codes,
            "{}",
            tool.name
        );
        match &tool.output_schema {
            Some(schema) => assert_eq!(desc["outputSchema"], Value::Object((**schema).clone())),
            None => assert_eq!(desc["outputSchema"], meta["rex-mcp/resultSchema"]),
        }
    }
    let wait = listed
        .iter()
        .find(|t| t.name == "rex_terminals_waitForExit")
        .unwrap();
    assert!(
        wait.output_schema.is_some(),
        "waitForExit advertises outputSchema"
    );
    tools_client.cancel().await.unwrap();
    code_client.cancel().await.unwrap();
}

#[tokio::test]
async fn an_uncaught_tool_failure_fails_the_script_with_its_code_in_the_text() {
    let client = connect(
        ExposureMode::CodeMode,
        fake_rex(Script::KeepsRunning).await,
        Preset::ReadOnly,
    )
    .await;
    let code = format!(
        "const before = 1;\nawait tools.rex_terminals_writeLine({});\nreturn before;",
        json!({ "sessionId": SESSION, "blockId": BLOCK, "text": "ls" })
    );
    let result = call(&client, "rex_execute", json!({ "code": code })).await;
    assert_eq!(result.is_error, Some(true));
    let text = &result.content[0].as_text().unwrap().text;
    assert!(text.starts_with("ScriptError: PolicyDenied: "), "{text}");
    assert!(
        text.contains("script.ts"),
        "the stack names the script: {text}"
    );
    let error = &result.meta.as_ref().unwrap().0[META_ERROR];
    assert_eq!(error["code"], "ScriptError");
    assert_eq!(error["causeCode"], "PolicyDenied");
    client.cancel().await.unwrap();
}

/// Found in real use: `rex_describe({ paths })` came back empty instead of failing, so the
/// agent read it as "no such tools". `paths` is read as `names` now; an argument neither takes
/// still fails.
#[tokio::test]
async fn search_and_describe_reject_arguments_they_do_not_take() {
    let config = fake_rex(Script::KeepsRunning).await;
    let client = connect(ExposureMode::CodeMode, config, Preset::Full).await;
    let text = |result: &CallToolResult| result.content[0].as_text().unwrap().text.clone();
    let by_path = call(
        &client,
        "rex_describe",
        json!({ "paths": ["rex_terminals_run"] }),
    )
    .await;
    assert!(
        text(&by_path).contains("\"name\":\"rex_terminals_run\""),
        "{}",
        text(&by_path)
    );
    for (tool, args, want) in [
        (
            "rex_describe",
            json!({ "files": ["rex_terminals_run"] }),
            "unknown field `files`",
        ),
        ("rex_describe", json!({}), "pass `name` or `names`"),
        (
            "rex_search",
            json!({ "q": "terminals" }),
            "unknown field `q`",
        ),
    ] {
        let result = call(&client, tool, args).await;
        assert_eq!(result.is_error, Some(true), "{tool}: {}", text(&result));
        assert!(text(&result).contains(want), "{tool}: {}", text(&result));
    }
    let found = call(&client, "rex_search", json!({})).await;
    assert!(
        text(&found).contains(env!("CARGO_PKG_VERSION")),
        "{}",
        text(&found)
    );
    let described = call(
        &client,
        "rex_describe",
        json!({ "name": "rex_terminals_run" }),
    )
    .await;
    assert_ne!(described.is_error, Some(true), "{}", text(&described));
}

#[tokio::test]
async fn rex_call_runs_independent_calls_and_reports_each_one() {
    let client = connect(
        ExposureMode::CodeMode,
        fake_rex(Script::KeepsRunning).await,
        Preset::ReadOnly,
    )
    .await;
    let result = call(
        &client,
        "rex_call",
        json!({ "calls": [
            { "name": "rex_terminals_waitForExit", "args": wait_args(50) },
            { "name": "terminals_writeLine", "args": { "sessionId": SESSION, "blockId": BLOCK, "text": "ls" } },
        ] }),
    )
    .await;
    assert_ne!(result.is_error, Some(true), "{result:?}");
    let Outcome::Ok(out) = outcome(&result) else {
        panic!("a list of calls succeeds as a whole");
    };
    let results = out["results"].as_array().unwrap();
    assert_eq!(results.len(), 2);
    assert_eq!(results[0]["name"], "rex_terminals_waitForExit");
    assert_eq!(results[0]["ok"], true);
    assert_eq!(results[0]["value"]["timedOut"], true);
    assert_eq!(results[1]["ok"], false);
    assert_eq!(
        results[1]["error"]["code"], "PolicyDenied",
        "each call is checked against the grant"
    );
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn rex_call_says_how_to_call_it() {
    let client = connect(
        ExposureMode::CodeMode,
        fake_rex(Script::KeepsRunning).await,
        Preset::Full,
    )
    .await;
    let refused = |args: Value| {
        let client = &client;
        async move {
            let result = call(client, "rex_call", args).await;
            match outcome(&result) {
                Outcome::Err(error) => error,
                Outcome::Ok(value) => panic!("expected a failure, got {value}"),
            }
        }
    };
    for args in [
        json!({}),
        json!({ "calls": [] }),
        json!({ "name": "rex_sessions_list", "calls": [{ "name": "rex_sessions_list" }] }),
    ] {
        let error = refused(args.clone()).await;
        assert_eq!(error["code"], "RexInvalidInput", "{args}");
        assert!(
            error["message"].as_str().unwrap().contains("rex_call"),
            "{error}"
        );
    }
    let error = refused(json!({ "name": "rex_execute", "args": { "code": "return 1" } })).await;
    assert_eq!(error["code"], "RexInvalidInput");
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .contains("call it directly"),
        "{error}"
    );
    let error = refused(json!({ "name": "rex_terminal_run", "args": {} })).await;
    assert_eq!(error["code"], "RexInvalidInput");
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .contains("rex_terminals_run"),
        "an unknown name suggests the nearest: {error}"
    );
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn tools_mode_has_no_rex_call() {
    let client = connect(
        ExposureMode::Tools,
        fake_rex(Script::KeepsRunning).await,
        Preset::Full,
    )
    .await;
    let listed = client.list_all_tools().await.unwrap();
    assert!(!listed.iter().any(|t| t.name == "rex_call"));
    client.cancel().await.unwrap();
}
