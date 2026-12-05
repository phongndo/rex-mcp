//! agents_waitFor and agents_act against a fake Rex whose status replies and events the test
//! controls, so the waiting logic runs in CI without a real Rex server.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use rex_client::{AmbientContext, CONTROL_SUBPROTOCOL, RexConfig, RexRuntimePool};
use rex_mcp_server::{RexDispatcher, WebhookBroker, build_catalog};
use rex_policy::{AuditLogger, OwnershipRegistry, PolicyEngine, Preset, Principal};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_tungstenite::accept_hdr_async;
use tokio_tungstenite::tungstenite::{Message, handshake::server::Response};

const S1: &str = "session:one";
const S2: &str = "session:two";

/// What the fake Rex reports, and a way to send it events.
#[derive(Clone)]
struct Fake {
    /// Root status record per block; missing means no status.
    status: Arc<Mutex<HashMap<String, Value>>>,
    /// Foreground process per block.
    foreground: Arc<Mutex<HashMap<String, Value>>>,
    /// Input events received, per block.
    input: Arc<Mutex<Vec<(String, Value)>>>,
    events: mpsc::UnboundedSender<Value>,
}

impl Fake {
    fn set(&self, block: &str, record: Value) {
        self.status.lock().unwrap().insert(block.into(), record);
    }

    /// Sets a block's status and reports it, as a program's OSC 7501 report does.
    fn report(&self, session: &str, block: &str, record: Value) {
        self.set(block, record.clone());
        self.block_event(
            session,
            block,
            "program_status_changed",
            json!({ "id": "", "record": record, "reason": "report" }),
        );
    }

    fn block_event(&self, session: &str, block: &str, name: &str, payload: Value) {
        self.events
            .send(
                json!({ "type": "session_event", "payload": { "session_id": session,
                "event": { "type": "block_event", "payload": {
                    "block_id": block, "name": name,
                    "creator_name": "com.superlogical.terminal", "payload": payload } } } }),
            )
            .unwrap();
    }

    fn session_event(&self, session: &str, kind: &str, payload: Value) {
        self.events
            .send(
                json!({ "type": "session_event", "payload": { "session_id": session,
                "event": { "type": kind, "payload": payload } } }),
            )
            .unwrap();
    }
}

fn blocks_of(session: &str) -> Value {
    let (a, b) = if session == S1 {
        ("block:a", "block:b")
    } else {
        ("block:c", "block:d")
    };
    json!({ "blocks": [
        { "block_id": a, "label": format!("worker-{}", &a[6..]), "creator_name": "com.superlogical.terminal" },
        { "block_id": b, "label": format!("worker-{}", &b[6..]), "creator_name": "com.superlogical.terminal" },
        { "block_id": "block:shell", "label": "shell", "creator_name": "com.superlogical.terminal" },
    ] })
}

#[allow(
    clippy::result_large_err,
    reason = "tungstenite fixes the callback error type"
)]
async fn fake_rex() -> (RexConfig, Fake) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config =
        RexConfig::with_address(&format!("ws://{}", listener.local_addr().unwrap())).unwrap();
    let (tx, mut rx) = mpsc::unbounded_channel::<Value>();
    let fake = Fake {
        status: Arc::default(),
        foreground: Arc::default(),
        input: Arc::default(),
        events: tx,
    };
    let state = fake.clone();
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
        let mut seq = 0u64;
        loop {
            tokio::select! {
                frame = ws.next() => {
                    let Some(Ok(Message::Text(frame))) = frame else { return };
                    let req: Value = serde_json::from_str(&frame).unwrap();
                    let p = &req["payload"];
                    let block = p["block_id"].as_str().unwrap_or("").to_owned();
                    let reply = match req["method"].as_str().unwrap() {
                        "session.list_blocks" => blocks_of(p["session_id"].as_str().unwrap()),
                        "session.list" => json!({ "sessions": [
                            { "session_id": S1, "label": "one" }, { "session_id": S2, "label": "two" } ] }),
                        "target.resolve" => {
                            let q = p["queries"][0].as_str().unwrap().to_owned();
                            let hit = q
                                .strip_prefix("worker-")
                                .map(|x| format!("block:{x}"))
                                .or_else(|| {
                                    ["block:a", "block:b", "block:c", "block:d"]
                                        .contains(&q.as_str())
                                        .then(|| q.clone())
                                });
                            match hit {
                                Some(id) => {
                                    let session = if matches!(id.as_str(), "block:c" | "block:d") { S2 } else { S1 };
                                    json!({ "results": [{ "query": q, "status": "resolved",
                                        "target": { "kind": "block", "block_id": id, "session_id": session } }] })
                                }
                                None => json!({ "results": [{ "query": q, "status": "not_found" }] }),
                            }
                        }
                        "block.event" => {
                            state.input.lock().unwrap().push((block.clone(), p["event"].clone()));
                            json!({})
                        }
                        "block.method" => match p["method"].as_str().unwrap() {
                            "program_status" => {
                                let records: Vec<Value> = state.status.lock().unwrap()
                                    .get(&block).cloned().into_iter().collect();
                                json!({ "records": records })
                            }
                            "process" => json!({ "foreground":
                                state.foreground.lock().unwrap().get(&block).cloned() }),
                            "program_resume_records" => json!({ "records": [] }),
                            // The screen shows what the block was sent, so input changes it.
                            "format" => {
                                let sent = state.input.lock().unwrap().iter()
                                    .filter(|(b, _)| *b == block).count();
                                let content = if sent == 0 { String::new() } else { format!("{sent} inputs\n") };
                                json!({ "content": content, "total": content.len() })
                            }
                            other => panic!("unexpected block method {other}"),
                        },
                        _ => json!({}),
                    };
                    // Like Rex, a block that doesn't exist is not found.
                    let known = ["block:a", "block:b", "block:c", "block:d", "block:shell"];
                    let msg = if req["method"] == "block.method" && !known.contains(&block.as_str()) {
                        json!({ "type": "response", "id": req["id"], "error":
                            { "code": "not_found", "status": 404, "message": format!("block not found: {block}") } })
                    } else {
                        json!({ "type": "response", "id": req["id"], "payload": reply })
                    };
                    if ws.send(Message::text(msg.to_string())).await.is_err() { return; }
                }
                event = rx.recv() => {
                    let Some(event) = event else { return };
                    seq += 1;
                    let msg = json!({ "type": "event", "seq": seq, "payload": event });
                    if ws.send(Message::text(msg.to_string())).await.is_err() { return; }
                }
            }
        }
    });
    (config, fake)
}

fn dispatcher(config: RexConfig) -> Arc<RexDispatcher> {
    Arc::new(RexDispatcher::new(
        Arc::new(RexRuntimePool::new(config)),
        Arc::new(build_catalog()),
        PolicyEngine::new(OwnershipRegistry::new(), AuditLogger::noop()),
        Principal::local_stdio(Preset::Full),
        AmbientContext::default(),
        WebhookBroker::default(),
    ))
}

fn rec(state: &str) -> Value {
    json!({ "state": state, "app": "fake", "updated_at": "2026-11-30T00:00:00Z",
            "owner": { "pid": 100, "name": "fake" } })
}

/// Starts a wait, then runs `then` once the wait is listening.
async fn wait_while(disp: &Arc<RexDispatcher>, args: Value, then: impl FnOnce()) -> Value {
    let disp = disp.clone();
    let waiting = tokio::spawn(async move { disp.dispatch("agents_waitFor", args).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    then();
    waiting.await.unwrap().unwrap()
}

fn ids(result: &Value) -> Vec<String> {
    result["agents"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["blockId"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn a_fresh_wait_returns_every_agent_already_there() {
    let (config, fake) = fake_rex().await;
    fake.set("block:a", rec("done"));
    fake.set("block:b", rec("done"));
    let disp = dispatcher(config);
    let got = disp
        .dispatch(
            "agents_waitFor",
            json!({ "sessionId": S1, "states": ["done"], "timeoutMs": 1000 }),
        )
        .await
        .unwrap();
    assert_eq!(ids(&got), ["block:a", "block:b"], "{got}");
}

#[tokio::test]
async fn a_wait_after_a_cursor_returns_the_next_agent_to_get_there() {
    let (config, fake) = fake_rex().await;
    fake.set("block:a", rec("done"));
    fake.set("block:b", rec("working"));
    let disp = dispatcher(config);
    let first = disp
        .dispatch(
            "agents_waitFor",
            json!({ "sessionId": S1, "states": ["done"], "timeoutMs": 1000 }),
        )
        .await
        .unwrap();
    let f = fake.clone();
    let next = wait_while(
        &disp,
        json!({ "sessionId": S1, "states": ["done"], "after": first["cursor"], "timeoutMs": 3000 }),
        move || {
            f.report(S1, "block:b", rec("working"));
            f.report(S1, "block:b", rec("done"));
        },
    )
    .await;
    assert_eq!(ids(&next), ["block:b"], "{next}");
    assert_eq!(next["agents"][0]["previousState"], "working");
}

#[tokio::test]
async fn a_closed_pane_is_exited() {
    let (config, fake) = fake_rex().await;
    fake.set("block:a", rec("working"));
    fake.set("block:b", rec("working"));
    let disp = dispatcher(config);
    let f = fake.clone();
    let got = wait_while(
        &disp,
        json!({ "sessionId": S1, "blockIds": ["block:a", "block:b"], "states": ["exited"], "timeoutMs": 3000 }),
        move || f.session_event(S1, "block_closed", json!({ "block_id": "block:a" })),
    )
    .await;
    assert_eq!(ids(&got), ["block:a"], "{got}");
    assert_eq!(got["agents"][0]["state"], "exited");
}

#[tokio::test]
async fn blocks_named_without_a_session_are_watched_in_their_own() {
    let (config, fake) = fake_rex().await;
    fake.set("block:c", rec("done"));
    let disp = dispatcher(config);
    let got = disp
        .dispatch(
            "agents_waitFor",
            json!({ "blockIds": ["block:c"], "states": ["done"], "timeoutMs": 1000 }),
        )
        .await
        .unwrap();
    assert_eq!(ids(&got), ["block:c"], "{got}");
}

#[tokio::test]
async fn after_a_cursor_only_a_change_wakes_the_wait() {
    let (config, fake) = fake_rex().await;
    fake.set("block:a", rec("done"));
    let disp = dispatcher(config);
    let first = disp
        .dispatch("agents_waitFor", json!({ "sessionId": S1, "blockIds": ["block:a"], "states": ["done", "blocked"], "timeoutMs": 1000 }))
        .await
        .unwrap();
    // The same state reported again doesn't count.
    let f = fake.clone();
    let again = wait_while(
        &disp,
        json!({ "sessionId": S1, "blockIds": ["block:a"], "states": ["done", "blocked"],
                "after": first["cursor"], "timeoutMs": 800 }),
        move || f.report(S1, "block:a", rec("done")),
    )
    .await;
    assert_eq!(again["timedOut"], true, "{again}");
    // A permission prompt counts, and so does a second, different one right after it.
    let blocked = |msg: &str| {
        json!({ "state": "blocked", "kind": "permission", "msg": msg, "app": "fake",
                "owner": { "pid": 100, "name": "fake" } })
    };
    let (f, b1) = (fake.clone(), blocked("approve ls"));
    let one = wait_while(
        &disp,
        json!({ "sessionId": S1, "blockIds": ["block:a"], "states": ["blocked"],
                "after": again["cursor"], "timeoutMs": 3000 }),
        move || f.report(S1, "block:a", b1),
    )
    .await;
    assert_eq!(one["agents"][0]["msg"], "approve ls", "{one}");
    let (f, b2) = (fake.clone(), blocked("approve rm"));
    let two = wait_while(
        &disp,
        json!({ "sessionId": S1, "blockIds": ["block:a"], "states": ["blocked"],
                "after": one["cursor"], "timeoutMs": 3000 }),
        move || f.report(S1, "block:a", b2),
    )
    .await;
    assert_eq!(two["agents"][0]["msg"], "approve rm", "{two}");
}

#[tokio::test]
async fn a_change_between_two_waits_is_not_lost() {
    let (config, fake) = fake_rex().await;
    fake.set("block:a", rec("working"));
    let disp = dispatcher(config);
    let first = disp
        .dispatch("agents_waitFor", json!({ "sessionId": S1, "blockIds": ["worker-a"], "states": ["done"], "timeoutMs": 300 }))
        .await
        .unwrap();
    assert_eq!(first["timedOut"], true);
    // It finishes while nobody is waiting.
    fake.set("block:a", rec("done"));
    let next = disp
        .dispatch(
            "agents_waitFor",
            json!({ "sessionId": S1, "blockIds": ["worker-a"], "states": ["done"],
                    "after": first["cursor"], "timeoutMs": 1000 }),
        )
        .await
        .unwrap();
    assert_eq!(ids(&next), ["block:a"], "{next}");
}

#[tokio::test]
async fn a_wait_without_a_session_watches_every_session_and_new_agents() {
    let (config, fake) = fake_rex().await;
    fake.set("block:a", rec("working"));
    let disp = dispatcher(config);
    let f = fake.clone();
    let got = wait_while(
        &disp,
        json!({ "states": ["blocked"], "timeoutMs": 3000 }),
        move || {
            f.report(
                S2,
                "block:d",
                json!({ "state": "blocked", "kind": "question", "app": "fake" }),
            )
        },
    )
    .await;
    assert_eq!(ids(&got), ["block:d"], "{got}");
    assert_eq!(got["agents"][0]["sessionId"], S2);
    // A plain shell that starts reporting during the wait is picked up.
    let f = fake.clone();
    let adopted = wait_while(
        &disp,
        json!({ "sessionId": S1, "states": ["done"], "timeoutMs": 3000 }),
        move || f.report(S1, "block:shell", rec("done")),
    )
    .await;
    assert_eq!(ids(&adopted), ["block:shell"], "{adopted}");
}

#[tokio::test]
async fn quitting_back_to_the_shell_is_an_exit_once() {
    let (config, fake) = fake_rex().await;
    fake.set("block:a", rec("done"));
    let disp = dispatcher(config);
    let f = fake.clone();
    let got = wait_while(
        &disp,
        json!({ "sessionId": S1, "blockIds": ["block:a"], "states": ["exited"], "timeoutMs": 3000 }),
        move || {
            // An editor in the foreground isn't an exit; the shell coming back is.
            f.block_event(S1, "block:a", "process_changed", json!({ "foreground": { "pid": 101, "name": "vim" } }));
            f.block_event(S1, "block:a", "process_changed", json!({ "foreground": { "pid": 50, "name": "zsh" } }));
        },
    )
    .await;
    assert_eq!(got["agents"][0]["state"], "exited", "{got}");
    assert_eq!(got["agents"][0]["previousState"], "done");
    // A pane that is gone reads as exited, once.
    let gone = disp
        .dispatch("agents_waitFor", json!({ "sessionId": S1, "blockIds": ["block:gone"], "states": ["exited"], "timeoutMs": 500 }))
        .await
        .unwrap();
    assert_eq!(ids(&gone), ["block:gone"], "{gone}");
    let again = disp
        .dispatch(
            "agents_waitFor",
            json!({ "sessionId": S1, "blockIds": ["block:gone"], "states": ["exited"],
                    "after": gone["cursor"], "timeoutMs": 300 }),
        )
        .await
        .unwrap();
    assert_eq!(again["timedOut"], true, "{again}");
}

fn keys_sent(fake: &Fake, block: &str) -> Vec<String> {
    fake.input
        .lock()
        .unwrap()
        .iter()
        .filter(|(b, e)| b == block && e["payload"]["action"] != "release")
        .map(|(_, e)| match e["type"].as_str().unwrap() {
            "paste" => format!("paste:{}", e["payload"]["text"].as_str().unwrap()),
            _ => {
                let mods = e["payload"]["mods"].as_str().unwrap_or("");
                let key = e["payload"]["key"].as_str().unwrap();
                if mods.is_empty() {
                    key.to_owned()
                } else {
                    format!("{mods}+{key}")
                }
            }
        })
        .collect()
}

#[tokio::test]
async fn named_actions_use_the_programs_keys_and_refuse_the_trust_trap() {
    let (config, fake) = fake_rex().await;
    let disp = dispatcher(config);
    // fx approves with enter.
    fake.set(
        "block:a",
        json!({ "state": "blocked", "kind": "permission", "app": "fx", "msg": "shell.run ls" }),
    );
    let f = fake.clone();
    let d = disp.clone();
    let acting = tokio::spawn(async move {
        d.dispatch(
            "agents_act",
            json!({ "sessionId": S1, "blockId": "block:a", "action": "approve",
                                         "settleMs": 0, "timeoutMs": 3000 }),
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    f.report(S1, "block:a", json!({ "state": "working", "app": "fx" }));
    let acted = acting.await.unwrap().unwrap();
    assert_eq!(acted["confirmed"], true, "{acted}");
    assert_eq!(keys_sent(&fake, "block:a"), ["enter"]);
    // Claude Code's folder trust question: enter would pick "No, exit".
    fake.set("block:b", json!({ "state": "blocked", "kind": "permission", "app": "claude-code", "msg": "trust this folder" }));
    let err = disp
        .dispatch("agents_act", json!({ "sessionId": S1, "blockId": "block:b", "action": "approve", "settleMs": 0, "timeoutMs": 1000 }))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("use action trust"), "{err}");
    assert!(keys_sent(&fake, "block:b").is_empty());
    let err = disp
        .dispatch("agents_act", json!({ "sessionId": S1, "blockId": "block:b", "action": "deny", "settleMs": 0, "timeoutMs": 1000 }))
        .await
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("its actions: approve, clear, interrupt, trust"),
        "{err}"
    );
}

#[tokio::test]
async fn a_prompt_can_clear_the_input_and_wait_for_the_turn_to_finish() {
    let (config, fake) = fake_rex().await;
    fake.set("block:a", json!({ "state": "idle", "app": "opencode" }));
    let disp = dispatcher(config);
    let f = fake.clone();
    let d = disp.clone();
    let acting = tokio::spawn(async move {
        d.dispatch("agents_act", json!({ "sessionId": S1, "blockId": "block:a", "paste": "fix it",
                                         "clearInput": true, "finish": true, "settleMs": 0, "timeoutMs": 5000 })).await
    });
    tokio::time::sleep(Duration::from_millis(800)).await;
    // OpenCode finishes on idle, where it also starts.
    f.report(
        S1,
        "block:a",
        json!({ "state": "working", "app": "opencode" }),
    );
    f.report(S1, "block:a", json!({ "state": "idle", "app": "opencode" }));
    let acted = acting.await.unwrap().unwrap();
    assert_eq!(
        (acted["confirmed"].as_bool(), acted["finished"].as_bool()),
        (Some(true), Some(true)),
        "{acted}"
    );
    assert_eq!(
        keys_sent(&fake, "block:a"),
        ["ctrl+key_u", "paste:fix it", "enter"]
    );
}

/// A slash command such as /new changes nothing but the screen, and Claude Code's /clear goes
/// to working, then back to idle: neither waits out the confirm window or the timeout.
#[tokio::test]
async fn slash_commands_confirm_by_the_screen_and_finish_without_done() {
    let (config, fake) = fake_rex().await;
    fake.set("block:a", json!({ "state": "idle", "app": "claude-code" }));
    let disp = dispatcher(config);
    let begun = std::time::Instant::now();
    let new = disp
        .dispatch(
            "agents_act",
            json!({ "sessionId": S1, "blockId": "block:a", "paste": "/new",
                                        "finish": true, "settleMs": 0, "timeoutMs": 30000 }),
        )
        .await
        .unwrap();
    assert_eq!(
        (new["confirmed"].as_bool(), new["finished"].as_bool()),
        (Some(true), Some(true)),
        "{new}"
    );
    assert!(
        begun.elapsed() < Duration::from_secs(6),
        "{:?}",
        begun.elapsed()
    );

    let (f, d) = (fake.clone(), disp.clone());
    let begun = std::time::Instant::now();
    let clearing = tokio::spawn(async move {
        d.dispatch(
            "agents_act",
            json!({ "sessionId": S1, "blockId": "block:a", "paste": "/clear",
                                         "finish": true, "settleMs": 0, "timeoutMs": 30000 }),
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    f.report(
        S1,
        "block:a",
        json!({ "state": "working", "app": "claude-code" }),
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    f.report(
        S1,
        "block:a",
        json!({ "state": "idle", "app": "claude-code" }),
    );
    let cleared = clearing.await.unwrap().unwrap();
    assert_eq!(
        (
            cleared["confirmed"].as_bool(),
            cleared["finished"].as_bool()
        ),
        (Some(true), Some(true)),
        "{cleared}"
    );
    assert!(
        begun.elapsed() < Duration::from_secs(6),
        "{:?}",
        begun.elapsed()
    );

    // `expect: []` asks for the same of any input.
    let typed = disp
        .dispatch(
            "agents_act",
            json!({ "sessionId": S1, "blockId": "block:a", "paste": "y",
                                        "expect": [], "settleMs": 0, "timeoutMs": 30000 }),
        )
        .await
        .unwrap();
    assert_eq!(typed["confirmed"], true, "{typed}");
}
