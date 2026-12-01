//! `write_line` types a line and presses Return in two writes, so it has to keep lines to one
//! terminal from interleaving, and finish a line it started even if its caller stops waiting.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use rex_client::{CONTROL_SUBPROTOCOL, InputStep, RexConfig, RexError, RexHostClient};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_tungstenite::accept_hdr_async;
use tokio_tungstenite::tungstenite::{Message, handshake::server::Response};

const SESSION: &str = "session:s";

/// What the fake terminals received, in order: `(block, data)` for each write.
type Writes = Arc<Mutex<Vec<(String, String)>>>;

/// A fake Rex that records writes. Data connections are refused, so `write_line` falls back to
/// a fixed pause before Return. With `failing_return`, writes of Return fail.
async fn fake_rex(failing_return: bool) -> (RexConfig, Writes) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config =
        RexConfig::with_address(&format!("ws://{}", listener.local_addr().unwrap())).unwrap();
    let writes = Writes::default();
    let log = writes.clone();
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            tokio::spawn(serve(socket, failing_return, log.clone()));
        }
    });
    (config, writes)
}

#[allow(
    clippy::result_large_err,
    reason = "tungstenite fixes the callback error type"
)]
async fn serve(socket: tokio::net::TcpStream, failing_return: bool, writes: Writes) {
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
        let reply = match req["method"].as_str().unwrap() {
            "session.attach" => json!({ "payload": {} }),
            "data.connect" => json!({
                "error": { "code": "not_found", "status": 404, "message": "no data here" }
            }),
            "block.method" => {
                let p = &req["payload"];
                match p["method"].as_str().unwrap() {
                    "format" => json!({ "payload": { "content": "$ ", "total": 2 } }),
                    "write" => {
                        let data = p["args"]["data"].as_str().unwrap().to_owned();
                        let fail = failing_return && data == "\r";
                        writes
                            .lock()
                            .unwrap()
                            .push((p["block_id"].as_str().unwrap().to_owned(), data));
                        if fail {
                            json!({ "error": { "code": "internal", "status": 500, "message": "write failed" } })
                        } else {
                            json!({ "payload": {} })
                        }
                    }
                    other => panic!("unexpected block method {other}"),
                }
            }
            // Input events: the pane "closes" after the second one, as when Enter ends the
            // program.
            "block.event" => {
                let p = &req["payload"];
                let block = p["block_id"].as_str().unwrap().to_owned();
                let mut log = writes.lock().unwrap();
                let seen = log.iter().filter(|(b, _)| *b == block).count();
                if seen >= 2 {
                    json!({ "error": { "code": "not_found", "status": 404, "message": "block not found" } })
                } else {
                    log.push((block, p["event"]["type"].as_str().unwrap().to_owned()));
                    json!({ "payload": {} })
                }
            }
            other => panic!("unexpected Rex method {other}"),
        };
        let mut msg = json!({ "type": "response", "id": req["id"] });
        msg.as_object_mut()
            .unwrap()
            .extend(reply.as_object().unwrap().clone());
        if ws.send(Message::text(msg.to_string())).await.is_err() {
            return;
        }
    }
}

fn data_of(writes: &Writes, block: &str) -> Vec<String> {
    writes
        .lock()
        .unwrap()
        .iter()
        .filter(|(b, _)| b == block)
        .map(|(_, d)| d.clone())
        .collect()
}

#[tokio::test]
async fn lines_written_at_once_to_one_terminal_do_not_interleave() {
    let (config, writes) = fake_rex(false).await;
    let client = RexHostClient::new(config);
    let (a, b, c) = tokio::join!(
        client.write_line(SESSION, "block:one", "echo a", None),
        client.write_line(SESSION, "block:one", "echo b", None),
        client.write_line(SESSION, "block:two", "echo c", None),
    );
    a.unwrap();
    b.unwrap();
    c.unwrap();
    let one = data_of(&writes, "block:one");
    assert!(
        one == ["echo a", "\r", "echo b", "\r"] || one == ["echo b", "\r", "echo a", "\r"],
        "{one:?}"
    );
    assert_eq!(data_of(&writes, "block:two"), ["echo c", "\r"]);
}

#[tokio::test]
async fn a_line_already_typed_is_submitted_after_the_caller_gives_up() {
    let (config, writes) = fake_rex(false).await;
    let client = RexHostClient::new(config);
    let mut line = Box::pin(client.write_line(SESSION, "block:one", "make deploy", None));
    // Give up as soon as the text is typed, while write_line waits to press Return.
    loop {
        tokio::select! {
            _ = &mut line => panic!("write_line finished before the caller gave up"),
            _ = tokio::time::sleep(Duration::from_millis(2)) => {
                if !data_of(&writes, "block:one").is_empty() {
                    break;
                }
            }
        }
    }
    // Dropping the future is what a cancelled call does.
    drop(line);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(data_of(&writes, "block:one"), ["make deploy", "\r"]);
}

#[tokio::test]
async fn a_caller_that_gives_up_before_its_turn_types_nothing() {
    let (config, writes) = fake_rex(false).await;
    let client = RexHostClient::new(config);
    let first = client.write_line(SESSION, "block:one", "first", None);
    tokio::pin!(first);
    // Let the first line start, then queue a second and give up on it while it waits its turn.
    loop {
        tokio::select! {
            _ = &mut first => panic!("the first line finished too soon"),
            _ = tokio::time::sleep(Duration::from_millis(2)) => {
                if !data_of(&writes, "block:one").is_empty() {
                    break;
                }
            }
        }
    }
    let gave_up = tokio::time::timeout(
        Duration::from_millis(5),
        client.write_line(SESSION, "block:one", "second", None),
    )
    .await;
    assert!(gave_up.is_err());
    first.await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(data_of(&writes, "block:one"), ["first", "\r"]);
}

#[tokio::test]
async fn a_failed_return_says_the_line_was_typed() {
    let (config, writes) = fake_rex(true).await;
    let client = RexHostClient::new(config);
    let err = client
        .write_line(SESSION, "block:one", "make deploy", None)
        .await
        .unwrap_err();
    assert!(matches!(err, RexError::ConnectionLost(_)), "{err}");
    let message = err.to_string();
    assert!(
        message.contains("typed but Return could not be pressed"),
        "{message}"
    );
    assert!(message.contains("sendKeys"), "{message}");
    // Return was tried twice, and the line was not typed again.
    assert_eq!(data_of(&writes, "block:one"), ["make deploy", "\r", "\r"]);
}

#[tokio::test]
async fn input_that_closes_its_pane_is_not_an_error() {
    let (config, writes) = fake_rex(false).await;
    let client = RexHostClient::new(config);
    let events = vec![
        InputStep::Event(json!({ "type": "paste", "payload": { "text": "/exit" } })),
        InputStep::Event(
            json!({ "type": "key", "payload": { "key": "enter", "action": "press" } }),
        ),
        InputStep::Event(
            json!({ "type": "key", "payload": { "key": "enter", "action": "release" } }),
        ),
    ];
    client
        .send_input(SESSION, "block:one", events, None)
        .await
        .unwrap();
    assert_eq!(data_of(&writes, "block:one"), ["paste", "key"]);
    // A pane that is gone before anything is sent is still an error.
    let gone = vec![InputStep::Event(
        json!({ "type": "paste", "payload": { "text": "x" } }),
    )];
    assert!(
        client
            .send_input(SESSION, "block:one", gone, None)
            .await
            .is_err()
    );
}
