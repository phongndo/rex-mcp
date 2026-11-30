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
    fake_rex_with(output(), 64).await
}

/// Like Rex, `blob_read` pages never end inside a character, and a page that starts inside one
/// gets each of its leftover bytes back as U+FFFD.
fn blob_page(text: &[u8], offset: usize, page: usize) -> (String, bool) {
    let mut end = (offset + page).min(text.len());
    while end < text.len() && end > offset && (text[end] & 0xC0) == 0x80 {
        end -= 1;
    }
    (
        String::from_utf8_lossy(&text[offset..end]).into_owned(),
        end == text.len(),
    )
}

#[allow(
    clippy::result_large_err,
    reason = "tungstenite fixes the callback error type"
)]
async fn fake_rex_with(text: String, page: usize) -> RexConfig {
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
        let bytes = text.as_bytes();
        while let Some(Ok(Message::Text(frame))) = ws.next().await {
            let req: Value = serde_json::from_str(&frame).unwrap();
            let args = &req["payload"]["args"];
            let payload = match req["payload"]["method"].as_str() {
                Some("format") => {
                    let (first, eof) = blob_page(bytes, 0, page);
                    json!({ "content": first, "id": 9, "total": bytes.len(), "eof": eof })
                }
                // Pages of at most `page` bytes, however many were asked for.
                Some("blob_read") => {
                    let offset = args["offset"].as_u64().unwrap() as usize;
                    let (data, eof) = blob_page(bytes, offset, page);
                    json!({ "id": 9, "data": data, "total": bytes.len(), "eof": eof })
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

fn dispatcher(config: RexConfig) -> RexDispatcher {
    RexDispatcher::new(
        Arc::new(RexRuntimePool::new(config)),
        Arc::new(build_catalog()),
        PolicyEngine::new(OwnershipRegistry::new(), AuditLogger::noop()),
        Principal::local_stdio(Preset::Full),
        AmbientContext::default(),
        WebhookBroker::default(),
    )
}

async fn tail_lines(text: &str, page: usize, max_bytes: usize) -> Vec<String> {
    let tail = dispatcher(fake_rex_with(text.to_owned(), page).await)
        .dispatch(
            "terminals_readTail",
            json!({ "sessionId": "session:s", "blockId": "block:b", "maxBytes": max_bytes }),
        )
        .await
        .unwrap();
    tail["lines"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l.as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn a_tail_that_starts_on_a_line_keeps_it() {
    // 12 bytes reach back exactly to the start of MATCH.
    assert_eq!(
        tail_lines("old\nMATCH\nprompt", 64, 12).await,
        ["MATCH", "prompt"]
    );
    // One byte less cuts it, so it is dropped.
    assert_eq!(tail_lines("old\nMATCH\nprompt", 64, 11).await, ["prompt"]);
}

/// Every cut point through lines of 2-, 3- and 4-byte characters, including a real U+FFFD, gives
/// whole lines that end at the last one, each once and in order (or, below one line, its end).
#[tokio::test]
async fn tails_cut_through_characters_keep_whole_lines() {
    for ch in ["\u{e9}", "\u{4e16}", "\u{1f389}", "\u{fffd}"] {
        let text: String = (1..=30).map(|n| format!("{ch}{n}{ch}\n")).collect();
        let text = text.trim_end().to_owned();
        for max_bytes in 1..=60 {
            for page in [5, 64] {
                let lines = tail_lines(&text, page, max_bytes).await;
                let last = format!("{ch}30{ch}");
                if max_bytes < last.len() {
                    // Shorter than the last line: its end is all there is, and it is kept.
                    assert_eq!(lines.len(), 1, "{ch:?} maxBytes {max_bytes} page {page}");
                    assert!(
                        last.ends_with(lines[0].as_str()),
                        "{ch:?} maxBytes {max_bytes} page {page}: {lines:?}"
                    );
                    continue;
                }
                let numbers: Vec<usize> = lines
                    .iter()
                    .map(|l| {
                        l.strip_prefix(ch)
                            .and_then(|l| l.strip_suffix(ch))
                            .and_then(|n| n.parse().ok())
                            .unwrap_or_else(|| {
                                panic!("{ch:?} maxBytes {max_bytes} page {page}: line {l:?} in {lines:?}")
                            })
                    })
                    .collect();
                let expected: Vec<usize> = (31 - numbers.len()..=30).collect();
                assert_eq!(numbers, expected, "{ch:?} maxBytes {max_bytes} page {page}");
            }
        }
    }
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
