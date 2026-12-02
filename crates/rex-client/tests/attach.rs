//! Session attachments belong to one control connection: after a reconnect, a call that needs
//! the session attaches again on the new connection.

use std::sync::{Arc, Mutex};

use futures_util::{SinkExt, StreamExt};
use rex_client::{CONTROL_SUBPROTOCOL, RexConfig, RexHostClient};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio_tungstenite::accept_hdr_async;
use tokio_tungstenite::tungstenite::{Message, handshake::server::Response};

const SESSION: &str = "session:s";

/// `(connection number, method)` for each request the fake Rex received.
type Requests = Arc<Mutex<Vec<(usize, String)>>>;

/// How the fake Rex ends its first connection.
#[derive(Clone)]
enum First {
    /// When notified.
    DropOn(Arc<Notify>),
    /// Right after it answers the first attach.
    CloseAfterAttach,
    /// On the first request that isn't an attach, without answering it.
    SwallowCall,
}

/// A fake Rex that answers every request, and ends its first connection as `first` says.
async fn fake_rex(first: First) -> (RexConfig, Requests) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config =
        RexConfig::with_address(&format!("ws://{}", listener.local_addr().unwrap())).unwrap();
    let requests = Requests::default();
    let log = requests.clone();
    tokio::spawn(async move {
        let mut number = 0;
        while let Ok((socket, _)) = listener.accept().await {
            number += 1;
            let ending = (number == 1).then(|| first.clone());
            tokio::spawn(serve(socket, number, log.clone(), ending));
        }
    });
    (config, requests)
}

#[allow(
    clippy::result_large_err,
    reason = "tungstenite fixes the callback error type"
)]
async fn serve(
    socket: tokio::net::TcpStream,
    number: usize,
    requests: Requests,
    ending: Option<First>,
) {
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
    loop {
        let text = tokio::select! {
            () = async {
                match &ending {
                    Some(First::DropOn(signal)) => signal.notified().await,
                    _ => std::future::pending().await,
                }
            } => {
                let _ = ws.close(None).await;
                return;
            }
            message = ws.next() => match message {
                Some(Ok(Message::Text(text))) => text,
                _ => return,
            },
        };
        let req: Value = serde_json::from_str(&text).unwrap();
        requests
            .lock()
            .unwrap()
            .push((number, req["method"].as_str().unwrap().to_owned()));
        if matches!(ending, Some(First::SwallowCall)) && req["method"] != "session.attach" {
            let _ = ws.close(None).await;
            return;
        }
        let msg = json!({ "type": "response", "id": req["id"], "payload": {} });
        if ws.send(Message::text(msg.to_string())).await.is_err() {
            return;
        }
        if matches!(ending, Some(First::CloseAfterAttach)) && req["method"] == "session.attach" {
            let _ = ws.close(None).await;
            return;
        }
    }
}

fn attaches(requests: &Requests) -> Vec<usize> {
    requests
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, method)| method == "session.attach")
        .map(|(number, _)| *number)
        .collect()
}

#[tokio::test]
async fn a_reconnected_control_connection_attaches_again() {
    let drop_first = Arc::new(Notify::new());
    let (config, requests) = fake_rex(First::DropOn(drop_first.clone())).await;
    let client = RexHostClient::new(config);
    let call = || {
        client.control().call(
            "block.method",
            Some(json!({ "session_id": SESSION, "block_id": "block:b", "method": "process" })),
            None,
        )
    };

    call().await.unwrap();
    call().await.unwrap();
    assert_eq!(attaches(&requests), [1], "one attach per connection");

    drop_first.notify_one();
    client.control().disconnected().await;

    call().await.unwrap();
    assert_eq!(
        attaches(&requests),
        [1, 2],
        "the new connection attaches too"
    );
}

/// Every request that needs the session went over a connection that attached to it first.
fn each_request_follows_an_attach_on_its_connection(requests: &Requests) {
    let requests = requests.lock().unwrap();
    for (at, (number, method)) in requests.iter().enumerate() {
        if method != "session.attach" {
            assert!(
                requests[..at]
                    .iter()
                    .any(|(n, m)| n == number && m == "session.attach"),
                "{method} on connection {number} before an attach there: {requests:?}"
            );
        }
    }
}

#[tokio::test]
async fn a_call_never_goes_out_on_a_connection_that_did_not_attach() {
    for _ in 0..20 {
        let (config, requests) = fake_rex(First::CloseAfterAttach).await;
        let client = RexHostClient::new(config);
        let call = || {
            client.control().call(
                "block.method",
                Some(json!({ "session_id": SESSION, "block_id": "block:b", "method": "process" })),
                None,
            )
        };
        // The connection closes right after the attach: the call either fails, or goes out on
        // a fresh connection that attached first. The next call succeeds.
        let _ = call().await;
        call().await.unwrap();
        each_request_follows_an_attach_on_its_connection(&requests);
    }
}

#[tokio::test]
async fn a_call_that_left_is_never_sent_again() {
    let (config, requests) = fake_rex(First::SwallowCall).await;
    let client = RexHostClient::new(config);
    let result = client
        .control()
        .call(
            "block.method",
            Some(json!({ "session_id": SESSION, "block_id": "block:b", "method": "write" })),
            None,
        )
        .await;
    // It reached Rex and may have run: the caller hears so, and it isn't sent again.
    assert_eq!(result.unwrap_err().tag(), "RexConnectionLost");
    let calls = requests
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, method)| method == "block.method")
        .count();
    assert_eq!(calls, 1);
}
