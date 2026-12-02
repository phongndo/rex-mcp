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

/// A fake Rex that answers every request. `drop_first` closes the first connection.
async fn fake_rex(drop_first: Arc<Notify>) -> (RexConfig, Requests) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config =
        RexConfig::with_address(&format!("ws://{}", listener.local_addr().unwrap())).unwrap();
    let requests = Requests::default();
    let log = requests.clone();
    tokio::spawn(async move {
        let mut number = 0;
        while let Ok((socket, _)) = listener.accept().await {
            number += 1;
            let drop_now = (number == 1).then(|| drop_first.clone());
            tokio::spawn(serve(socket, number, log.clone(), drop_now));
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
    drop_now: Option<Arc<Notify>>,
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
                match &drop_now {
                    Some(signal) => signal.notified().await,
                    None => std::future::pending().await,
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
        let msg = json!({ "type": "response", "id": req["id"], "payload": {} });
        if ws.send(Message::text(msg.to_string())).await.is_err() {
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
    let (config, requests) = fake_rex(drop_first.clone()).await;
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
