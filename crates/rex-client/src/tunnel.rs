//! TCP tunnels through Rex `com.superlogical.tunnel` blocks.
//!
//! A dial tunnel block connects to a fixed `host:port` on the Rex server's machine for every
//! `rex.data.bytes.v1` stream its owner opens (like `ssh -L`). Each stream carries one TCP
//! connection: an empty binary message is a half-close (TCP FIN), Close `1000` after either side
//! half-closed is success, and any other close resets the connection. One FIN is enough because a
//! peer may close once it has sent everything, as an HTTP server does after its response, before
//! the other side finished sending. Only the client that created the block owns it, and ownership
//! ends when that client's control connection drops.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::sync::oneshot;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use uuid::Uuid;

use crate::control::RexWs;
use crate::data::open_bytes_stream_with_cap;
use crate::{DATA_SUBPROTOCOL_BYTES, RexEndpoint, RexError};

pub const TUNNEL_DIAL_FLAVOR: &str = "com.superlogical.tunnel.dial";

/// Largest message Rex may send on a tunnel stream (it sends 32 KiB today).
const MAX_TUNNEL_MESSAGE: usize = 1 << 20;
/// Largest message this client sends, matching the upload chunk size Rex accepts.
const SEND_CHUNK: usize = 65_536;
const PIPE_CAPACITY: usize = 256 * 1024;
const ABORT_CODE: u16 = 4001;

/// One TCP connection carried through a dial tunnel. Reads and writes behave like a socket:
/// `shutdown` sends a half-close, and a read of 0 bytes means the far side sent its FIN.
///
/// Dropping the stream before it finishes resets the far connection.
pub struct RexTunnelStream {
    io: DuplexStream,
    done: Option<oneshot::Receiver<Result<(), RexError>>>,
    /// Dropping this (when the stream is dropped) tells the pump the caller is gone.
    _cancel: oneshot::Sender<()>,
}

impl RexTunnelStream {
    /// Takes the stream's outcome, for a caller that hands the stream on (to an HTTP client,
    /// say) and later wants to know why it ended, such as the target refusing the connection
    /// (`RexError::Refused`). `finish` then reports success without waiting.
    pub fn take_outcome(&mut self) -> Option<oneshot::Receiver<Result<(), RexError>>> {
        self.done.take()
    }

    /// Sends this side's FIN and waits until Rex confirms the connection finished cleanly
    /// (Close 1000 after a FIN; see the module docs).
    pub async fn finish(mut self) -> Result<(), RexError> {
        let _ = self.io.shutdown().await;
        match self.done.take() {
            Some(done) => done.await.unwrap_or_else(|_| {
                Err(RexError::TransferIncomplete(
                    "tunnel stream ended without confirmation".into(),
                ))
            }),
            None => Ok(()),
        }
    }
}

impl AsyncRead for RexTunnelStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for RexTunnelStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// Opens one stream on a dial tunnel from a `data.connect` ticket.
pub(crate) async fn open_tunnel_stream(
    endpoint: &RexEndpoint,
    ticket: &str,
    connect_timeout: Duration,
) -> Result<RexTunnelStream, RexError> {
    let ws =
        open_bytes_stream_with_cap(endpoint, ticket, connect_timeout, MAX_TUNNEL_MESSAGE).await?;
    let (caller, pump_side) = tokio::io::duplex(PIPE_CAPACITY);
    let (done_tx, done_rx) = oneshot::channel();
    let (cancel_tx, cancel_rx) = oneshot::channel();
    tokio::spawn(async move {
        let result = pump(ws, pump_side, cancel_rx).await;
        let _ = done_tx.send(result);
    });
    Ok(RexTunnelStream {
        io: caller,
        done: Some(done_rx),
        _cancel: cancel_tx,
    })
}

/// How far a tunnel stream has got towards finishing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ends {
    /// Both directions are open.
    Open,
    /// The caller sent its FIN; bytes still come from the far side.
    Local,
    /// The far side sent its FIN; the caller may still write.
    Remote,
    /// Both FINs were exchanged: only Rex's close is left.
    Both,
    /// Both FINs were exchanged and the caller dropped the stream: Rex's close is still read,
    /// for nobody.
    BothCallerGone,
}

impl Ends {
    fn local_ended(self) -> bool {
        matches!(self, Self::Local | Self::Both | Self::BothCallerGone)
    }

    fn remote_ended(self) -> bool {
        matches!(self, Self::Remote | Self::Both | Self::BothCallerGone)
    }

    fn end_local(self) -> Self {
        if self.remote_ended() {
            Self::Both
        } else {
            Self::Local
        }
    }

    fn end_remote(self) -> Self {
        if self.local_ended() {
            Self::Both
        } else {
            Self::Remote
        }
    }
}

/// Relays bytes between the caller's pipe and the WebSocket until both directions finish.
///
/// If the caller drops the stream before both directions ended, the far connection is reset
/// (close 4001) instead of being left half-open.
async fn pump(
    mut ws: RexWs,
    pipe: DuplexStream,
    mut cancel: oneshot::Receiver<()>,
) -> Result<(), RexError> {
    let (mut from_caller, mut to_caller) = tokio::io::split(pipe);
    let mut buf = vec![0u8; SEND_CHUNK];
    let mut ends = Ends::Open;
    loop {
        tokio::select! {
            _ = &mut cancel, if ends != Ends::BothCallerGone => {
                if ends != Ends::Both {
                    return abort(&mut ws, "caller dropped the stream").await;
                }
                // Both FINs were exchanged: just let Rex confirm with Close 1000.
                ends = Ends::BothCallerGone;
            }
            read = from_caller.read(&mut buf), if !ends.local_ended() => {
                match read {
                    Ok(0) => {
                        ends = ends.end_local();
                        ws.send(Message::Binary(Vec::new().into())).await?;
                    }
                    Ok(n) => ws.send(Message::Binary(buf[..n].to_vec().into())).await?,
                    // The caller dropped its end: reset the far connection.
                    Err(_) => return abort(&mut ws, "caller dropped the stream").await,
                }
            }
            message = ws.next() => {
                match message.transpose().map_err(|e| RexError::ConnectionLost(e.to_string()))? {
                    Some(Message::Binary(chunk)) if chunk.is_empty() => {
                        if ends.remote_ended() {
                            return abort(&mut ws, "server sent a second half-close").await;
                        }
                        ends = ends.end_remote();
                        let _ = to_caller.shutdown().await;
                    }
                    Some(Message::Binary(chunk)) => {
                        if ends.remote_ended() {
                            return abort(&mut ws, "server sent bytes after its half-close").await;
                        }
                        if to_caller.write_all(&chunk).await.is_err() {
                            return abort(&mut ws, "caller dropped the stream").await;
                        }
                    }
                    Some(Message::Close(frame)) => {
                        let code = frame.as_ref().map(|f| u16::from(f.code));
                        let reason = frame.as_ref().map(|f| f.reason.to_string()).unwrap_or_default();
                        return classify_tunnel_close(code, &reason, ends.local_ended(), ends.remote_ended());
                    }
                    Some(Message::Ping(_) | Message::Pong(_)) => {}
                    Some(_) => return abort(&mut ws, "unexpected frame on tunnel stream").await,
                    None => {
                        return Err(RexError::TransferIncomplete(
                            "tunnel stream ended without a close frame".into(),
                        ));
                    }
                }
            }
        }
    }
}

async fn abort(ws: &mut RexWs, reason: &str) -> Result<(), RexError> {
    let _ = ws
        .send(Message::Close(Some(CloseFrame {
            code: CloseCode::Library(ABORT_CODE),
            reason: reason.to_owned().into(),
        })))
        .await;
    Err(RexError::DataStreamFailed(reason.to_owned()))
}

/// Interprets how Rex ended a tunnel stream.
pub fn classify_tunnel_close(
    code: Option<u16>,
    reason: &str,
    local_ended: bool,
    remote_ended: bool,
) -> Result<(), RexError> {
    match code {
        Some(1000) if local_ended || remote_ended => Ok(()),
        Some(1000) => Err(RexError::TransferIncomplete(
            "tunnel closed before either side finished".into(),
        )),
        // Rex closes with 1001 when the dial target refused or dropped the connection.
        Some(1001) => Err(RexError::Refused(format!(
            "tunnel target refused or reset the connection{}",
            suffix(reason)
        ))),
        Some(1008) => Err(RexError::NotSupported(format!(
            "tunnel stream unavailable{}",
            suffix(reason)
        ))),
        Some(4000) => Err(RexError::BlockClosed("tunnel".into())),
        // Observed (Rex API 18): a stream opened by a client that does not own the tunnel is
        // accepted, then closed with 4006 once data flows. Ownership ends when the owner's
        // control connection drops and is never handed back.
        Some(4006) => Err(RexError::Conflict(format!(
            "this client does not own the tunnel (close 4006{})",
            suffix(reason)
        ))),
        Some(other) => Err(RexError::DataStreamFailed(format!(
            "tunnel stream closed with code {other}{}",
            suffix(reason)
        ))),
        None => Err(RexError::TransferIncomplete(
            "tunnel stream closed without a close code".into(),
        )),
    }
}

fn suffix(reason: &str) -> String {
    if reason.is_empty() {
        String::new()
    } else {
        format!(": {reason}")
    }
}

/// Arguments for `session.new_block` with the dial flavor.
pub(crate) fn dial_block_args(
    session_id: &str,
    host: &str,
    port: u16,
    label: Option<&str>,
    client_address: Option<&str>,
) -> Value {
    let mut options = json!({ "host": host, "port": port });
    if let Some(address) = client_address {
        options["client_address"] = Value::String(address.to_owned());
    }
    let mut args = json!({
        "session_id": session_id,
        "flavor": TUNNEL_DIAL_FLAVOR,
        "options": options,
    });
    if let Some(label) = label {
        args["label"] = Value::String(label.to_owned());
    }
    args
}

/// A fresh `conn:<uuid>` data reference for one tunnel stream.
pub(crate) fn new_conn_ref() -> String {
    format!("conn:{}", Uuid::new_v4().hyphenated())
}

/// Ticket request for one tunnel stream.
pub(crate) fn conn_ticket_args(session_id: &str, block_id: &str) -> Value {
    json!({
        "session_id": session_id,
        "block_id": block_id,
        "data_ref_id": new_conn_ref(),
        "subprotocol": DATA_SUBPROTOCOL_BYTES,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::{MSG_WELCOME_FOR_TESTS, encode_hello_from_ticket};
    use futures_util::{SinkExt, StreamExt};
    use tokio::net::TcpListener;
    use tokio_tungstenite::accept_hdr_async;
    use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};

    const TICKET: &str = "AAECAwQFBgcICQoLDA0ODw";

    #[allow(
        clippy::result_large_err,
        reason = "tungstenite fixes the handshake callback error type"
    )]
    async fn serve_echo_tunnel(listener: TcpListener, close_code: u16) {
        let (socket, _) = listener.accept().await.unwrap();
        let mut ws = accept_hdr_async(socket, |_: &Request, mut response: Response| {
            response.headers_mut().insert(
                "Sec-WebSocket-Protocol",
                DATA_SUBPROTOCOL_BYTES.parse().unwrap(),
            );
            Ok(response)
        })
        .await
        .unwrap();
        assert_eq!(
            &ws.next().await.unwrap().unwrap().into_data()[..],
            &encode_hello_from_ticket(TICKET).unwrap()
        );
        let mut welcome = vec![0; 32];
        welcome[0] = MSG_WELCOME_FOR_TESTS;
        welcome[24] = 1;
        ws.send(Message::Binary(welcome.into())).await.unwrap();
        // Echo everything back upper-cased until the client half-closes, then half-close too.
        loop {
            let Message::Binary(bytes) = ws.next().await.unwrap().unwrap() else {
                panic!("expected binary");
            };
            if bytes.is_empty() {
                break;
            }
            ws.send(Message::Binary(bytes.to_ascii_uppercase().into()))
                .await
                .unwrap();
        }
        ws.send(Message::Binary(Vec::new().into())).await.unwrap();
        ws.send(Message::Close(Some(CloseFrame {
            code: CloseCode::from(close_code),
            reason: "".into(),
        })))
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn carries_bytes_both_ways_and_confirms_completion() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = RexEndpoint::Url(format!("ws://{}", listener.local_addr().unwrap()));
        tokio::spawn(serve_echo_tunnel(listener, 1000));
        let mut stream = open_tunnel_stream(&endpoint, TICKET, Duration::from_secs(2))
            .await
            .unwrap();
        stream.write_all(b"hello tunnel").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut echoed = Vec::new();
        stream.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(echoed, b"HELLO TUNNEL");
        stream.finish().await.unwrap();
    }

    #[tokio::test]
    async fn reports_an_error_close_after_the_bytes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = RexEndpoint::Url(format!("ws://{}", listener.local_addr().unwrap()));
        tokio::spawn(serve_echo_tunnel(listener, 1011));
        let mut stream = open_tunnel_stream(&endpoint, TICKET, Duration::from_secs(2))
            .await
            .unwrap();
        stream.write_all(b"x").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut echoed = Vec::new();
        stream.read_to_end(&mut echoed).await.unwrap();
        assert!(matches!(
            stream.finish().await,
            Err(RexError::DataStreamFailed(_))
        ));
    }

    #[tokio::test]
    #[allow(
        clippy::result_large_err,
        reason = "tungstenite fixes the handshake callback error type"
    )]
    async fn dropping_a_stream_midway_resets_the_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = RexEndpoint::Url(format!("ws://{}", listener.local_addr().unwrap()));
        let (closed_tx, closed_rx) = oneshot::channel();
        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut ws = accept_hdr_async(socket, |_: &Request, mut response: Response| {
                response.headers_mut().insert(
                    "Sec-WebSocket-Protocol",
                    DATA_SUBPROTOCOL_BYTES.parse().unwrap(),
                );
                Ok(response)
            })
            .await
            .unwrap();
            ws.next().await.unwrap().unwrap();
            let mut welcome = vec![0; 32];
            welcome[0] = MSG_WELCOME_FOR_TESTS;
            welcome[24] = 1;
            ws.send(Message::Binary(welcome.into())).await.unwrap();
            // A silent target: never answers. Report how the client ended the stream.
            loop {
                match ws.next().await {
                    Some(Ok(Message::Close(frame))) => {
                        let _ = closed_tx.send(frame.map(|f| u16::from(f.code)));
                        return;
                    }
                    Some(Ok(_)) => {}
                    _ => {
                        let _ = closed_tx.send(None);
                        return;
                    }
                }
            }
        });
        let mut stream = open_tunnel_stream(&endpoint, TICKET, Duration::from_secs(2))
            .await
            .unwrap();
        stream.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
        drop(stream);
        let code = tokio::time::timeout(Duration::from_secs(2), closed_rx)
            .await
            .expect("the dropped stream must be torn down, not left half-open")
            .unwrap();
        assert_eq!(code, Some(ABORT_CODE));
    }

    #[test]
    fn ends_reach_both_from_either_side() {
        assert_eq!(Ends::Open.end_local().end_remote(), Ends::Both);
        assert_eq!(Ends::Open.end_remote().end_local(), Ends::Both);
        assert!(Ends::Local.local_ended() && !Ends::Local.remote_ended());
        assert!(Ends::Remote.remote_ended() && !Ends::Remote.local_ended());
        assert!(Ends::BothCallerGone.local_ended() && Ends::BothCallerGone.remote_ended());
    }

    #[test]
    fn classifies_tunnel_closes() {
        assert!(classify_tunnel_close(Some(1000), "", true, true).is_ok());
        // A server that closes after its response, before the client half-closed, finished.
        assert!(classify_tunnel_close(Some(1000), "", false, true).is_ok());
        assert!(classify_tunnel_close(Some(1000), "", true, false).is_ok());
        assert!(classify_tunnel_close(Some(1000), "", false, false).is_err());
        assert!(matches!(
            classify_tunnel_close(Some(1001), "data provider canceled", false, false),
            Err(RexError::Refused(_))
        ));
        assert!(classify_tunnel_close(None, "", true, true).is_err());
        assert!(matches!(
            classify_tunnel_close(Some(4006), "data stream broke a rule", true, false),
            Err(RexError::Conflict(_))
        ));
    }
}
