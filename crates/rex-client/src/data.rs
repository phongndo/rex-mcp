use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

use crate::RexEndpoint;
use crate::RexError;
use crate::control::dial_ws_tcp_or_unix;

pub const DATA_SUBPROTOCOL_TERMINAL: &str = "rex.data.terminal.v1";
pub const DATA_SUBPROTOCOL_BYTES: &str = "rex.data.bytes.v1";
const UPLOAD_CHUNK_SIZE: usize = 65_536;

const MSG_HELLO: u8 = 0x01;
const MSG_RESUME: u8 = 0x02;
const MSG_WELCOME: u8 = 0x81;
const MSG_REJECT: u8 = 0x82;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataWelcome {
    pub reconnect_token: [u8; 16],
    pub resume_ttl_ms: u32,
    pub channel_nonce: u64,
}

/// Encodes a 17-byte `HELLO` frame from a 22-character base64url ticket.
pub fn encode_hello_from_ticket(ticket: &str) -> Result<[u8; 17], RexError> {
    let raw = URL_SAFE_NO_PAD
        .decode(ticket)
        .map_err(|e| RexError::InvalidResponse(format!("invalid base64url data ticket: {e}")))?;
    if raw.len() != 16 {
        return Err(RexError::InvalidResponse(format!(
            "expected 16-byte data ticket, got {} bytes",
            raw.len()
        )));
    }
    let mut frame = [0u8; 17];
    frame[0] = MSG_HELLO;
    frame[1..17].copy_from_slice(&raw);
    Ok(frame)
}

/// Encodes a 25-byte `RESUME` frame.
pub fn encode_resume(reconnect_token: &[u8; 16], bytes_received: u64) -> [u8; 25] {
    let mut frame = [0u8; 25];
    frame[0] = MSG_RESUME;
    frame[1..17].copy_from_slice(reconnect_token);
    frame[17..25].copy_from_slice(&bytes_received.to_le_bytes());
    frame
}

/// Decodes a `WELCOME` (32 bytes) or `REJECT` (2 bytes) server reply.
pub fn decode_server_handshake(bytes: &[u8]) -> Result<DataWelcome, RexError> {
    if bytes.is_empty() {
        return Err(RexError::Handshake("empty data handshake reply".to_owned()));
    }
    match bytes[0] {
        MSG_WELCOME => {
            if bytes.len() != 32 {
                return Err(RexError::Handshake(format!(
                    "expected 32-byte WELCOME, got {}",
                    bytes.len()
                )));
            }
            let mut reconnect_token = [0u8; 16];
            reconnect_token.copy_from_slice(&bytes[1..17]);
            let resume_ttl_ms = u32::from_le_bytes(bytes[20..24].try_into().unwrap());
            let channel_nonce = u64::from_le_bytes(bytes[24..32].try_into().unwrap());
            if channel_nonce == 0 {
                return Err(RexError::Handshake(
                    "WELCOME channel nonce must be non-zero".to_owned(),
                ));
            }
            Ok(DataWelcome {
                reconnect_token,
                resume_ttl_ms,
                channel_nonce,
            })
        }
        MSG_REJECT => {
            let reason = bytes.get(1).copied().unwrap_or(0);
            let message = match reason {
                0x01 => "ticket or token unknown, expired, used, or session missing",
                0x02 => "client already holds a data connection for this block",
                0x03 => "stream unavailable or block closed",
                0x04 => "server data connection limit reached",
                0x05 => "malformed or timed-out data handshake",
                0x06 => "server internal failure",
                0x07 => "ticket issued for a different subprotocol",
                _ => "unknown rejection reason",
            };
            Err(RexError::DataRejected {
                reason,
                message: message.to_owned(),
            })
        }
        other => Err(RexError::Handshake(format!(
            "unexpected data handshake tag 0x{other:02x}"
        ))),
    }
}

/// Signal emitted by a terminal's live data stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TerminalActivity {
    /// Initial handshake completed and snapshot phase is live.
    Ready,
    /// Program wrote `bytes` of output (excluding verified Rex APC control messages).
    Output { bytes: usize },
    /// Program exited with `exit_code`.
    Exited { exit_code: i64 },
    /// Underlying block closed (`4000`).
    Closed,
}

#[derive(Deserialize)]
struct RexApcEnvelope {
    #[serde(rename = "type")]
    kind: String,
    exit_code: Option<i64>,
}

/// Streaming parser that splits program output bytes from `ESC _ rex1;<nonce>;<json> ESC \` frames
/// across arbitrary WebSocket chunk boundaries.
pub struct TerminalStreamParser {
    prefix: Vec<u8>,
    buf: Vec<u8>,
    in_apc: bool,
    saw_esc_in_apc: bool,
}

impl TerminalStreamParser {
    pub fn new(channel_nonce: u64) -> Self {
        Self {
            prefix: format!("rex1;{channel_nonce};").into_bytes(),
            buf: Vec::new(),
            in_apc: false,
            saw_esc_in_apc: false,
        }
    }

    /// Feeds raw stream bytes and returns `(program_output_bytes, parsed_exit_codes)`.
    pub fn push(&mut self, chunk: &[u8]) -> (usize, Vec<i64>) {
        let mut output_bytes = 0usize;
        let mut exits = Vec::new();
        let mut i = 0;

        while i < chunk.len() {
            if !self.in_apc {
                if self.buf.is_empty() {
                    if let Some(rel) = chunk[i..].iter().position(|&b| b == 0x1b) {
                        output_bytes += rel;
                        i += rel;
                        self.buf.push(0x1b);
                        i += 1;
                    } else {
                        output_bytes += chunk.len() - i;
                        break;
                    }
                } else if self.buf.len() == 1 && self.buf[0] == 0x1b {
                    if chunk[i] == b'_' {
                        self.buf.clear();
                        self.in_apc = true;
                        self.saw_esc_in_apc = false;
                        i += 1;
                    } else {
                        // Not an APC start; flush pending ESC as normal output.
                        output_bytes += 1;
                        self.buf.clear();
                    }
                }
            } else {
                let b = chunk[i];
                i += 1;
                if self.saw_esc_in_apc {
                    if b == b'\\' {
                        // Complete APC sequence: inspect whether it matches our channel nonce.
                        if self.buf.starts_with(&self.prefix) {
                            let json_slice = &self.buf[self.prefix.len()..];
                            if let Ok(msg) = serde_json::from_slice::<RexApcEnvelope>(json_slice)
                                && msg.kind == "child_exited"
                                && let Some(code) = msg.exit_code
                            {
                                exits.push(code);
                            }
                        } else {
                            // Unmatched nonce (or non-Rex APC): program-printed bytes.
                            output_bytes += 2 + self.buf.len() + 2;
                        }
                        self.buf.clear();
                        self.in_apc = false;
                        self.saw_esc_in_apc = false;
                    } else {
                        self.buf.push(0x1b);
                        if b == 0x1b {
                            self.saw_esc_in_apc = true;
                        } else {
                            self.buf.push(b);
                            self.saw_esc_in_apc = false;
                        }
                    }
                } else if b == 0x1b {
                    self.saw_esc_in_apc = true;
                } else {
                    self.buf.push(b);
                }
            }
        }

        (output_bytes, exits)
    }
}

/// Opens a `rex.data.terminal.v1` data stream using a ticket from `data.connect` and streams
/// [`TerminalActivity`] items until the stream ends or the receiver is dropped.
pub async fn open_terminal_activity(
    endpoint: RexEndpoint,
    ticket: String,
) -> Result<mpsc::Receiver<Result<TerminalActivity, RexError>>, RexError> {
    let hello = encode_hello_from_ticket(&ticket)?;
    let url = endpoint.ws_url("/api/data");
    let mut req = url
        .into_client_request()
        .map_err(|e| RexError::Connection(format!("invalid data URL: {e}")))?;
    req.headers_mut().insert(
        "Sec-WebSocket-Protocol",
        http::HeaderValue::from_static(DATA_SUBPROTOCOL_TERMINAL),
    );
    let mut ws = dial_ws_tcp_or_unix(&endpoint, req).await?;
    ws.send(Message::Binary(hello.to_vec().into()))
        .await
        .map_err(|e| RexError::Connection(format!("failed sending data HELLO: {e}")))?;

    let first = ws
        .next()
        .await
        .ok_or_else(|| RexError::Handshake("data socket closed before WELCOME".to_owned()))?
        .map_err(|e| RexError::Handshake(format!("data handshake read failed: {e}")))?;
    let welcome = match first {
        Message::Binary(bytes) => decode_server_handshake(&bytes)?,
        other => {
            return Err(RexError::Handshake(format!(
                "expected binary WELCOME, got {other:?}"
            )));
        }
    };

    let (tx, rx) = mpsc::channel(256);
    let _ = tx.send(Ok(TerminalActivity::Ready)).await;

    tokio::spawn(async move {
        let mut parser = TerminalStreamParser::new(welcome.channel_nonce);
        while let Some(item) = ws.next().await {
            match item {
                Ok(Message::Binary(bytes)) => {
                    let (out_bytes, exits) = parser.push(&bytes);
                    if out_bytes > 0
                        && tx
                            .send(Ok(TerminalActivity::Output { bytes: out_bytes }))
                            .await
                            .is_err()
                    {
                        break;
                    }
                    for exit_code in exits {
                        if tx
                            .send(Ok(TerminalActivity::Exited { exit_code }))
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                }
                Ok(Message::Close(frame)) => {
                    let code = frame.as_ref().map(|f| u16::from(f.code));
                    if code == Some(4000) {
                        let _ = tx.send(Ok(TerminalActivity::Closed)).await;
                    }
                    break;
                }
                Ok(Message::Ping(_) | Message::Pong(_) | Message::Text(_) | Message::Frame(_)) => {}
                Err(e) => {
                    let _ = tx
                        .send(Err(RexError::ConnectionLost(format!(
                            "data stream error: {e}"
                        ))))
                        .await;
                    break;
                }
            }
        }
    });

    Ok(rx)
}

/// Default per-frame stall timeout for `rex.data.bytes.v1` transfers (Rex never sends WS pings).
pub const DEFAULT_TRANSFER_STALL_TIMEOUT: Duration = Duration::from_secs(30);

/// Splits an upload payload into WebSocket frames of at most 64 KiB (`rex.data.bytes.v1` limit).
pub fn upload_chunks(bytes: &[u8]) -> impl Iterator<Item = &[u8]> {
    bytes.chunks(UPLOAD_CHUNK_SIZE)
}

/// Interprets the final close frame of a `rex.data.bytes.v1` download stream.
pub fn classify_download_close(
    block_id: &str,
    saw_eof: bool,
    code: Option<u16>,
    reason: &str,
) -> Result<(), RexError> {
    match code {
        Some(1000) if saw_eof => Ok(()),
        Some(1000) => Err(RexError::TransferIncomplete(
            "server closed download stream with 1000 before empty EOF frame".to_owned(),
        )),
        Some(4000) => Err(RexError::BlockClosed(block_id.to_owned())),
        Some(other) => {
            let detail = if reason.is_empty() {
                format!("download stream closed with code {other}")
            } else {
                format!("download stream closed with code {other}: {reason}")
            };
            Err(RexError::DataStreamFailed(detail))
        }
        None => Err(RexError::TransferIncomplete(
            "download stream closed without WebSocket close code 1000".to_owned(),
        )),
    }
}

/// Interprets the final close frame of a `rex.data.bytes.v1` upload stream.
pub fn classify_upload_close(
    block_id: &str,
    code: Option<u16>,
    reason: &str,
) -> Result<(), RexError> {
    match code {
        Some(1000) => Ok(()),
        Some(4000) => Err(RexError::BlockClosed(block_id.to_owned())),
        Some(4006) => Err(RexError::TransferIncomplete(format!(
            "upload stream violated size framing (close 4006: {reason})"
        ))),
        Some(other) => {
            let detail = if reason.is_empty() {
                format!("upload stream closed with code {other}")
            } else {
                format!("upload stream closed with code {other}: {reason}")
            };
            Err(RexError::DataStreamFailed(detail))
        }
        None => Err(RexError::TransferIncomplete(
            "upload stream closed without confirmation code 1000".to_owned(),
        )),
    }
}

async fn open_bytes_stream(
    endpoint: &RexEndpoint,
    ticket: &str,
    stall_timeout: Duration,
) -> Result<crate::control::RexWs, RexError> {
    let hello = encode_hello_from_ticket(ticket)?;
    let url = endpoint.ws_url("/api/data");
    let mut req = url
        .into_client_request()
        .map_err(|e| RexError::Connection(format!("invalid data URL: {e}")))?;
    req.headers_mut().insert(
        "Sec-WebSocket-Protocol",
        http::HeaderValue::from_static(DATA_SUBPROTOCOL_BYTES),
    );
    let mut ws = dial_ws_tcp_or_unix(endpoint, req).await?;
    ws.send(Message::Binary(hello.to_vec().into()))
        .await
        .map_err(|e| RexError::Connection(format!("failed sending bytes HELLO: {e}")))?;

    let first = tokio::time::timeout(stall_timeout, ws.next())
        .await
        .map_err(|_| RexError::TransferStalled {
            stall_ms: stall_timeout.as_millis() as u64,
        })?
        .ok_or_else(|| RexError::Handshake("bytes data socket closed before WELCOME".to_owned()))?
        .map_err(|e| RexError::Handshake(format!("bytes data handshake read failed: {e}")))?;

    match first {
        Message::Binary(bytes) => {
            let _welcome = decode_server_handshake(&bytes)?;
            Ok(ws)
        }
        other => Err(RexError::Handshake(format!(
            "expected binary WELCOME on bytes stream, got {other:?}"
        ))),
    }
}

/// Downloads a full file payload over `rex.data.bytes.v1`, enforcing `max_bytes` and `stall_timeout`.
///
/// Succeeds only after receiving an empty binary half-close frame followed by server Close `1000`.
pub async fn download_bytes_stream(
    endpoint: &RexEndpoint,
    block_id: &str,
    ticket: &str,
    max_bytes: usize,
    stall_timeout: Duration,
) -> Result<Vec<u8>, RexError> {
    let mut ws = open_bytes_stream(endpoint, ticket, stall_timeout).await?;
    let mut out = Vec::new();
    let mut saw_eof = false;

    loop {
        let next_item = tokio::time::timeout(stall_timeout, ws.next())
            .await
            .map_err(|_| RexError::TransferStalled {
                stall_ms: stall_timeout.as_millis() as u64,
            })?;

        match next_item {
            Some(Ok(Message::Binary(chunk))) => {
                if chunk.is_empty() {
                    if saw_eof {
                        return Err(RexError::DataStreamFailed(
                            "server sent duplicate empty EOF frame on download stream".to_owned(),
                        ));
                    }
                    saw_eof = true;
                    continue;
                }
                if saw_eof {
                    return Err(RexError::DataStreamFailed(
                        "server sent bytes after empty EOF half-close frame".to_owned(),
                    ));
                }
                if out.len().saturating_add(chunk.len()) > max_bytes {
                    let _ = ws
                        .send(Message::Close(Some(CloseFrame {
                            code: CloseCode::Library(4001),
                            reason: "transfer exceeded max_bytes".into(),
                        })))
                        .await;
                    return Err(RexError::TransferTooLarge { max_bytes });
                }
                out.extend_from_slice(&chunk);
            }
            Some(Ok(Message::Close(frame))) => {
                let code = frame.as_ref().map(|f| u16::from(f.code));
                let reason = frame.as_ref().map(|f| f.reason.as_str()).unwrap_or("");
                classify_download_close(block_id, saw_eof, code, reason)?;
                return Ok(out);
            }
            Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => {}
            Some(Ok(Message::Text(_))) => {
                return Err(RexError::DataStreamFailed(
                    "unexpected text frame on rex.data.bytes.v1 download stream".to_owned(),
                ));
            }
            Some(Err(e)) => {
                return Err(RexError::ConnectionLost(format!(
                    "download bytes stream failed: {e}"
                )));
            }
            None => {
                return Err(RexError::TransferIncomplete(
                    "download stream ended without close frame 1000".to_owned(),
                ));
            }
        }
    }
}

/// Uploads an exact byte payload over `rex.data.bytes.v1` in ≤64 KiB chunks followed by an empty
/// binary half-close frame, waiting for server Close `1000`.
pub async fn upload_bytes_stream(
    endpoint: &RexEndpoint,
    block_id: &str,
    ticket: &str,
    bytes: &[u8],
    stall_timeout: Duration,
) -> Result<(), RexError> {
    let mut ws = open_bytes_stream(endpoint, ticket, stall_timeout).await?;

    for chunk in upload_chunks(bytes) {
        tokio::time::timeout(
            stall_timeout,
            ws.send(Message::Binary(chunk.to_vec().into())),
        )
        .await
        .map_err(|_| RexError::TransferStalled {
            stall_ms: stall_timeout.as_millis() as u64,
        })?
        .map_err(|e| RexError::ConnectionLost(format!("upload chunk send failed: {e}")))?;
    }

    // Empty binary frame marks client half-close (EOF).
    tokio::time::timeout(stall_timeout, ws.send(Message::Binary(Vec::new().into())))
        .await
        .map_err(|_| RexError::TransferStalled {
            stall_ms: stall_timeout.as_millis() as u64,
        })?
        .map_err(|e| RexError::ConnectionLost(format!("upload EOF frame send failed: {e}")))?;

    loop {
        let next_item = tokio::time::timeout(stall_timeout, ws.next())
            .await
            .map_err(|_| RexError::TransferStalled {
                stall_ms: stall_timeout.as_millis() as u64,
            })?;

        match next_item {
            Some(Ok(Message::Close(frame))) => {
                let code = frame.as_ref().map(|f| u16::from(f.code));
                let reason = frame.as_ref().map(|f| f.reason.as_str()).unwrap_or("");
                return classify_upload_close(block_id, code, reason);
            }
            Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => {}
            Some(Ok(Message::Binary(_) | Message::Text(_))) => {
                return Err(RexError::DataStreamFailed(
                    "unexpected data frame from server on upload stream".to_owned(),
                ));
            }
            Some(Err(e)) => {
                return Err(RexError::ConnectionLost(format!(
                    "upload stream failed awaiting close confirmation: {e}"
                )));
            }
            None => {
                return Err(RexError::TransferIncomplete(
                    "upload stream closed before server confirmation 1000".to_owned(),
                ));
            }
        }
    }
}
