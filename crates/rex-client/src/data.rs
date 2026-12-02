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
use crate::control::{RexWs, dial_ws_tcp_or_unix, dial_ws_with_config};
use tokio_tungstenite::tungstenite::{Bytes, protocol::WebSocketConfig};

pub const DATA_SUBPROTOCOL_TERMINAL: &str = "rex.data.terminal.v1";
pub const DATA_SUBPROTOCOL_BYTES: &str = "rex.data.bytes.v1";
const UPLOAD_CHUNK_SIZE: usize = 65_536;

const MSG_HELLO: u8 = 0x01;
const MSG_RESUME: u8 = 0x02;
const MSG_WELCOME: u8 = 0x81;
#[cfg(test)]
pub(crate) const MSG_WELCOME_FOR_TESTS: u8 = MSG_WELCOME;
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
    state: ParseState,
}

/// Where the parser is between two bytes.
#[derive(Debug, PartialEq, Eq)]
enum ParseState {
    /// Program output.
    Text,
    /// An ESC in program output, which may start an APC sequence.
    Esc,
    /// Inside an APC sequence. `esc` when its last byte was an ESC, which ends it: with `\`
    /// as its terminator, or else, as in a terminal's parser, abandoned for a new escape
    /// sequence. A sequence a program never finishes so can't hide what follows it.
    Apc { body: ApcBody, esc: bool },
}

/// The body of the APC sequence being read: what follows its `ESC _`.
#[derive(Debug, PartialEq, Eq)]
enum ApcBody {
    /// It could still be a Rex message on this channel: kept, to parse when it ends. Never
    /// longer than the channel's prefix and `MAX_MESSAGE_BYTES`.
    Ours(Vec<u8>),
    /// It can't be: counted as program output as it arrives, and not kept.
    Foreign,
}

const ESC: u8 = 0x1b;

/// The longest Rex message kept after the channel prefix; a longer sequence is program output.
/// Rex's in-band messages are short JSON objects (`child_exited` and its exit code). Rex
/// documents no limit, so this leaves a wide margin while keeping the buffer bounded.
const MAX_MESSAGE_BYTES: usize = 64 * 1024;

impl ApcBody {
    /// Adds one body byte, and returns how many bytes that turned into program output.
    fn push(&mut self, prefix: &[u8], b: u8) -> usize {
        let ApcBody::Ours(buf) = self else {
            return 1;
        };
        buf.push(b);
        let could_be_ours = match prefix.get(buf.len() - 1) {
            Some(&expected) => b == expected,
            None => buf.len() <= prefix.len() + MAX_MESSAGE_BYTES,
        };
        if could_be_ours {
            return 0;
        }
        // The `ESC _` and everything kept turn out to be program output.
        let flushed = 2 + buf.len();
        *self = ApcBody::Foreign;
        flushed
    }
}

impl TerminalStreamParser {
    pub fn new(channel_nonce: u64) -> Self {
        Self {
            prefix: format!("rex1;{channel_nonce};").into_bytes(),
            state: ParseState::Text,
        }
    }

    /// Feeds raw stream bytes and returns `(program_output_bytes, parsed_exit_codes)`. Every
    /// byte is counted as output once, except those of this channel's own messages; a sequence
    /// that could still be one is counted when it turns out not to be.
    pub fn push(&mut self, chunk: &[u8]) -> (usize, Vec<i64>) {
        let Self { prefix, state } = self;
        let mut output_bytes = 0usize;
        let mut exits = Vec::new();
        let mut i = 0;

        while i < chunk.len() {
            match state {
                ParseState::Text => match chunk[i..].iter().position(|&b| b == ESC) {
                    Some(rel) => {
                        output_bytes += rel;
                        i += rel + 1;
                        *state = ParseState::Esc;
                    }
                    None => {
                        output_bytes += chunk.len() - i;
                        i = chunk.len();
                    }
                },
                ParseState::Esc => {
                    if chunk[i] == b'_' {
                        i += 1;
                        *state = ParseState::Apc {
                            body: ApcBody::Ours(Vec::new()),
                            esc: false,
                        };
                    } else {
                        // Not an APC start: the ESC was program output. The byte after it is
                        // read again as text.
                        output_bytes += 1;
                        *state = ParseState::Text;
                    }
                }
                // Nothing in a foreign body matters but an ESC, which may end it: skip to the
                // next one, counting what's passed as output.
                ParseState::Apc {
                    body: ApcBody::Foreign,
                    esc,
                } if !*esc => match chunk[i..].iter().position(|&b| b == ESC) {
                    Some(rel) => {
                        output_bytes += rel;
                        i += rel + 1;
                        *esc = true;
                    }
                    None => {
                        output_bytes += chunk.len() - i;
                        i = chunk.len();
                    }
                },
                ParseState::Apc { body, esc } => {
                    let b = chunk[i];
                    i += 1;
                    if !*esc {
                        if b == ESC {
                            *esc = true;
                        } else {
                            output_bytes += body.push(prefix, b);
                        }
                    } else if b == b'\\' {
                        output_bytes += match body {
                            ApcBody::Ours(buf) => finish_apc(prefix, buf, &mut exits),
                            ApcBody::Foreign => 2,
                        };
                        *state = ParseState::Text;
                    } else {
                        // Not the terminator: the sequence is abandoned, and was program
                        // output. The ESC starts another, and the byte after it is read again.
                        output_bytes += match body {
                            ApcBody::Ours(buf) => 2 + buf.len(),
                            ApcBody::Foreign => 0,
                        };
                        *state = ParseState::Esc;
                        i -= 1;
                    }
                }
            }
        }

        (output_bytes, exits)
    }
}

/// Handles a complete APC sequence that could have been a Rex message: one on this channel
/// yields its exit code, and anything else (a short foreign APC, or only part of the prefix)
/// counts as program output, which this returns.
fn finish_apc(prefix: &[u8], body: &[u8], exits: &mut Vec<i64>) -> usize {
    let Some(json) = body.strip_prefix(prefix) else {
        return 2 + body.len() + 2;
    };
    if let Ok(msg) = serde_json::from_slice::<RexApcEnvelope>(json)
        && msg.kind == "child_exited"
        && let Some(code) = msg.exit_code
    {
        exits.push(code);
    }
    0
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
        'read: loop {
            // Watch the receiver too: an idle terminal sends nothing, so a failed send would never
            // tell this task its waiters are gone, and Rex would keep counting the connection
            // ("client already holds a data connection for this block").
            let item = tokio::select! {
                _ = tx.closed() => break 'read,
                item = ws.next() => item,
            };
            let Some(item) = item else { break };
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
                            break 'read;
                        }
                    }
                }
                Ok(Message::Close(frame)) => {
                    let code = frame.as_ref().map(|f| u16::from(f.code));
                    if code == Some(4000) {
                        let _ = tx.send(Ok(TerminalActivity::Closed)).await;
                    }
                    return;
                }
                Ok(Message::Ping(_) | Message::Pong(_) | Message::Text(_) | Message::Frame(_)) => {}
                Err(e) => {
                    let _ = tx
                        .send(Err(RexError::ConnectionLost(format!(
                            "data stream error: {e}"
                        ))))
                        .await;
                    return;
                }
            }
        }
        // Release the connection now rather than when the socket is eventually dropped.
        let _ = ws.send(Message::Close(None)).await;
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
    open_bytes_stream_with_cap(endpoint, ticket, stall_timeout, UPLOAD_CHUNK_SIZE).await
}

/// Opens a `rex.data.bytes.v1` stream whose incoming messages may be up to `max_message` bytes.
pub(crate) async fn open_bytes_stream_with_cap(
    endpoint: &RexEndpoint,
    ticket: &str,
    stall_timeout: Duration,
    max_message: usize,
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
    let config = WebSocketConfig::default()
        .max_frame_size(Some(max_message))
        .max_message_size(Some(max_message));
    with_stall_timeout(stall_timeout, async {
        let mut ws = dial_ws_with_config(endpoint, req, Some(config)).await?;
        ws.send(Message::Binary(hello.to_vec().into())).await?;
        match ws
            .next()
            .await
            .transpose()
            .map_err(|e| RexError::ConnectionLost(e.to_string()))?
        {
            Some(Message::Binary(bytes)) => {
                decode_server_handshake(&bytes)?;
                Ok(ws)
            }
            _ => Err(RexError::Handshake(
                "expected binary WELCOME on bytes stream".into(),
            )),
        }
    })
    .await
}

async fn with_stall_timeout<T>(
    timeout: Duration,
    io: impl std::future::Future<Output = Result<T, RexError>>,
) -> Result<T, RexError> {
    tokio::time::timeout(timeout, io)
        .await
        .map_err(|_| RexError::TransferStalled {
            stall_ms: timeout.as_millis().try_into().unwrap_or(u64::MAX),
        })?
}

/// An ordered download. The last page is complete only after the peer confirms EOF.
pub struct RexByteDownload {
    ws: RexWs,
    block_id: String,
    max_bytes: u64,
    received: u64,
    stall: Duration,
    phase: DownloadPhase,
}

/// Where a download is.
enum DownloadPhase {
    /// Bytes still arrive. `pending` is what was received and not yet read; `eof` says Rex sent
    /// its end-of-file frame, after which only its Close may come.
    Streaming { pending: Bytes, eof: bool },
    /// Rex confirmed the whole file. Nothing is left to read.
    Done,
}

impl RexByteDownload {
    pub(crate) async fn open(
        endpoint: &RexEndpoint,
        block_id: &str,
        ticket: &str,
        max_bytes: u64,
        stall: Duration,
    ) -> Result<Self, RexError> {
        Ok(Self {
            ws: open_bytes_stream(endpoint, ticket, stall).await?,
            block_id: block_id.to_owned(),
            max_bytes,
            received: 0,
            stall,
            phase: DownloadPhase::Streaming {
                pending: Bytes::new(),
                eof: false,
            },
        })
    }

    /// Receives frames until a chunk of the file, or the end of the download.
    async fn fill(&mut self) -> Result<(), RexError> {
        let DownloadPhase::Streaming { pending, eof } = &mut self.phase else {
            return Ok(());
        };
        let (ws, block_id) = (&mut self.ws, self.block_id.as_str());
        let (received, max_bytes) = (&mut self.received, self.max_bytes);
        let mut done = false;
        // Keepalive frames do not count as file progress or reset this deadline.
        let next = async {
            loop {
                match ws
                    .next()
                    .await
                    .transpose()
                    .map_err(|e| RexError::ConnectionLost(e.to_string()))?
                {
                    Some(Message::Binary(chunk)) if !*eof && chunk.is_empty() => *eof = true,
                    Some(Message::Binary(chunk)) if !*eof => {
                        *received = received.saturating_add(chunk.len() as u64);
                        if *received > max_bytes {
                            let _ = ws
                                .send(Message::Close(Some(CloseFrame {
                                    code: CloseCode::Library(4001),
                                    reason: "transfer exceeded max_bytes".into(),
                                })))
                                .await;
                            return Err(RexError::TransferTooLarge {
                                max_bytes: max_bytes.try_into().unwrap_or(usize::MAX),
                            });
                        }
                        *pending = chunk;
                        return Ok(());
                    }
                    Some(Message::Close(frame)) => {
                        let code = frame.as_ref().map(|f| u16::from(f.code));
                        let reason = frame.as_ref().map(|f| f.reason.as_str()).unwrap_or("");
                        classify_download_close(block_id, *eof, code, reason)?;
                        done = true;
                        return Ok(());
                    }
                    Some(Message::Ping(_) | Message::Pong(_)) => {}
                    None => {
                        return Err(RexError::TransferIncomplete(
                            "download ended without confirmation".into(),
                        ));
                    }
                    _ => {
                        return Err(RexError::DataStreamFailed(
                            "unexpected frame on download stream".into(),
                        ));
                    }
                }
            }
        };
        with_stall_timeout(self.stall, next).await?;
        if done {
            self.phase = DownloadPhase::Done;
        }
        Ok(())
    }

    /// Reads at most `limit` bytes. A successful final page includes a verified EOF and Close 1000.
    pub async fn read_page(&mut self, limit: usize) -> Result<(Vec<u8>, bool), RexError> {
        let mut out = Vec::new();
        loop {
            match &mut self.phase {
                DownloadPhase::Done => return Ok((out, true)),
                // Received bytes run out before the page is full, or as it fills: the next
                // frame may be the end, which belongs on this page.
                DownloadPhase::Streaming { pending, .. } if pending.is_empty() => {
                    self.fill().await?;
                }
                DownloadPhase::Streaming { .. } if out.len() == limit => return Ok((out, false)),
                DownloadPhase::Streaming { pending, .. } => {
                    let count = (limit - out.len()).min(pending.len());
                    out.extend_from_slice(&pending.split_to(count));
                }
            }
        }
    }
}

pub async fn download_bytes_stream(
    endpoint: &RexEndpoint,
    block_id: &str,
    ticket: &str,
    max_bytes: usize,
    stall_timeout: Duration,
) -> Result<Vec<u8>, RexError> {
    let mut download =
        RexByteDownload::open(endpoint, block_id, ticket, max_bytes as u64, stall_timeout).await?;
    Ok(download.read_page(max_bytes).await?.0)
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
    send_upload(
        endpoint,
        block_id,
        ticket,
        UploadContent::Bytes(bytes),
        stall_timeout,
    )
    .await
}

#[derive(Clone, Copy)]
pub(crate) enum UploadContent<'a> {
    Bytes(&'a [u8]),
    Base64(&'a str),
}

pub(crate) async fn send_upload(
    endpoint: &RexEndpoint,
    block_id: &str,
    ticket: &str,
    content: UploadContent<'_>,
    stall_timeout: Duration,
) -> Result<(), RexError> {
    let ws = open_bytes_stream(endpoint, ticket, stall_timeout).await?;
    match ws {
        RexWs::Tcp(ws) => upload_stream(*ws, block_id, content, stall_timeout).await,
        RexWs::Unix(ws) => upload_stream(*ws, block_id, content, stall_timeout).await,
    }
}

async fn upload_stream<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    ws: tokio_tungstenite::WebSocketStream<S>,
    block_id: &str,
    content: UploadContent<'_>,
    stall_timeout: Duration,
) -> Result<(), RexError> {
    use futures_util::{SinkExt, StreamExt};
    let (mut sink, mut stream) = ws.split();
    let upload = async {
        let input = match content {
            UploadContent::Bytes(bytes) => bytes,
            UploadContent::Base64(s) => s.as_bytes(),
        };
        for part in upload_chunks(input) {
            // Chunk boundaries are multiples of four, so each base64 segment decodes independently.
            let data = match content {
                UploadContent::Bytes(_) => part.to_vec(),
                UploadContent::Base64(_) => base64::engine::general_purpose::STANDARD
                    .decode(part)
                    .map_err(|e| RexError::InvalidInput(e.to_string()))?,
            };
            with_stall_timeout(stall_timeout, async {
                sink.send(Message::Binary(data.into()))
                    .await
                    .map_err(|e| RexError::ConnectionLost(e.to_string()))
            })
            .await?;
        }
        with_stall_timeout(stall_timeout, async {
            sink.send(Message::Binary(Bytes::new()))
                .await
                .map_err(|e| RexError::ConnectionLost(e.to_string()))
        })
        .await
    };
    let confirmation = async {
        loop {
            match stream
                .next()
                .await
                .transpose()
                .map_err(|e| RexError::ConnectionLost(e.to_string()))?
            {
                Some(Message::Close(frame)) => {
                    let code = frame.as_ref().map(|f| u16::from(f.code));
                    let reason = frame.as_ref().map(|f| f.reason.as_str()).unwrap_or("");
                    return classify_upload_close(block_id, code, reason);
                }
                Some(Message::Ping(_) | Message::Pong(_)) => {}
                None => {
                    return Err(RexError::TransferIncomplete(
                        "upload ended without confirmation".into(),
                    ));
                }
                _ => {
                    return Err(RexError::DataStreamFailed(
                        "unexpected frame on upload stream".into(),
                    ));
                }
            }
        }
    };
    tokio::pin!(confirmation);
    tokio::select! {
        biased;
        result = &mut confirmation => result.and(Err(RexError::TransferIncomplete("server acknowledged before upload EOF".into()))),
        sent = upload => {
            let confirmed = with_stall_timeout(stall_timeout, confirmation).await;
            match (sent, confirmed) {
                (_, Err(typed @ (RexError::BlockClosed(_) | RexError::DataStreamFailed(_) | RexError::TransferIncomplete(_)))) => Err(typed),
                (sent, confirmed) => sent.and(confirmed),
            }
        }
    }
}

#[cfg(test)]
mod file_transfer_tests {
    use super::*;
    use futures_util::{SinkExt, StreamExt};
    use tokio::net::TcpListener;
    use tokio_tungstenite::{
        accept_hdr_async,
        tungstenite::handshake::server::{Request, Response},
    };

    const TICKET: &str = "AAECAwQFBgcICQoLDA0ODw";

    #[allow(
        clippy::result_large_err,
        reason = "tungstenite fixes the handshake callback error type"
    )]
    async fn accept_byte_stream(
        listener: TcpListener,
    ) -> tokio_tungstenite::WebSocketStream<tokio::net::TcpStream> {
        let (socket, _) = listener.accept().await.unwrap();
        let mut ws = accept_hdr_async(socket, |request: &Request, mut response: Response| {
            assert_eq!(
                request.headers()["Sec-WebSocket-Protocol"],
                DATA_SUBPROTOCOL_BYTES
            );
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
        welcome[0] = MSG_WELCOME;
        welcome[24] = 1;
        ws.send(Message::Binary(welcome.into())).await.unwrap();
        ws
    }

    async fn download_fixture(max: u64) -> RexByteDownload {
        download_fixture_with(max, &[b"abc", b"defg", b""], Some(1000)).await
    }

    /// Serves `frames` as binary messages, then closes with `close` or drops the socket.
    async fn download_fixture_with(
        max: u64,
        frames: &[&'static [u8]],
        close: Option<u16>,
    ) -> RexByteDownload {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let frames = frames.to_vec();
        tokio::spawn(async move {
            let mut ws = accept_byte_stream(listener).await;
            for part in frames {
                if ws
                    .send(Message::Binary(Bytes::from_static(part)))
                    .await
                    .is_err()
                {
                    return;
                }
            }
            match close {
                Some(code) => {
                    let _ = ws
                        .send(Message::Close(Some(CloseFrame {
                            code: CloseCode::from(code),
                            reason: "".into(),
                        })))
                        .await;
                }
                None => drop(ws),
            }
        });
        RexByteDownload::open(
            &RexEndpoint::Url(format!("ws://{address}")),
            "block",
            TICKET,
            max,
            Duration::from_secs(2),
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn preserves_frame_remainders_and_protocol_completion_across_pages() {
        let mut download = download_fixture(7).await;
        assert_eq!(
            download.read_page(4).await.unwrap(),
            (b"abcd".to_vec(), false)
        );
        assert_eq!(
            download.read_page(3).await.unwrap(),
            (b"efg".to_vec(), true)
        );
        let mut too_small = download_fixture(6).await;
        assert!(matches!(
            too_small.read_page(7).await,
            Err(RexError::TransferTooLarge { .. })
        ));
    }

    #[tokio::test]
    async fn whole_file_read_at_the_limit_still_requires_eof_and_normal_close() {
        // limit == max_bytes, as in whole-file reads: filling the page must not skip completion.
        let mut exact = download_fixture_with(7, &[b"abc", b"defg", b""], Some(1000)).await;
        assert_eq!(
            exact.read_page(7).await.unwrap(),
            (b"abcdefg".to_vec(), true)
        );
        let mut grew = download_fixture_with(7, &[b"abc", b"defg", b"h", b""], Some(1000)).await;
        assert!(matches!(
            grew.read_page(7).await,
            Err(RexError::TransferTooLarge { .. })
        ));
        let mut failed = download_fixture_with(7, &[b"abc", b"defg", b""], Some(4002)).await;
        assert!(matches!(
            failed.read_page(7).await,
            Err(RexError::DataStreamFailed(_))
        ));
        let mut dropped = download_fixture_with(7, &[b"abc", b"defg"], None).await;
        assert!(dropped.read_page(7).await.is_err());
    }

    #[tokio::test]
    async fn sends_exact_multiframe_base64_upload_and_waits_for_normal_close() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = RexEndpoint::Url(format!("ws://{}", listener.local_addr().unwrap()));
        let expected: Vec<u8> = (0..180_001).map(|i| (i % 251) as u8).collect();
        let encoded = base64::engine::general_purpose::STANDARD.encode(&expected);
        let (eof_seen, received_eof) = tokio::sync::oneshot::channel();
        let (allow_close, close_allowed) = tokio::sync::oneshot::channel();
        let server = async move {
            let mut ws = accept_byte_stream(listener).await;
            let mut received = 0;
            let mut frames = 0;
            loop {
                let Message::Binary(bytes) = ws.next().await.unwrap().unwrap() else {
                    panic!("expected a binary upload frame");
                };
                if bytes.is_empty() {
                    break;
                }
                assert!(bytes.len() <= UPLOAD_CHUNK_SIZE);
                assert_eq!(&bytes[..], &expected[received..received + bytes.len()]);
                received += bytes.len();
                frames += 1;
            }
            assert!(frames >= 3);
            assert_eq!(received, expected.len());
            eof_seen.send(()).unwrap();
            close_allowed.await.unwrap();
            ws.send(Message::Close(Some(CloseFrame {
                code: CloseCode::Normal,
                reason: "".into(),
            })))
            .await
            .unwrap();
        };
        let client = send_upload(
            &endpoint,
            "block",
            TICKET,
            UploadContent::Base64(&encoded),
            Duration::from_secs(2),
        );
        let (result, ()) = tokio::time::timeout(Duration::from_secs(5), async {
            let checked_client = async {
                tokio::pin!(client);
                tokio::select! {
                    biased;
                    early = &mut client => panic!("upload completed before close: {early:?}"),
                    eof = received_eof => eof.unwrap(),
                }
                assert!(futures_util::poll!(&mut client).is_pending());
                allow_close.send(()).unwrap();
                client.await
            };
            tokio::join!(checked_client, server)
        })
        .await
        .unwrap();
        result.unwrap();
    }

    #[tokio::test]
    async fn upload_preserves_the_peer_close_reason() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = RexEndpoint::Url(format!("ws://{}", listener.local_addr().unwrap()));
        let peer = tokio::spawn(async move {
            let mut ws = accept_byte_stream(listener).await;
            ws.close(Some(CloseFrame {
                code: 4006.into(),
                reason: "size mismatch".into(),
            }))
            .await
            .unwrap();
            while let Some(Ok(_)) = ws.next().await {}
        });
        let bytes = vec![0; UPLOAD_CHUNK_SIZE * 3];
        let result = send_upload(
            &endpoint,
            "block",
            TICKET,
            UploadContent::Bytes(&bytes),
            Duration::from_secs(2),
        )
        .await;
        assert!(
            matches!(result, Err(RexError::TransferIncomplete(ref msg)) if msg.contains("4006")),
            "{result:?}"
        );
        peer.await.unwrap();
    }

    #[tokio::test]
    async fn bounds_stalled_websocket_upgrade() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = RexEndpoint::Url(format!("ws://{}", listener.local_addr().unwrap()));
        let result = open_bytes_stream(&endpoint, TICKET, Duration::from_millis(30)).await;
        assert!(matches!(result, Err(RexError::TransferStalled { .. })));
    }
}

#[cfg(test)]
mod terminal_activity_tests {
    use super::*;
    use futures_util::{SinkExt, StreamExt};
    use tokio::net::TcpListener;
    use tokio_tungstenite::{accept_hdr_async, tungstenite::handshake::server::Response};

    const TICKET: &str = "AAECAwQFBgcICQoLDA0ODw";

    #[allow(
        clippy::result_large_err,
        reason = "tungstenite fixes the handshake callback error type"
    )]
    async fn accept_terminal_stream(
        listener: TcpListener,
    ) -> tokio_tungstenite::WebSocketStream<tokio::net::TcpStream> {
        let (socket, _) = listener.accept().await.unwrap();
        let mut ws = accept_hdr_async(socket, |_: &_, mut response: Response| {
            response.headers_mut().insert(
                "Sec-WebSocket-Protocol",
                DATA_SUBPROTOCOL_TERMINAL.parse().unwrap(),
            );
            Ok(response)
        })
        .await
        .unwrap();
        ws.next().await.unwrap().unwrap();
        let mut welcome = vec![0; 32];
        welcome[0] = MSG_WELCOME;
        welcome[24] = 1;
        ws.send(Message::Binary(welcome.into())).await.unwrap();
        ws
    }

    /// Rex allows one data connection per terminal and client. A terminal that prints nothing
    /// gives the reader no chance to notice its receiver is gone, so it must watch for that, or
    /// the next wait on the terminal is rejected as already connected.
    #[tokio::test]
    async fn dropping_the_receiver_closes_an_idle_terminal_stream() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (closed_tx, closed_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            // The terminal stays idle: nothing is ever sent after WELCOME.
            let mut ws = accept_terminal_stream(listener).await;
            let end = ws.next().await;
            let _ = closed_tx.send(matches!(
                end,
                None | Some(Err(_)) | Some(Ok(Message::Close(_)))
            ));
        });
        let rx = open_terminal_activity(
            RexEndpoint::Url(format!("ws://{address}")),
            TICKET.to_owned(),
        )
        .await
        .unwrap();
        drop(rx);
        let closed = tokio::time::timeout(Duration::from_secs(2), closed_rx)
            .await
            .expect("the idle terminal stream stayed open after its receiver was dropped")
            .unwrap();
        assert!(closed);
    }
}

#[cfg(test)]
mod download_tests {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use futures_util::{SinkExt, StreamExt};
    use tokio::net::TcpListener;
    use tokio_tungstenite::accept_hdr_async;
    use tokio_tungstenite::tungstenite::handshake::server::Response;
    use tokio_tungstenite::tungstenite::protocol::CloseFrame;
    use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

    use super::*;

    /// What the fake Rex sends after its WELCOME.
    #[derive(Clone)]
    enum Frame {
        Data(usize),
        Eof,
        Close(u16),
        Ping,
    }

    /// Serves one bytes stream that sends `frames`, numbering data bytes 0, 1, 2, ...
    async fn fake_rex(frames: Vec<Frame>) -> RexEndpoint {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = RexEndpoint::Url(format!("ws://{}", listener.local_addr().unwrap()));
        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            #[allow(clippy::result_large_err)]
            let callback = |_: &_, mut response: Response| {
                response.headers_mut().insert(
                    "sec-websocket-protocol",
                    DATA_SUBPROTOCOL_BYTES.parse().unwrap(),
                );
                Ok(response)
            };
            let mut ws = accept_hdr_async(socket, callback).await.unwrap();
            ws.next().await.unwrap().unwrap();
            let mut welcome = vec![0u8; 32];
            welcome[0] = MSG_WELCOME;
            welcome[24] = 1;
            ws.send(Message::Binary(welcome.into())).await.unwrap();
            let mut next = 0u8;
            for frame in frames {
                let message = match frame {
                    Frame::Data(n) => Message::Binary(
                        (0..n)
                            .map(|_| {
                                next = next.wrapping_add(1);
                                next
                            })
                            .collect::<Vec<u8>>()
                            .into(),
                    ),
                    Frame::Eof => Message::Binary(Vec::new().into()),
                    Frame::Ping => Message::Ping(Vec::new().into()),
                    Frame::Close(code) => Message::Close(Some(CloseFrame {
                        code: CloseCode::from(code),
                        reason: "".into(),
                    })),
                };
                if ws.send(message).await.is_err() {
                    return;
                }
            }
            while ws.next().await.is_some_and(|m| m.is_ok()) {}
        });
        endpoint
    }

    /// Reads `frames` in pages of `limit`, as `(page length, done)` until done, or an error tag.
    async fn pages(frames: &[Frame], limit: usize, max_bytes: u64) -> String {
        let endpoint = fake_rex(frames.to_vec()).await;
        let ticket = URL_SAFE_NO_PAD.encode([7u8; 16]);
        let mut download = RexByteDownload::open(
            &endpoint,
            "block:1",
            &ticket,
            max_bytes,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        let mut seen = Vec::new();
        let mut expected_byte = 0u8;
        for _ in 0..64 {
            match download.read_page(limit).await {
                Ok((bytes, done)) => {
                    for b in &bytes {
                        expected_byte = expected_byte.wrapping_add(1);
                        assert_eq!(*b, expected_byte, "bytes arrive in order");
                    }
                    seen.push(format!("{}{}", bytes.len(), if done { "!" } else { "" }));
                    if done {
                        break;
                    }
                }
                Err(e) => {
                    seen.push(e.tag().to_owned());
                    break;
                }
            }
        }
        seen.join(",")
    }

    #[tokio::test]
    async fn pages_of_every_size_end_with_the_confirmed_end() {
        use Frame::*;
        let file = [Data(5), Ping, Data(3), Data(1), Eof, Close(1000)];
        let mut got = Vec::new();
        for limit in 1..=10 {
            got.push(format!("{limit}: {}", pages(&file, limit, 100).await));
        }
        assert_eq!(
            got.join("\n"),
            "1: 1,1,1,1,1,1,1,1,1!\n\
             2: 2,2,2,2,1!\n\
             3: 3,3,3!\n\
             4: 4,4,1!\n\
             5: 5,4!\n\
             6: 6,3!\n\
             7: 7,2!\n\
             8: 8,1!\n\
             9: 9!\n\
             10: 9!"
        );
        // Nothing at all, and a file whose end was never confirmed.
        assert_eq!(pages(&[Eof, Close(1000)], 4, 100).await, "0!");
        assert_eq!(
            pages(&[Data(2), Close(1000)], 4, 100).await,
            "RexTransferIncomplete"
        );
        assert_eq!(
            pages(&[Data(2), Eof, Close(4000)], 1, 100).await,
            "1,RexBlockClosed"
        );
        // Over the limit.
        assert_eq!(
            pages(&[Data(3), Data(3), Eof, Close(1000)], 2, 4).await,
            "2,RexTransferTooLarge"
        );
        // Data after the end of file.
        assert_eq!(
            pages(&[Data(1), Eof, Data(1), Close(1000)], 4, 100).await,
            "RexDataStreamFailed"
        );
    }
}
