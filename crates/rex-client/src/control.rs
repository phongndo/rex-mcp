use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::net::UnixStream;
use tokio::sync::{Mutex, RwLock, broadcast, mpsc, oneshot};
use tokio::time::Instant;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::{Message, Utf8Bytes};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

use crate::{REX_API_MAX_REVISION, REX_API_MIN_REVISION, RexConfig, RexEndpoint, RexError};

pub const CONTROL_SUBPROTOCOL: &str = "rex.control.v1";

/// Connects a WebSocket over either a Unix domain socket or TCP/TLS without double-dialing.
pub(crate) async fn dial_ws_tcp_or_unix(
    endpoint: &RexEndpoint,
    request: http::Request<()>,
) -> Result<RexWs, RexError> {
    dial_ws_with_config(endpoint, request, None).await
}

pub(crate) async fn dial_ws_with_config(
    endpoint: &RexEndpoint,
    request: http::Request<()>,
    config: Option<tokio_tungstenite::tungstenite::protocol::WebSocketConfig>,
) -> Result<RexWs, RexError> {
    match endpoint {
        RexEndpoint::Socket(path) => {
            let unix = UnixStream::connect(path).await.map_err(|e| {
                RexError::Connection(format!("failed to connect to {}: {e}", path.display()))
            })?;
            let (ws, _) = tokio_tungstenite::client_async_with_config(request, unix, config)
                .await
                .map_err(|e| {
                    RexError::Handshake(format!(
                        "WebSocket upgrade failed on {}: {e}",
                        path.display()
                    ))
                })?;
            Ok(RexWs::Unix(Box::new(ws)))
        }
        RexEndpoint::Url(_) => {
            let (ws, _) = tokio_tungstenite::connect_async_with_config(request, config, false)
                .await
                .map_err(|e| {
                    RexError::Connection(format!(
                        "WebSocket connect failed on {}: {e}",
                        endpoint.display()
                    ))
                })?;
            Ok(RexWs::Tcp(Box::new(ws)))
        }
    }
}

pub(crate) enum RexWs {
    Unix(Box<WebSocketStream<UnixStream>>),
    Tcp(Box<WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>>),
}

impl RexWs {
    pub(crate) async fn send(&mut self, msg: Message) -> Result<(), RexError> {
        match self {
            Self::Unix(ws) => ws.send(msg).await,
            Self::Tcp(ws) => ws.send(msg).await,
        }
        .map_err(|e| RexError::ConnectionLost(format!("WebSocket send failed: {e}")))
    }

    pub(crate) async fn next(
        &mut self,
    ) -> Option<Result<Message, tokio_tungstenite::tungstenite::Error>> {
        match self {
            Self::Unix(ws) => ws.next().await,
            Self::Tcp(ws) => ws.next().await,
        }
    }
}

/// A Rex control event received over `/api/control`.
#[derive(Clone, Debug, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct RexEventMessage {
    /// The event's position in the connection's event sequence.
    pub seq: u64,
    /// The event as Rex sent it (snake_case fields).
    pub payload: Value,
    /// The order rex-mcp received it in, counted across every connection to this host.
    #[serde(skip)]
    #[schemars(skip)]
    pub received: u64,
    /// Not an event: the connection ended here, after every event it delivered. Events Rex
    /// sends before the next connection attaches are lost.
    #[serde(skip)]
    #[schemars(skip)]
    pub connection_ended: bool,
}

/// A borrowed view of the routing fields in a Rex server or session event.
pub struct RexEventView<'a> {
    pub name: &'a str,
    pub event_type: &'a str,
    pub envelope_type: &'a str,
    pub session_id: Option<&'a str>,
    pub block_id: Option<&'a str>,
    pub fields: &'a Value,
}

impl RexEventMessage {
    pub fn view(&self) -> Option<RexEventView<'_>> {
        let outer = &self.payload;
        let envelope_type = outer.get("type")?.as_str()?;
        let event = if envelope_type == "session_event" {
            outer.pointer("/payload/event")?
        } else {
            outer
        };
        let event_type = event.get("type")?.as_str()?;
        let payload = event.get("payload").unwrap_or(&Value::Null);
        let block_event = event_type == "block_event";
        let name = if block_event {
            payload.get("name")?.as_str()?
        } else {
            event_type
        };
        let session_id = outer
            .pointer("/payload/session_id")
            .or_else(|| outer.pointer("/payload/session/session_id"))
            .or_else(|| outer.get("session_id"))
            .and_then(Value::as_str);
        Some(RexEventView {
            name,
            event_type,
            envelope_type,
            session_id,
            block_id: payload.get("block_id").and_then(Value::as_str),
            fields: if block_event {
                payload.get("payload").unwrap_or(&Value::Null)
            } else {
                payload
            },
        })
    }
}

#[derive(Clone, Debug)]
pub struct RexWelcomeInfo {
    pub api_revision: u32,
    pub api_server_revision: u32,
    pub max_message_bytes: usize,
    pub client_id: Option<String>,
    pub resumed: bool,
    pub features: Vec<String>,
}

struct ControlResponse {
    seq: u64,
    payload: Value,
}

/// How a request ended, for the caller waiting on it.
enum Reply {
    /// Rex answered, or failed it.
    Answer(Result<ControlResponse, RexError>),
    /// The connection ended while it was still queued: it never left, and nothing ran.
    Unsent,
}

type PendingRequests = Arc<Mutex<HashMap<String, oneshot::Sender<Reply>>>>;

/// Whether to try a request once more, on a fresh connection: when the connection ended before
/// the request left (`sent` stays false only then), so nothing ran, and it hasn't been retried.
fn once_more<T>(result: &Result<T, RexError>, sent: bool, retried: &mut bool) -> bool {
    let again = matches!(result, Err(RexError::ConnectionLost(_))) && !sent && !*retried;
    *retried |= again;
    again
}

/// What is left until `deadline`, so a retry shares its caller's timeout rather than restarting
/// it.
fn time_left(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

/// A request queued for a connection's writer. The text is shared, not copied, when a request
/// is sent again on a fresh connection.
struct Outbound {
    id: String,
    text: Utf8Bytes,
}

/// Ends a connection's requests once its reader stops. The queue closes first, so from then a
/// request is refused when queued, and the caller knows it never left. One still queued never
/// left either, and hears so. One the writer took may have reached Rex: its waiter is dropped,
/// and the caller hears it may have run.
async fn end_requests(outbound: &mut mpsc::Receiver<Outbound>, pending: &PendingRequests) {
    outbound.close();
    // After the close, recv() still yields what is queued, and waits for a send that reserved
    // its slot before the close but hasn't put its request in yet (try_recv would call the
    // queue empty meanwhile). Then it returns None.
    let mut unsent = Vec::new();
    while let Some(request) = outbound.recv().await {
        unsent.push(request.id);
    }
    let mut pending = pending.lock().await;
    for id in unsent {
        if let Some(waiter) = pending.remove(&id) {
            let _ = waiter.send(Reply::Unsent);
        }
    }
    pending.clear();
}

/// One dialed control connection. Requests go through a handle to it rather than through
/// "whichever connection is current", so a session attachment and the request that needs it
/// can't land on different connections, and the sessions it attached to are its own.
struct Connection {
    tx: mpsc::Sender<Outbound>,
    pending: PendingRequests,
    attached: std::sync::Mutex<HashSet<String>>,
    welcome: RexWelcomeInfo,
}

impl Connection {
    fn is_attached(&self, session_id: &str) -> bool {
        self.attached.lock().unwrap().contains(session_id)
    }
}

/// A request encoded once, to send on a connection, or again on a fresh one.
struct Request<'a> {
    id: String,
    method: &'a str,
    text: Utf8Bytes,
}

/// Resolves when one particular control connection closes, even if `RexControl` later dials a
/// replacement. Waits use it to tell a lost event feed from a quiet one.
pub struct Disconnected(Option<mpsc::Sender<Outbound>>);

impl Disconnected {
    pub async fn wait(self) {
        if let Some(tx) = self.0 {
            tx.closed().await;
        }
    }
}

/// Persistent, lazily dialed `/api/control` connection with auto-attachment and event broadcast.
#[derive(Clone)]
pub struct RexControl {
    config: RexConfig,
    conn: Arc<Mutex<Option<Arc<Connection>>>>,
    reconnect_token: Arc<RwLock<Option<String>>>,
    next_id: Arc<AtomicU64>,
    events: broadcast::Sender<RexEventMessage>,
    /// The `received` number the next event gets.
    received: Arc<AtomicU64>,
}

impl RexControl {
    pub fn new(config: RexConfig) -> Self {
        Self::with_event_capacity(config, 4096)
    }

    /// A dedicated host-wide event reader, with a bounded burst buffer.
    pub fn for_event_feed(config: RexConfig) -> Self {
        Self::with_event_capacity(config, 512)
    }

    fn with_event_capacity(config: RexConfig, capacity: usize) -> Self {
        let (events, _) = broadcast::channel(capacity);
        Self {
            config,
            conn: Arc::new(Mutex::new(None)),
            reconnect_token: Arc::new(RwLock::new(None)),
            next_id: Arc::new(AtomicU64::new(1)),
            events,
            received: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn config(&self) -> &RexConfig {
        &self.config
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<RexEventMessage> {
        self.events.subscribe()
    }

    /// The `received` number the next event will get: events from here on arrive after now.
    pub fn received_count(&self) -> u64 {
        self.received.load(Ordering::SeqCst)
    }

    /// Ensures the control WebSocket is connected and handshaked, returning its welcome metadata.
    pub async fn connect(&self) -> Result<RexWelcomeInfo, RexError> {
        Ok(self.connection().await?.welcome.clone())
    }

    /// The live connection, dialed if there is none.
    async fn connection(&self) -> Result<Arc<Connection>, RexError> {
        let mut guard = self.conn.lock().await;
        if let Some(active) = guard.as_ref()
            && !active.tx.is_closed()
        {
            return Ok(active.clone());
        }
        let active = Arc::new(self.dial_and_handshake().await?);
        *guard = Some(active.clone());
        Ok(active)
    }

    /// Calls a Rex control API method, automatically attaching to `session_id` when required.
    /// The attachment and the call go over one connection. If it drops before the call was
    /// sent, nothing ran, and the call is made once more on a fresh connection.
    pub async fn call(
        &self,
        method: &str,
        payload: Option<Value>,
        timeout: Option<Duration>,
    ) -> Result<Value, RexError> {
        let session_to_attach = payload
            .as_ref()
            .and_then(|v| v.get("session_id"))
            .and_then(Value::as_str)
            .filter(|_| needs_auto_attach(method))
            .map(str::to_owned);
        let request = self.encode(method, payload)?;
        let deadline = Instant::now() + timeout.unwrap_or(self.config.request_timeout);
        let mut retried = false;
        loop {
            let conn = self.connection().await?;
            let mut sent = false;
            let result = async {
                if let Some(session_id) = &session_to_attach {
                    // It's the request that mustn't run twice. An attachment may.
                    self.attach_on(&conn, session_id, &mut false).await?;
                }
                self.send_on(&conn, &request, Some(time_left(deadline)), &mut sent)
                    .await
            }
            .await;
            if !once_more(&result, sent, &mut retried) {
                return result.map(|reply| reply.payload);
            }
        }
    }

    pub async fn ensure_attached(&self, session_id: &str) -> Result<(), RexError> {
        let mut retried = false;
        loop {
            let conn = self.connection().await?;
            let mut sent = false;
            let result = self.attach_on(&conn, session_id, &mut sent).await;
            if !once_more(&result, sent, &mut retried) {
                return result;
            }
        }
    }

    /// Attaches `conn` to a session, unless it already is.
    async fn attach_on(
        &self,
        conn: &Connection,
        session_id: &str,
        sent: &mut bool,
    ) -> Result<(), RexError> {
        if conn.is_attached(session_id) {
            return Ok(());
        }
        let request = self.encode("session.attach", Some(json!({ "session_id": session_id })))?;
        self.send_on(conn, &request, None, sent).await?;
        conn.attached.lock().unwrap().insert(session_id.to_owned());
        Ok(())
    }

    /// Connects and returns a watch on the connection that will deliver events.
    pub async fn connect_watch(&self) -> Result<Disconnected, RexError> {
        let conn = self.connection().await?;
        Self::watch(&conn, "connecting")
    }

    /// Attaches to `session_id` and returns a watch on the connection that holds the attachment.
    /// Fails if that connection dropped while attaching, since its events would be lost.
    pub async fn attach_watch(&self, session_id: &str) -> Result<Disconnected, RexError> {
        let mut retried = false;
        loop {
            let conn = self.connection().await?;
            let mut sent = false;
            let result = self.attach_on(&conn, session_id, &mut sent).await;
            if !once_more(&result, sent, &mut retried) {
                result?;
                return Self::watch(&conn, "attaching");
            }
        }
    }

    fn watch(conn: &Connection, doing: &str) -> Result<Disconnected, RexError> {
        if conn.tx.is_closed() {
            return Err(RexError::ConnectionLost(format!(
                "control connection closed while {doing}"
            )));
        }
        Ok(Disconnected(Some(conn.tx.clone())))
    }

    /// Returns the sequence of the snapshot, and labels for session policy checks.
    pub async fn attach_event_feed(&self) -> Result<(u64, HashMap<String, String>), RexError> {
        let reply = self
            .raw_request(
                "session.attach_all",
                Some(json!({"event_scope": "all"})),
                None,
            )
            .await?;
        #[derive(Deserialize)]
        struct Session {
            session_id: String,
            label: Option<String>,
        }
        #[derive(Deserialize)]
        struct Snapshot {
            sessions: Option<Vec<Session>>,
        }
        let snapshot: Snapshot = serde_json::from_value(reply.payload)
            .map_err(|e| RexError::Handshake(format!("invalid event feed snapshot: {e}")))?;
        Ok((
            reply.seq,
            snapshot
                .sessions
                .unwrap_or_default()
                .into_iter()
                .map(|s| (s.session_id, s.label.unwrap_or_default()))
                .collect(),
        ))
    }

    /// Waits for the current control reader to close, including idle connections.
    pub async fn disconnected(&self) {
        let sender = self.conn.lock().await.as_ref().map(|c| c.tx.clone());
        if let Some(sender) = sender {
            sender.closed().await
        }
    }

    async fn raw_request(
        &self,
        method: &str,
        payload: Option<Value>,
        timeout: Option<Duration>,
    ) -> Result<ControlResponse, RexError> {
        let request = self.encode(method, payload)?;
        let deadline = Instant::now() + timeout.unwrap_or(self.config.request_timeout);
        let mut retried = false;
        loop {
            let conn = self.connection().await?;
            let mut sent = false;
            let result = self
                .send_on(&conn, &request, Some(time_left(deadline)), &mut sent)
                .await;
            if !once_more(&result, sent, &mut retried) {
                return result;
            }
        }
    }

    fn encode<'a>(&self, method: &'a str, payload: Option<Value>) -> Result<Request<'a>, RexError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed).to_string();
        let mut msg = json!({
            "type": "request",
            "id": id,
            "method": method,
        });
        if let Some(p) = payload {
            msg["payload"] = p;
        }
        let text = serde_json::to_string(&msg)
            .map_err(|e| RexError::InvalidInput(format!("failed serializing request: {e}")))?;
        Ok(Request {
            id,
            method,
            text: text.into(),
        })
    }

    /// Sends a request on `conn` and waits for its reply. `sent` says whether the writer took
    /// it, so it may have reached Rex: until then, nothing ran. A request that timed out counts
    /// as sent, since it may still go.
    async fn send_on(
        &self,
        conn: &Connection,
        request: &Request<'_>,
        timeout: Option<Duration>,
        sent: &mut bool,
    ) -> Result<ControlResponse, RexError> {
        let Request { id, method, text } = request;
        let max_bytes = conn.welcome.max_message_bytes;
        if text.len() > max_bytes {
            return Err(RexError::TooLarge(format!(
                "request `{method}` ({} bytes) exceeds max_message_bytes ({max_bytes})",
                text.len()
            )));
        }

        let (resp_tx, resp_rx) = oneshot::channel();
        conn.pending.lock().await.insert(id.clone(), resp_tx);
        let unsent = || {
            RexError::ConnectionLost("control connection closed before request was sent".to_owned())
        };
        let queued = Outbound {
            id: id.clone(),
            text: text.clone(),
        };
        if conn.tx.send(queued).await.is_err() {
            conn.pending.lock().await.remove(id);
            return Err(unsent());
        }

        let deadline = timeout.unwrap_or(self.config.request_timeout);
        let reply = tokio::time::timeout(deadline, resp_rx).await;
        *sent = !matches!(reply, Ok(Ok(Reply::Unsent)));
        match reply {
            Ok(Ok(Reply::Answer(result))) => result,
            Ok(Ok(Reply::Unsent)) => Err(unsent()),
            Ok(Err(_)) => Err(RexError::ConnectionLost(format!(
                "connection dropped while waiting for `{method}` (it may have executed)"
            ))),
            Err(_) => {
                conn.pending.lock().await.remove(id);
                Err(RexError::RequestTimeout {
                    method: (*method).to_owned(),
                    timeout_ms: deadline.as_millis() as u64,
                })
            }
        }
    }

    async fn dial_and_handshake(&self) -> Result<Connection, RexError> {
        let url = self.config.endpoint.ws_url("/api/control");
        let mut req = url
            .into_client_request()
            .map_err(|e| RexError::Connection(format!("invalid control URL: {e}")))?;
        req.headers_mut().insert(
            "Sec-WebSocket-Protocol",
            http::HeaderValue::from_static(CONTROL_SUBPROTOCOL),
        );

        let mut ws = tokio::time::timeout(
            self.config.connect_timeout,
            dial_ws_tcp_or_unix(&self.config.endpoint, req),
        )
        .await
        .map_err(|_| RexError::Connection("connect timeout".to_owned()))??;

        let mut hello = json!({
            "type": "hello",
            "api_revision": REX_API_MAX_REVISION,
            "api_min_revision": REX_API_MIN_REVISION,
            "client": self.config.client,
        });
        if let Some(tok) = self.reconnect_token.read().await.clone() {
            hello["reconnect_token"] = Value::String(tok);
        }
        ws.send(Message::Text(hello.to_string().into())).await?;

        let welcome_msg = tokio::time::timeout(self.config.connect_timeout, ws.next())
            .await
            .map_err(|_| RexError::Handshake("timed out waiting for welcome".to_owned()))?
            .ok_or_else(|| RexError::Handshake("server closed before welcome".to_owned()))?
            .map_err(|e| RexError::Handshake(format!("error reading welcome: {e}")))?;

        let raw_text = match welcome_msg {
            Message::Text(t) => t.to_string(),
            Message::Close(frame) => {
                let reason = frame
                    .as_ref()
                    .map(|f| f.reason.to_string())
                    .unwrap_or_default();
                return Err(RexError::Handshake(format!(
                    "server rejected handshake: {reason}"
                )));
            }
            other => {
                return Err(RexError::Handshake(format!(
                    "expected text welcome, got {other:?}"
                )));
            }
        };

        let parsed: Value = serde_json::from_str(&raw_text)
            .map_err(|e| RexError::Handshake(format!("invalid welcome JSON: {e}")))?;
        if parsed.get("type").and_then(Value::as_str) != Some("welcome")
            || parsed.get("protocol").and_then(Value::as_str) != Some(CONTROL_SUBPROTOCOL)
        {
            return Err(RexError::Handshake(format!(
                "unexpected welcome envelope: {raw_text}"
            )));
        }

        let api_revision = parsed
            .get("api_revision")
            .and_then(Value::as_u64)
            .unwrap_or(0) as u32;
        if !(REX_API_MIN_REVISION..=REX_API_MAX_REVISION).contains(&api_revision) {
            return Err(RexError::UnsupportedApiRevision {
                server: api_revision,
                min: REX_API_MIN_REVISION,
                max: REX_API_MAX_REVISION,
            });
        }
        let api_server_revision = parsed
            .get("api_server_revision")
            .and_then(Value::as_u64)
            .unwrap_or(api_revision as u64) as u32;
        let max_message_bytes = parsed
            .pointer("/limits/max_message_bytes")
            .and_then(Value::as_u64)
            .unwrap_or(1_048_576) as usize;
        let client_id = parsed
            .pointer("/client/id")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let resumed = parsed
            .pointer("/client/resumed")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if let Some(tok) = parsed
            .pointer("/client/reconnect_token")
            .and_then(Value::as_str)
        {
            *self.reconnect_token.write().await = Some(tok.to_owned());
        }
        let features = parsed
            .get("features")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();

        let welcome = RexWelcomeInfo {
            api_revision,
            api_server_revision,
            max_message_bytes,
            client_id,
            resumed,
            features,
        };

        let (tx, mut rx) = mpsc::channel::<Outbound>(256);
        let pending: PendingRequests = Arc::new(Mutex::new(HashMap::new()));
        let pending_reader = pending.clone();
        let events_tx = self.events.clone();
        let received = self.received.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    outbound = rx.recv() => {
                        match outbound {
                            Some(request) => {
                                if ws.send(Message::Text(request.text)).await.is_err() {
                                    break;
                                }
                            }
                            None => break,
                        }
                    }
                    inbound = ws.next() => {
                        let Some(frame) = inbound else { break };
                        let Ok(msg) = frame else { break };
                        match msg {
                            Message::Text(text) => {
                                let Ok(mut val) = serde_json::from_str::<Value>(&text) else {
                                    break;
                                };
                                match val.get("type").and_then(Value::as_str) {
                                    Some("response") => {
                                        if let Some(id) = val.get("id").and_then(Value::as_str)
                                            && let Some(waiter) = pending_reader.lock().await.remove(id)
                                        {
                                            if let Some(err) = val.get("error") {
                                                let code = err.get("code").and_then(Value::as_str).unwrap_or("internal");
                                                let status = err.get("status").and_then(Value::as_u64).unwrap_or(500) as u16;
                                                let message = err.get("message").and_then(Value::as_str).unwrap_or("unknown error").to_owned();
                                                let _ = waiter.send(Reply::Answer(Err(RexError::from_server_error(code, status, message))));
                                            } else {
                                                let seq = val.get("seq").and_then(Value::as_u64).unwrap_or(0);
                                                let payload = val["payload"].take();
                                                let _ = waiter.send(Reply::Answer(Ok(ControlResponse { seq, payload })));
                                            }
                                        }
                                    }
                                    Some("event") => {
                                        let seq = val.get("seq").and_then(Value::as_u64).unwrap_or(0);
                                        let payload = val["payload"].take();
                                        let _ = events_tx.send(RexEventMessage {
                                            seq,
                                            payload,
                                            received: received.fetch_add(1, Ordering::SeqCst),
                                            connection_ended: false,
                                        });
                                    }
                                    _ => {}
                                }
                            }
                            Message::Close(_) => break,
                            _ => {}
                        }
                    }
                }
            }
            // Mark the end of this connection after its last event, so an event log can tell
            // that what Rex sends before the next connection attaches is lost.
            let _ = events_tx.send(RexEventMessage {
                received: received.fetch_add(1, Ordering::SeqCst),
                connection_ended: true,
                ..RexEventMessage::default()
            });
            // Then end the requests. None waits for a reply that can't come, and a caller woken
            // here finds the connection closed.
            end_requests(&mut rx, &pending_reader).await;
        });

        Ok(Connection {
            tx,
            pending,
            attached: std::sync::Mutex::default(),
            welcome,
        })
    }
}

fn needs_auto_attach(method: &str) -> bool {
    !matches!(
        method,
        "session.attach"
            | "session.attach_all"
            | "session.bootstrap"
            | "session.detach"
            | "session.list"
            | "session.create"
            | "client.list"
            | "client.perform"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fake Rex that answers attaches, and leaves every other request unanswered. Returns
    /// the methods it received.
    #[allow(
        clippy::result_large_err,
        reason = "tungstenite fixes the callback error type"
    )]
    async fn fake_rex() -> (RexConfig, Arc<std::sync::Mutex<Vec<String>>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config =
            RexConfig::with_address(&format!("ws://{}", listener.local_addr().unwrap())).unwrap();
        let methods = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = methods.clone();
        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_hdr_async(
                socket,
                |_: &_, mut response: tokio_tungstenite::tungstenite::handshake::server::Response| {
                    response.headers_mut().insert(
                        "sec-websocket-protocol",
                        crate::CONTROL_SUBPROTOCOL.parse().unwrap(),
                    );
                    Ok(response)
                },
            )
            .await
            .unwrap();
            ws.next().await.unwrap().unwrap();
            let welcome = json!({"type": "welcome", "protocol": crate::CONTROL_SUBPROTOCOL, "api_revision": 18});
            ws.send(Message::text(welcome.to_string())).await.unwrap();
            while let Some(Ok(Message::Text(text))) = ws.next().await {
                let req: Value = serde_json::from_str(&text).unwrap();
                let method = req["method"].as_str().unwrap().to_owned();
                log.lock().unwrap().push(method.clone());
                if method == "session.attach" {
                    let msg = json!({"type": "response", "id": req["id"], "payload": {}});
                    ws.send(Message::text(msg.to_string())).await.unwrap();
                }
            }
        });
        (config, methods)
    }

    /// Makes `control`'s current connection one that is ending: it holds the first request it
    /// is given for `hold`, then answers that it never left, and closes.
    async fn plant_an_ending_connection(control: &RexControl, hold: Duration) {
        let (tx, mut rx) = mpsc::channel::<Outbound>(8);
        let pending = PendingRequests::default();
        let conn = Arc::new(Connection {
            tx,
            pending: pending.clone(),
            attached: Default::default(),
            welcome: RexWelcomeInfo {
                api_revision: 18,
                api_server_revision: 18,
                max_message_bytes: 1 << 20,
                client_id: None,
                resumed: false,
                features: Vec::new(),
            },
        });
        tokio::spawn(async move {
            let request = rx.recv().await.unwrap();
            tokio::time::sleep(hold).await;
            let waiter = pending.lock().await.remove(&request.id).unwrap();
            drop(rx);
            let _ = waiter.send(Reply::Unsent);
        });
        *control.conn.lock().await = Some(conn);
    }

    #[tokio::test]
    async fn an_attach_that_never_left_goes_out_on_a_fresh_connection() {
        let (config, methods) = fake_rex().await;
        let control = RexControl::new(config);
        plant_an_ending_connection(&control, Duration::ZERO).await;
        control.ensure_attached("session:s").await.unwrap();
        assert_eq!(*methods.lock().unwrap(), ["session.attach"]);
    }

    #[tokio::test]
    async fn a_request_sent_again_gets_only_what_is_left_of_its_timeout() {
        let (config, methods) = fake_rex().await;
        let control = RexControl::new(config);
        let (hold, timeout) = (Duration::from_millis(400), Duration::from_millis(600));
        plant_an_ending_connection(&control, hold).await;
        let start = Instant::now();
        let result = control
            .raw_request("system.ping", None, Some(timeout))
            .await;
        let took = start.elapsed();
        // It left on the fresh connection, which never answers.
        assert_eq!(*methods.lock().unwrap(), ["system.ping"]);
        assert!(result.is_err());
        assert!(
            took < timeout + Duration::from_millis(250),
            "took {took:?}, though its timeout was {timeout:?}"
        );
    }

    #[tokio::test]
    async fn a_request_whose_send_began_before_the_end_never_left_either() {
        let (tx, mut rx) = mpsc::channel(8);
        let pending = PendingRequests::default();
        let (waiter, reply) = oneshot::channel();
        pending.lock().await.insert("late".to_owned(), waiter);
        // A send that has its slot, but hasn't put the request in yet.
        let permit = tx.reserve().await.unwrap();
        let ending = {
            let pending = pending.clone();
            tokio::spawn(async move { end_requests(&mut rx, &pending).await })
        };
        tokio::task::yield_now().await;
        permit.send(Outbound {
            id: "late".to_owned(),
            text: Utf8Bytes::default(),
        });
        ending.await.unwrap();
        assert!(matches!(reply.await, Ok(Reply::Unsent)));
    }

    #[tokio::test]
    async fn requests_still_queued_when_a_connection_ends_never_left() {
        let (tx, mut rx) = mpsc::channel(8);
        let pending = PendingRequests::default();
        let mut waiters = Vec::new();
        for id in ["taken", "queued"] {
            let (waiter, reply) = oneshot::channel();
            pending.lock().await.insert(id.to_owned(), waiter);
            waiters.push(reply);
            let text = Utf8Bytes::default();
            tx.send(Outbound {
                id: id.to_owned(),
                text,
            })
            .await
            .unwrap();
        }
        // The writer took the first before the connection ended.
        assert_eq!(rx.recv().await.unwrap().id, "taken");
        end_requests(&mut rx, &pending).await;

        assert!(tx.is_closed(), "later requests are refused as unsent");
        let queued = waiters.pop().unwrap().await;
        assert!(matches!(queued, Ok(Reply::Unsent)));
        let taken = waiters.pop().unwrap().await;
        assert!(taken.is_err(), "the taken one may have run");
    }
}
