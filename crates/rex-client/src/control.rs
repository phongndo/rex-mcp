use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::net::UnixStream;
use tokio::sync::{Mutex, RwLock, broadcast, mpsc, oneshot};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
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

type PendingRequests =
    Arc<Mutex<HashMap<String, oneshot::Sender<Result<ControlResponse, RexError>>>>>;

/// The sessions one control connection has attached to.
type AttachedSessions = Arc<Mutex<HashSet<String>>>;

struct ActiveConnection {
    tx: mpsc::Sender<String>,
    pending: PendingRequests,
    attached: AttachedSessions,
    welcome: RexWelcomeInfo,
}

/// Resolves when one particular control connection closes, even if `RexControl` later dials a
/// replacement. Waits use it to tell a lost event feed from a quiet one.
pub struct Disconnected(Option<mpsc::Sender<String>>);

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
    conn: Arc<Mutex<Option<ActiveConnection>>>,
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
        let mut guard = self.conn.lock().await;
        if let Some(active) = guard.as_ref()
            && !active.tx.is_closed()
        {
            return Ok(active.welcome.clone());
        }
        let active = self.dial_and_handshake().await?;
        let info = active.welcome.clone();
        *guard = Some(active);
        Ok(info)
    }

    /// Calls a Rex control API method, automatically attaching to `session_id` when required.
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

        if let Some(session_id) = session_to_attach {
            self.ensure_attached(&session_id).await?;
        }

        self.raw_request(method, payload, timeout)
            .await
            .map(|reply| reply.payload)
    }

    pub async fn ensure_attached(&self, session_id: &str) -> Result<(), RexError> {
        let _ = self.connect().await?;
        let already = {
            let guard = self.conn.lock().await;
            guard
                .as_ref()
                .is_some_and(|c| c.attached.try_lock().is_ok_and(|s| s.contains(session_id)))
        };
        if already {
            return Ok(());
        }
        let (_, attached) = self
            .request_on_current(
                "session.attach",
                Some(json!({ "session_id": session_id })),
                None,
            )
            .await?;
        // Record the attachment on the connection that carried the request. If that one has
        // dropped since, a replacement was never attached: it must not be marked so.
        attached.lock().await.insert(session_id.to_owned());
        Ok(())
    }

    async fn current_sender(&self) -> Option<mpsc::Sender<String>> {
        self.conn.lock().await.as_ref().map(|c| c.tx.clone())
    }

    /// Connects and returns a watch on the connection that will deliver events.
    pub async fn connect_watch(&self) -> Result<Disconnected, RexError> {
        let _ = self.connect().await?;
        match self.current_sender().await {
            Some(tx) if !tx.is_closed() => Ok(Disconnected(Some(tx))),
            _ => Err(RexError::ConnectionLost(
                "control connection closed while connecting".to_owned(),
            )),
        }
    }

    /// Attaches to `session_id` and returns a watch on the connection that holds the attachment.
    /// Fails if that connection was replaced while attaching, since its events would be lost.
    pub async fn attach_watch(&self, session_id: &str) -> Result<Disconnected, RexError> {
        let _ = self.connect().await?;
        let before = self.current_sender().await;
        self.ensure_attached(session_id).await?;
        let after = self.current_sender().await;
        match (before, after) {
            (Some(before), Some(after)) if before.same_channel(&after) && !after.is_closed() => {
                Ok(Disconnected(Some(after)))
            }
            _ => Err(RexError::ConnectionLost(
                "control connection changed while attaching".to_owned(),
            )),
        }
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
        self.request_on_current(method, payload, timeout)
            .await
            .map(|(reply, _)| reply)
    }

    /// Sends a request on the current connection, and returns that connection's attachment set
    /// with the reply.
    async fn request_on_current(
        &self,
        method: &str,
        payload: Option<Value>,
        timeout: Option<Duration>,
    ) -> Result<(ControlResponse, AttachedSessions), RexError> {
        let _ = self.connect().await?;
        let (tx, pending, attached, max_bytes) = {
            let guard = self.conn.lock().await;
            let active = guard
                .as_ref()
                .ok_or_else(|| RexError::ConnectionLost("control connection closed".to_owned()))?;
            (
                active.tx.clone(),
                active.pending.clone(),
                active.attached.clone(),
                active.welcome.max_message_bytes,
            )
        };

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
        if text.len() > max_bytes {
            return Err(RexError::TooLarge(format!(
                "request `{method}` ({} bytes) exceeds max_message_bytes ({max_bytes})",
                text.len()
            )));
        }

        let (resp_tx, resp_rx) = oneshot::channel();
        pending.lock().await.insert(id.clone(), resp_tx);
        if tx.send(text).await.is_err() {
            pending.lock().await.remove(&id);
            return Err(RexError::ConnectionLost(
                "control connection closed before request was sent".to_owned(),
            ));
        }

        let deadline = timeout.unwrap_or(self.config.request_timeout);
        match tokio::time::timeout(deadline, resp_rx).await {
            Ok(Ok(result)) => result.map(|reply| (reply, attached)),
            Ok(Err(_)) => Err(RexError::ConnectionLost(format!(
                "connection dropped while waiting for `{method}` (it may have executed)"
            ))),
            Err(_) => {
                pending.lock().await.remove(&id);
                Err(RexError::RequestTimeout {
                    method: method.to_owned(),
                    timeout_ms: deadline.as_millis() as u64,
                })
            }
        }
    }

    async fn dial_and_handshake(&self) -> Result<ActiveConnection, RexError> {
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

        let (tx, mut rx) = mpsc::channel::<String>(256);
        let pending: PendingRequests = Arc::new(Mutex::new(HashMap::new()));
        let attached = Arc::new(Mutex::new(HashSet::new()));
        let pending_reader = pending.clone();
        let events_tx = self.events.clone();
        let received = self.received.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    outbound = rx.recv() => {
                        match outbound {
                            Some(text) => {
                                if ws.send(Message::Text(text.into())).await.is_err() {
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
                                                let _ = waiter.send(Err(RexError::from_server_error(code, status, message)));
                                            } else {
                                                let seq = val.get("seq").and_then(Value::as_u64).unwrap_or(0);
                                                let payload = val["payload"].take();
                                                let _ = waiter.send(Ok(ControlResponse { seq, payload }));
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
            // Drop all pending waiters so callers receive RexConnectionLost cleanly.
            pending_reader.lock().await.clear();
        });

        Ok(ActiveConnection {
            tx,
            pending,
            attached,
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
