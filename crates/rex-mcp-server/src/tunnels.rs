//! TCP tunnels through Rex: one-shot HTTP fetches and long-lived local port forwards.
//!
//! Both use a Rex dial tunnel block, which connects to `host:port` *from the Rex server's
//! machine*. A fetch creates a temporary block, sends one HTTP/1.1 request, and closes the block.
//! A forward listens on loopback on the MCP server's machine and carries each accepted connection
//! through its block until it is closed.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use rex_client::{RexError, RexHostClient};
use tokio::net::TcpListener;
use tokio::task::AbortHandle;
use uuid::Uuid;

use crate::error::{ErrorCode, ToolError};
use crate::schema::Bool;
use crate::tools::{
    BodyEncoding, FetchArgs, FetchOutcome, FetchResult, ForwardArgs, ForwardClosed, ForwardList,
    ForwardSummary, Refused,
};

const DEFAULT_FETCH_BYTES: u64 = 1 << 20;
const MAX_FETCH_BYTES: u64 = 8 << 20;
const MAX_REQUEST_BODY: usize = 4 << 20;
const DEFAULT_FETCH_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_FETCH_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_FORWARDS_PER_OWNER: usize = 8;

/// Closes a tunnel block when dropped, so cancelled tool calls never leak blocks.
struct BlockGuard {
    client: Arc<RexHostClient>,
    session: String,
    block: Option<String>,
}

impl BlockGuard {
    async fn close(mut self) {
        if let Some(block) = self.block.take() {
            let _ = self.client.close_block(&self.session, &block, None).await;
        }
    }
}

impl Drop for BlockGuard {
    fn drop(&mut self) {
        if let Some(block) = self.block.take() {
            let client = self.client.clone();
            let session = std::mem::take(&mut self.session);
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                runtime.spawn(async move {
                    let _ = client.close_block(&session, &block, None).await;
                });
            }
        }
    }
}

fn nonzero_port(port: u16) -> Result<u16, ToolError> {
    if port == 0 {
        return Err(ToolError::invalid_input("port must be a TCP port"));
    }
    Ok(port)
}

fn target_host(host: Option<&str>) -> Result<&str, ToolError> {
    let host = host.unwrap_or("127.0.0.1").trim();
    if host.is_empty() || host.len() > 253 || host.chars().any(|c| c.is_whitespace() || c == '/') {
        return Err(ToolError::invalid_input(
            "targetHost must be a host name or IP address",
        ));
    }
    Ok(host)
}

fn host_port(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// How long a fetch whose connection failed waits for Rex to say why.
const REFUSAL_WAIT: Duration = Duration::from_millis(500);

/// The most a fetch waits for a second, idle stream to be refused.
const MAX_REFUSAL_WAIT: Duration = Duration::from_secs(5);

/// Whether nothing accepts connections through `block`: an idle stream through it is refused
/// within `wait`. A server that accepted the connection would hold it open.
async fn nothing_accepts(
    client: &RexHostClient,
    session: &str,
    block: &str,
    wait: Duration,
) -> bool {
    let Ok(mut idle) = client.open_tunnel_stream(session, block, None).await else {
        return false;
    };
    let Some(outcome) = idle.take_outcome() else {
        return false;
    };
    matches!(
        tokio::time::timeout(wait, outcome).await,
        Ok(Ok(Err(rex_client::RexError::Refused(_))))
    )
}

/// The label of a fetch's tunnel pane.
pub(crate) const FETCH_LABEL: &str = "rex-mcp fetch";

/// The label of a forward's tunnel pane.
const FORWARD_LABEL: &str = "rex-mcp forward";

/// Sends one HTTP/1.1 request through a temporary dial tunnel and returns the response.
/// `opened` is told the tunnel pane's block ID once Rex opens it.
pub(crate) async fn fetch(
    client: Arc<RexHostClient>,
    args: &FetchArgs,
    opened: impl FnOnce(&str),
) -> Result<FetchOutcome, ToolError> {
    let session = args.session_id.as_str();
    let host = target_host(args.target_host.as_deref())?;
    let port = nonzero_port(args.port)?;
    let method = args.method.as_deref().unwrap_or("GET");
    let method = hyper::Method::from_bytes(method.to_ascii_uppercase().as_bytes())
        .map_err(|_| ToolError::invalid_input("invalid HTTP method"))?;
    let path = args.path.as_deref().unwrap_or("/");
    if !path.starts_with('/') || path.chars().any(|c| c.is_control() || c == ' ') {
        return Err(ToolError::invalid_input(
            "path must start with / and contain no spaces",
        ));
    }
    let max_bytes = match args.max_bytes {
        None => DEFAULT_FETCH_BYTES,
        Some(n) if (1..=MAX_FETCH_BYTES).contains(&n) => n,
        Some(_) => {
            return Err(ToolError::invalid_input(format!(
                "maxBytes must be between 1 and {MAX_FETCH_BYTES}"
            )));
        }
    };
    let timeout = args
        .timeout_ms
        .map(|ms| ms.duration().min(MAX_FETCH_TIMEOUT))
        .unwrap_or(DEFAULT_FETCH_TIMEOUT);
    let body = match (&args.body, args.body_encoding.unwrap_or_default()) {
        (None, _) => Bytes::new(),
        (Some(text), BodyEncoding::Utf8) => Bytes::copy_from_slice(text.as_bytes()),
        (Some(text), BodyEncoding::Base64) => Bytes::from(
            STANDARD
                .decode(text)
                .map_err(|e| ToolError::invalid_input(format!("invalid base64 body: {e}")))?,
        ),
    };
    if body.len() > MAX_REQUEST_BODY {
        return Err(ToolError::invalid_input(format!(
            "body exceeds {MAX_REQUEST_BODY} bytes"
        )));
    }
    let mut request = hyper::Request::builder().method(method).uri(path);
    let headers = args.headers.as_ref();
    // Default Host to the target unless the caller set one (e.g. for a virtual host).
    if !headers.is_some_and(|h| h.keys().any(|k| k.eq_ignore_ascii_case("host"))) {
        request = request.header(hyper::header::HOST, host_port(host, port));
    }
    if let Some(headers) = headers {
        for (name, value) in headers {
            let name = hyper::header::HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| ToolError::invalid_input(format!("invalid header name `{name}`")))?;
            let value = hyper::header::HeaderValue::from_str(value).map_err(|_| {
                ToolError::invalid_input(format!("invalid value for header `{name}`"))
            })?;
            request = request.header(name, value);
        }
    }
    let request = request
        .body(Full::new(body))
        .map_err(|e| ToolError::invalid_input(e.to_string()))?;

    let block = client
        .create_dial_tunnel(session, host, port, Some(FETCH_LABEL), None, None)
        .await?;
    opened(&block);
    let guard = BlockGuard {
        client: client.clone(),
        session: session.to_owned(),
        block: Some(block.clone()),
    };
    let exchange = async {
        let opened = std::time::Instant::now();
        let mut stream = client.open_tunnel_stream(session, &block, None).await?;
        let outcome = stream.take_outcome();
        let tunnel_failed = |what: String| ToolError::new(ErrorCode::RexTunnelFailed, what);
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|e| tunnel_failed(format!("HTTP handshake failed: {e}")))?;
        let driver = tokio::spawn(connection);
        let response = match sender.send_request(request).await {
            Ok(response) => response,
            Err(e) => {
                // Rex closes the stream with "refused" when nothing accepts the connection, and
                // just the same when a server accepts it and resets it before answering. A
                // second stream that sends nothing tells them apart: Rex refuses it as fast
                // as the first only when nothing accepts it. A far host refuses slowly, so the
                // second stream is given twice as long as the first took, within bounds.
                let wait = (opened.elapsed() * 2).clamp(REFUSAL_WAIT, MAX_REFUSAL_WAIT);
                let refused = match outcome {
                    Some(outcome) => {
                        matches!(
                            tokio::time::timeout(REFUSAL_WAIT, outcome).await,
                            Ok(Ok(Err(rex_client::RexError::Refused(_))))
                        ) && nothing_accepts(&client, session, &block, wait).await
                    }
                    None => false,
                };
                let target = host_port(host, port);
                // A refused connection answers "is a server there?": no. It's a result, so a
                // check that a stopped server is gone doesn't fail.
                return if refused {
                    Ok(FetchOutcome::Refused(Refused {
                        refused: Bool,
                        message: format!("nothing is listening on {target}"),
                    }))
                } else {
                    Err(tunnel_failed(format!(
                        "no HTTP response from {target}: {e} (if something is listening, it \
                         accepted the connection and closed it without answering)"
                    )))
                };
            }
        };
        let status = response.status();
        let mut headers = std::collections::BTreeMap::<String, String>::new();
        for (name, value) in response.headers() {
            let value = String::from_utf8_lossy(value.as_bytes()).into_owned();
            match headers.get_mut(name.as_str()) {
                Some(existing) => {
                    existing.push_str(", ");
                    existing.push_str(&value);
                }
                None => {
                    headers.insert(name.as_str().to_owned(), value);
                }
            }
        }
        let mut body = response.into_body();
        let mut collected = Vec::new();
        let mut truncated = false;
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|e| tunnel_failed(format!("response body failed: {e}")))?;
            if let Ok(data) = frame.into_data() {
                let room = (max_bytes as usize).saturating_sub(collected.len());
                if data.len() > room {
                    collected.extend_from_slice(&data[..room]);
                    truncated = true;
                    break;
                }
                collected.extend_from_slice(&data);
            }
        }
        driver.abort();
        let size = collected.len();
        let (encoding, body) = match String::from_utf8(collected) {
            Ok(text) => (BodyEncoding::Utf8, text),
            Err(e) => (BodyEncoding::Base64, STANDARD.encode(e.into_bytes())),
        };
        Ok::<_, ToolError>(FetchOutcome::Response(FetchResult {
            refused: Bool,
            status: status.as_u16(),
            status_text: status.canonical_reason().map(str::to_owned),
            headers,
            encoding,
            body,
            bytes_read: size,
            truncated,
        }))
    };
    let result = tokio::time::timeout(timeout, exchange)
        .await
        .map_err(|_| {
            ToolError::new(
                ErrorCode::RexRequestTimeout,
                format!("fetch timed out after {}ms", timeout.as_millis()),
            )
            .with("timeoutMs", timeout.as_millis() as u64)
        })
        .and_then(|r| r);
    guard.close().await;
    result
}

struct Forward {
    owner: String,
    host: String,
    session: String,
    block: String,
    target: String,
    address: String,
    connections: Arc<AtomicU64>,
    stopped: Arc<Stopped>,
    task: AbortHandle,
    client: Arc<RexHostClient>,
}

/// Why a forward stopped. Whichever failure comes first sets it, once, and stops the forward
/// accepting connections in the same step.
#[derive(Default)]
struct Stopped {
    reason: OnceLock<String>,
    accepting: tokio_util::sync::CancellationToken,
}

impl Stopped {
    fn halt(&self, reason: String) {
        let _ = self.reason.set(reason);
        self.accepting.cancel();
    }
}

impl Forward {
    fn summary(&self, id: &str) -> ForwardSummary {
        let stopped = self.stopped.reason.get().cloned();
        ForwardSummary {
            forward_id: id.to_owned(),
            address: self.address.clone(),
            target: self.target.clone(),
            host: self.host.clone(),
            session_id: self.session.clone(),
            block_id: self.block.clone(),
            connections: self.connections.load(Ordering::Relaxed),
            active: stopped.is_none(),
            stopped,
        }
    }
}

/// Registry of live local port forwards, keyed by forward ID.
#[derive(Clone, Default)]
pub(crate) struct Forwards {
    entries: Arc<Mutex<HashMap<String, Forward>>>,
}

/// An error from a tunnel stream that means the forward can never carry another connection:
/// the block or session is gone, or this client lost ownership of the tunnel (Rex closes the
/// stream with 4006). A refused target (1001) is not fatal: the server may just not be up yet.
fn is_fatal(error: &RexError) -> bool {
    matches!(
        error,
        RexError::BlockClosed(_)
            | RexError::NotFound(_)
            | RexError::SessionNotFound(_)
            | RexError::Conflict(_)
            | RexError::DataRejected { .. }
    )
}

impl Forwards {
    pub(crate) async fn open(
        &self,
        client: Arc<RexHostClient>,
        owner: &str,
        host: &str,
        args: &ForwardArgs,
        launched: &crate::launched::Launched,
    ) -> Result<ForwardSummary, ToolError> {
        let session = args.session_id.as_str();
        let target_host = target_host(args.target_host.as_deref())?.to_owned();
        let port = nonzero_port(args.port)?;
        let listen_port = args.listen_port.unwrap_or(0);
        {
            let entries = self.entries.lock().expect("forward lock");
            if entries.values().filter(|f| f.owner == owner).count() >= MAX_FORWARDS_PER_OWNER {
                return Err(ToolError::new(
                    ErrorCode::RexBusy,
                    format!("a grant can hold {MAX_FORWARDS_PER_OWNER} forwards; close one first"),
                ));
            }
        }
        let forward_failed = |what: String| ToolError::new(ErrorCode::RexForwardFailed, what);
        // Loopback only: a forward must never expose the Rex machine to the network.
        let listener = TcpListener::bind(("127.0.0.1", listen_port))
            .await
            .map_err(|e| {
                forward_failed(format!("cannot listen on 127.0.0.1:{listen_port}: {e}"))
            })?;
        let address = listener
            .local_addr()
            .map_err(|e| forward_failed(e.to_string()))?
            .to_string();
        let block = client
            .create_dial_tunnel(
                session,
                &target_host,
                port,
                Some(FORWARD_LABEL),
                Some(&address),
                None,
            )
            .await?;
        launched.label(host, session, &block, Some(FORWARD_LABEL));
        let connections = Arc::new(AtomicU64::new(0));
        let stopped = Arc::new(Stopped::default());
        let task = {
            let client = client.clone();
            let session = session.to_owned();
            let block = block.clone();
            let connections = connections.clone();
            let stopped = stopped.clone();
            tokio::spawn(async move {
                loop {
                    let accepted = tokio::select! {
                        accepted = listener.accept() => accepted,
                        _ = stopped.accepting.cancelled() => return,
                    };
                    let mut socket = match accepted {
                        Ok((socket, _)) => socket,
                        Err(e) => return stopped.halt(format!("listener failed: {e}")),
                    };
                    match client.open_tunnel_stream(&session, &block, None).await {
                        Ok(mut stream) => {
                            connections.fetch_add(1, Ordering::Relaxed);
                            let stopped = stopped.clone();
                            tokio::spawn(async move {
                                let _ =
                                    tokio::io::copy_bidirectional(&mut socket, &mut stream).await;
                                // Rex reports a lost tunnel only when the stream closes.
                                if let Err(e) = stream.finish().await
                                    && is_fatal(&e)
                                {
                                    stopped.halt(e.to_string());
                                }
                            });
                        }
                        // Typically the block closed. Rex never hands ownership back, so stop.
                        Err(e) if is_fatal(&e) => return stopped.halt(e.to_string()),
                        Err(_) => {}
                    }
                }
            })
            .abort_handle()
        };
        let id = format!("fwd_{}", Uuid::new_v4().simple());
        let forward = Forward {
            owner: owner.to_owned(),
            host: host.to_owned(),
            session: session.to_owned(),
            block,
            target: host_port(&target_host, port),
            address,
            connections,
            stopped,
            task,
            client,
        };
        let summary = forward.summary(&id);
        self.entries
            .lock()
            .expect("forward lock")
            .insert(id, forward);
        Ok(summary)
    }

    pub(crate) fn list(&self, owner: &str) -> ForwardList {
        let entries = self.entries.lock().expect("forward lock");
        let mut forwards: Vec<_> = entries
            .iter()
            .filter(|(_, f)| f.owner == owner)
            .map(|(id, f)| f.summary(id))
            .collect();
        forwards.sort_by(|a, b| a.forward_id.cmp(&b.forward_id));
        ForwardList { forwards }
    }

    pub(crate) async fn close(&self, owner: &str, id: &str) -> Result<ForwardClosed, ToolError> {
        let forward = {
            let mut entries = self.entries.lock().expect("forward lock");
            match entries.get(id) {
                Some(f) if f.owner == owner => entries.remove(id),
                _ => None,
            }
        }
        .ok_or_else(|| ToolError::invalid_input("unknown forwardId"))?;
        forward.task.abort();
        let _ = forward
            .client
            .close_block(&forward.session, &forward.block, None)
            .await;
        Ok(ForwardClosed {
            closed: Bool,
            forward_id: id.to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_reason_a_forward_stops_is_kept_and_it_stops_accepting() {
        let stopped = Stopped::default();
        assert!(stopped.reason.get().is_none());
        stopped.halt("block closed".into());
        stopped.halt("listener failed".into());
        assert_eq!(
            stopped.reason.get().map(String::as_str),
            Some("block closed")
        );
        assert!(stopped.accepting.is_cancelled());
    }

    #[test]
    fn validates_targets_and_ports() {
        assert_eq!(target_host(None).unwrap(), "127.0.0.1");
        assert!(target_host(Some("a b")).is_err());
        assert!(target_host(Some("http://x")).is_err());
        assert_eq!(nonzero_port(3000).unwrap(), 3000);
        assert!(nonzero_port(0).is_err());
        let parse = |v: serde_json::Value| {
            crate::tools::parse_input::<crate::tools::TunnelsForward>(v.as_object().unwrap())
        };
        assert_eq!(
            parse(serde_json::json!({"sessionId": "s", "port": 1, "listenPort": 0}))
                .unwrap()
                .listen_port,
            Some(0)
        );
        assert!(parse(serde_json::json!({"sessionId": "s", "port": 70000})).is_err());
        assert_eq!(host_port("::1", 80), "[::1]:80");
    }
}
