//! TCP tunnels through Rex: one-shot HTTP fetches and long-lived local port forwards.
//!
//! Both use a Rex dial tunnel block, which connects to `host:port` *from the Rex server's
//! machine*. A fetch creates a temporary block, sends one HTTP/1.1 request, and closes the block.
//! A forward listens on loopback on the MCP server's machine and carries each accepted connection
//! through its block until it is closed.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use rex_client::{RexError, RexHostClient};
use serde_json::{Map, Value, json};
use tokio::net::TcpListener;
use tokio::task::AbortHandle;
use uuid::Uuid;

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

fn str_arg<'a>(obj: &'a Map<String, Value>, key: &str) -> Result<Option<&'a str>, String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(_) => Err(format!("RexInvalidInput: {key} must be a string")),
    }
}

fn port_arg(obj: &Map<String, Value>, key: &str, allow_zero: bool) -> Result<Option<u16>, String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .and_then(|n| u16::try_from(n).ok())
            .filter(|n| allow_zero || *n > 0)
            .map(Some)
            .ok_or_else(|| format!("RexInvalidInput: {key} must be a TCP port")),
    }
}

fn target_host(obj: &Map<String, Value>) -> Result<&str, String> {
    let host = str_arg(obj, "targetHost")?.unwrap_or("127.0.0.1").trim();
    if host.is_empty() || host.len() > 253 || host.chars().any(|c| c.is_whitespace() || c == '/') {
        return Err("RexInvalidInput: targetHost must be a host name or IP address".into());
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

/// Sends one HTTP/1.1 request through a temporary dial tunnel and returns the response.
pub(crate) async fn fetch(
    client: Arc<RexHostClient>,
    session: &str,
    obj: &Map<String, Value>,
) -> Result<Value, String> {
    let host = target_host(obj)?;
    let port = port_arg(obj, "port", false)?.ok_or("RexInvalidInput: port is required")?;
    let method = str_arg(obj, "method")?.unwrap_or("GET");
    let method = hyper::Method::from_bytes(method.to_ascii_uppercase().as_bytes())
        .map_err(|_| "RexInvalidInput: invalid HTTP method")?;
    let path = str_arg(obj, "path")?.unwrap_or("/");
    if !path.starts_with('/') || path.chars().any(|c| c.is_control() || c == ' ') {
        return Err("RexInvalidInput: path must start with / and contain no spaces".into());
    }
    let max_bytes = match obj.get("maxBytes") {
        None | Some(Value::Null) => DEFAULT_FETCH_BYTES,
        Some(v) => v
            .as_u64()
            .filter(|n| (1..=MAX_FETCH_BYTES).contains(n))
            .ok_or_else(|| {
                format!("RexInvalidInput: maxBytes must be between 1 and {MAX_FETCH_BYTES}")
            })?,
    };
    let timeout = obj
        .get("timeoutMs")
        .and_then(Value::as_u64)
        .map(|ms| Duration::from_millis(ms).min(MAX_FETCH_TIMEOUT))
        .unwrap_or(DEFAULT_FETCH_TIMEOUT);
    let body = match (
        str_arg(obj, "body")?,
        str_arg(obj, "bodyEncoding")?.unwrap_or("utf8"),
    ) {
        (None, _) => Bytes::new(),
        (Some(text), "utf8") => Bytes::copy_from_slice(text.as_bytes()),
        (Some(text), "base64") => Bytes::from(
            STANDARD
                .decode(text)
                .map_err(|e| format!("RexInvalidInput: invalid base64 body: {e}"))?,
        ),
        _ => return Err("RexInvalidInput: bodyEncoding must be utf8 or base64".into()),
    };
    if body.len() > MAX_REQUEST_BODY {
        return Err(format!(
            "RexInvalidInput: body exceeds {MAX_REQUEST_BODY} bytes"
        ));
    }
    let mut request = hyper::Request::builder().method(method).uri(path);
    let headers = match obj.get("headers") {
        None | Some(Value::Null) => None,
        Some(headers) => Some(
            headers
                .as_object()
                .ok_or("RexInvalidInput: headers must be an object of strings")?,
        ),
    };
    // Default Host to the target unless the caller set one (e.g. for a virtual host).
    if !headers.is_some_and(|h| h.keys().any(|k| k.eq_ignore_ascii_case("host"))) {
        request = request.header(hyper::header::HOST, host_port(host, port));
    }
    if let Some(headers) = headers {
        for (name, value) in headers {
            let value = value
                .as_str()
                .ok_or("RexInvalidInput: header values must be strings")?;
            let name = hyper::header::HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| format!("RexInvalidInput: invalid header name `{name}`"))?;
            let value = hyper::header::HeaderValue::from_str(value)
                .map_err(|_| format!("RexInvalidInput: invalid value for header `{name}`"))?;
            request = request.header(name, value);
        }
    }
    let request = request
        .body(Full::new(body))
        .map_err(|e| format!("RexInvalidInput: {e}"))?;

    let block = client
        .create_dial_tunnel(session, host, port, Some("rex-mcp fetch"), None, None)
        .await
        .map_err(|e| e.to_string())?;
    let guard = BlockGuard {
        client: client.clone(),
        session: session.to_owned(),
        block: Some(block.clone()),
    };
    let exchange = async {
        let stream = client
            .open_tunnel_stream(session, &block, None)
            .await
            .map_err(|e| e.to_string())?;
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|e| format!("RexTunnelFailed: HTTP handshake failed: {e}"))?;
        let driver = tokio::spawn(connection);
        let response = sender.send_request(request).await.map_err(|e| {
            format!(
                "RexTunnelFailed: no HTTP response from {}: {e}",
                host_port(host, port)
            )
        })?;
        let status = response.status();
        let mut headers = Map::new();
        for (name, value) in response.headers() {
            let value = String::from_utf8_lossy(value.as_bytes()).into_owned();
            match headers.get_mut(name.as_str()) {
                Some(Value::String(existing)) => {
                    existing.push_str(", ");
                    existing.push_str(&value);
                }
                _ => {
                    headers.insert(name.as_str().to_owned(), Value::String(value));
                }
            }
        }
        let mut body = response.into_body();
        let mut collected = Vec::new();
        let mut truncated = false;
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|e| format!("RexTunnelFailed: response body failed: {e}"))?;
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
            Ok(text) => ("utf8", Value::String(text)),
            Err(e) => ("base64", Value::String(STANDARD.encode(e.into_bytes()))),
        };
        Ok::<_, String>(json!({
            "status": status.as_u16(),
            "statusText": status.canonical_reason(),
            "headers": headers,
            "encoding": encoding,
            "body": body,
            "bytesRead": size,
            "truncated": truncated,
        }))
    };
    let result = tokio::time::timeout(timeout, exchange)
        .await
        .map_err(|_| {
            format!(
                "RexRequestTimeout: fetch timed out after {}ms",
                timeout.as_millis()
            )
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
    stopped: Arc<Mutex<Option<String>>>,
    task: AbortHandle,
    client: Arc<RexHostClient>,
}

impl Forward {
    fn summary(&self, id: &str) -> Value {
        let stopped = self.stopped.lock().expect("forward lock").clone();
        json!({
            "forwardId": id,
            "address": self.address,
            "target": self.target,
            "host": self.host,
            "sessionId": self.session,
            "blockId": self.block,
            "connections": self.connections.load(Ordering::Relaxed),
            "active": stopped.is_none(),
            "stopped": stopped,
        })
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
        session: &str,
        obj: &Map<String, Value>,
    ) -> Result<Value, String> {
        let target_host = target_host(obj)?.to_owned();
        let port = port_arg(obj, "port", false)?.ok_or("RexInvalidInput: port is required")?;
        let listen_port = port_arg(obj, "listenPort", true)?.unwrap_or(0);
        {
            let entries = self.entries.lock().expect("forward lock");
            if entries.values().filter(|f| f.owner == owner).count() >= MAX_FORWARDS_PER_OWNER {
                return Err(format!(
                    "RexBusy: a grant can hold {MAX_FORWARDS_PER_OWNER} forwards; close one first"
                ));
            }
        }
        // Loopback only: a forward must never expose the Rex machine to the network.
        let listener = TcpListener::bind(("127.0.0.1", listen_port))
            .await
            .map_err(|e| {
                format!("RexForwardFailed: cannot listen on 127.0.0.1:{listen_port}: {e}")
            })?;
        let address = listener
            .local_addr()
            .map_err(|e| format!("RexForwardFailed: {e}"))?
            .to_string();
        let block = client
            .create_dial_tunnel(
                session,
                &target_host,
                port,
                Some("rex-mcp forward"),
                Some(&address),
                None,
            )
            .await
            .map_err(|e| e.to_string())?;
        let connections = Arc::new(AtomicU64::new(0));
        let stopped = Arc::new(Mutex::new(None));
        let task = {
            let client = client.clone();
            let session = session.to_owned();
            let block = block.clone();
            let connections = connections.clone();
            let stopped = stopped.clone();
            tokio::spawn(async move {
                let stop = Arc::new(tokio::sync::Notify::new());
                let halt = |reason: String| {
                    let mut slot = stopped.lock().expect("forward lock");
                    if slot.is_none() {
                        *slot = Some(reason);
                    }
                };
                loop {
                    let accepted = tokio::select! {
                        accepted = listener.accept() => accepted,
                        _ = stop.notified() => return,
                    };
                    let mut socket = match accepted {
                        Ok((socket, _)) => socket,
                        Err(e) => return halt(format!("listener failed: {e}")),
                    };
                    match client.open_tunnel_stream(&session, &block, None).await {
                        Ok(mut stream) => {
                            connections.fetch_add(1, Ordering::Relaxed);
                            let (stopped, stop) = (stopped.clone(), stop.clone());
                            tokio::spawn(async move {
                                let _ =
                                    tokio::io::copy_bidirectional(&mut socket, &mut stream).await;
                                // Rex reports a lost tunnel only when the stream closes.
                                if let Err(e) = stream.finish().await
                                    && is_fatal(&e)
                                {
                                    let mut slot = stopped.lock().expect("forward lock");
                                    if slot.is_none() {
                                        *slot = Some(e.to_string());
                                    }
                                    stop.notify_one();
                                }
                            });
                        }
                        // Typically the block closed. Rex never hands ownership back, so stop.
                        Err(e) if is_fatal(&e) => return halt(e.to_string()),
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

    pub(crate) fn list(&self, owner: &str) -> Value {
        let entries = self.entries.lock().expect("forward lock");
        let mut forwards: Vec<_> = entries
            .iter()
            .filter(|(_, f)| f.owner == owner)
            .map(|(id, f)| f.summary(id))
            .collect();
        forwards.sort_by(|a, b| a["forwardId"].as_str().cmp(&b["forwardId"].as_str()));
        json!({ "forwards": forwards })
    }

    pub(crate) async fn close(&self, owner: &str, id: &str) -> Result<Value, String> {
        let forward = {
            let mut entries = self.entries.lock().expect("forward lock");
            match entries.get(id) {
                Some(f) if f.owner == owner => entries.remove(id),
                _ => None,
            }
        }
        .ok_or("RexInvalidInput: unknown forwardId")?;
        forward.task.abort();
        let _ = forward
            .client
            .close_block(&forward.session, &forward.block, None)
            .await;
        Ok(json!({ "closed": true, "forwardId": id }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_targets_and_ports() {
        let obj = |v: Value| v.as_object().unwrap().clone();
        assert_eq!(target_host(&obj(json!({}))).unwrap(), "127.0.0.1");
        assert!(target_host(&obj(json!({"targetHost": "a b"}))).is_err());
        assert!(target_host(&obj(json!({"targetHost": "http://x"}))).is_err());
        assert_eq!(
            port_arg(&obj(json!({"port": 3000})), "port", false).unwrap(),
            Some(3000)
        );
        assert!(port_arg(&obj(json!({"port": 0})), "port", false).is_err());
        assert_eq!(
            port_arg(&obj(json!({"listenPort": 0})), "listenPort", true).unwrap(),
            Some(0)
        );
        assert!(port_arg(&obj(json!({"port": 70000})), "port", false).is_err());
        assert_eq!(host_port("::1", 80), "[::1]:80");
    }
}
