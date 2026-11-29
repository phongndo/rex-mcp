use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::data::{
    DATA_SUBPROTOCOL_TERMINAL, DEFAULT_TRANSFER_STALL_TIMEOUT, TerminalActivity,
    download_bytes_stream, open_terminal_activity, upload_bytes_stream,
};
use crate::text::{
    OutputMatch, OutputPattern, RexMarkStore, RexTerminalMark, RexTerminalText, find_output_match,
};
use crate::{RexConfig, RexControl, RexError, RexEventMessage, RexWelcomeInfo};

const DEFAULT_TAIL_BYTES: usize = 65_536;
const DEFAULT_SETTLE: Duration = Duration::from_millis(100);
pub const DEFAULT_MAX_FILE_BYTES: usize = 1_048_576;

/// Metadata returned by `com.superlogical.terminal.download_begin`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RexFileInfo {
    pub path: String,
    pub name: String,
    pub size: u64,
    pub modified_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

/// Result of downloading a file from a terminal's machine via `rex.data.bytes.v1`.
#[derive(Clone, Debug)]
pub struct RexDownloadedFile {
    pub info: RexFileInfo,
    pub not_modified: bool,
    pub bytes: Vec<u8>,
}

/// One file to upload and paste into a terminal via `upload_begin` + `rex.data.bytes.v1`.
#[derive(Clone, Debug)]
pub struct RexPasteFile {
    pub name: String,
    pub bytes: Vec<u8>,
}

/// High-level Rex client bound to one Rex server (local or remote host).
#[derive(Clone)]
pub struct RexHostClient {
    control: RexControl,
    marks: RexMarkStore,
}

impl RexHostClient {
    pub fn new(config: RexConfig) -> Self {
        Self {
            control: RexControl::new(config),
            marks: RexMarkStore::new(),
        }
    }

    pub fn control(&self) -> &RexControl {
        &self.control
    }

    pub fn marks(&self) -> &RexMarkStore {
        &self.marks
    }

    pub async fn connect(&self) -> Result<RexWelcomeInfo, RexError> {
        self.control.connect().await
    }

    pub async fn call(
        &self,
        method: &str,
        payload: Option<Value>,
        timeout: Option<Duration>,
    ) -> Result<Value, RexError> {
        self.control.call(method, payload, timeout).await
    }

    pub async fn call_block_method(
        &self,
        session_id: &str,
        block_id: &str,
        short_method: &str,
        args: Option<Value>,
        timeout: Option<Duration>,
    ) -> Result<Value, RexError> {
        let mut payload = json!({
            "session_id": session_id,
            "block_id": block_id,
            "method": short_method,
        });
        if let Some(a) = args {
            payload["args"] = a;
        }
        self.control
            .call("block.method", Some(payload), timeout)
            .await
    }

    /// Resolves a block ID (`REX_BLOCK`) to its owning session ID via `target.resolve`
    /// (supports Rex `0.1.0-preview.23`+ where `REX_SESSION` is no longer set).
    pub async fn session_for_block(&self, block_id: &str) -> Result<Option<String>, RexError> {
        let res = self
            .control
            .call(
                "target.resolve",
                Some(json!({
                    "queries": [block_id],
                    "kinds": ["block"],
                })),
                None,
            )
            .await?;
        let session_id = res
            .pointer("/results/0/match/session_id")
            .and_then(Value::as_str)
            .map(str::to_owned);
        Ok(session_id)
    }

    /// Reads the tail of a terminal's formatted text cheaply without downloading full scrollback.
    pub async fn read_tail(
        &self,
        session_id: &str,
        block_id: &str,
        max_bytes: Option<usize>,
        timeout: Option<Duration>,
    ) -> Result<RexTerminalText, RexError> {
        let limit = max_bytes.unwrap_or(DEFAULT_TAIL_BYTES);
        let first = self
            .call_block_method(
                session_id,
                block_id,
                "format",
                Some(json!({ "trim": true, "unwrap": true, "max_bytes": limit })),
                timeout,
            )
            .await?;
        let first_content = first
            .get("content")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let total = first
            .get("total")
            .and_then(Value::as_u64)
            .map(|n| n as usize)
            .unwrap_or(first_content.len());
        let blob_id = first.get("id").and_then(Value::as_u64);
        if blob_id.is_none() || total <= limit {
            return Ok(RexTerminalText::from_tail(&first_content, total, false));
        }

        // Read just the trailing `limit` bytes via `blob_read`.
        let id = blob_id.unwrap();
        let offset = total.saturating_sub(limit);
        let chunk = self
            .call_block_method(
                session_id,
                block_id,
                "blob_read",
                Some(json!({ "id": id, "offset": offset, "max_bytes": limit })),
                timeout,
            )
            .await?;
        let content = chunk
            .get("content")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        Ok(RexTerminalText::from_tail(&content, total, offset > 0))
    }

    /// Reads a terminal's entire screen and scrollback, paging through `blob_read` when needed.
    pub async fn read_full(
        &self,
        session_id: &str,
        block_id: &str,
        args: Option<Value>,
        timeout: Option<Duration>,
    ) -> Result<String, RexError> {
        let first = self
            .call_block_method(session_id, block_id, "format", args, timeout)
            .await?;
        let mut content = first
            .get("content")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        if let Some(id) = first.get("id").and_then(Value::as_u64) {
            let mut offset = content.len();
            loop {
                let page = self
                    .call_block_method(
                        session_id,
                        block_id,
                        "blob_read",
                        Some(json!({ "id": id, "offset": offset })),
                        timeout,
                    )
                    .await?;
                let piece = page.get("content").and_then(Value::as_str).unwrap_or("");
                content.push_str(piece);
                offset += piece.len();
                let eof = page.get("eof").and_then(Value::as_bool).unwrap_or(false);
                if eof || piece.is_empty() {
                    break;
                }
            }
        }
        Ok(content)
    }

    /// Marks the current end of a terminal's output and returns a short `markId`.
    pub async fn mark(
        &self,
        session_id: &str,
        block_id: &str,
        timeout: Option<Duration>,
    ) -> Result<String, RexError> {
        let text = self.read_tail(session_id, block_id, None, timeout).await?;
        let mark = RexTerminalMark::from_text(&text);
        Ok(self.marks.put(session_id, block_id, mark))
    }

    /// Marks the terminal, types `text` + Return, and returns the pre-command `markId`.
    pub async fn write_line(
        &self,
        session_id: &str,
        block_id: &str,
        text: &str,
        timeout: Option<Duration>,
    ) -> Result<String, RexError> {
        let mark_id = self.mark(session_id, block_id, timeout).await?;
        let line = format!("{text}\r");
        let _ = self
            .call_block_method(
                session_id,
                block_id,
                "write",
                Some(json!({ "data": line })),
                timeout,
            )
            .await?;
        Ok(mark_id)
    }

    async fn last_exit(&self, session_id: &str, block_id: &str) -> Result<Option<i64>, RexError> {
        let proc_info = self
            .call_block_method(session_id, block_id, "process", None, None)
            .await?;
        let code = proc_info
            .pointer("/last_exit/exit_code")
            .and_then(Value::as_i64);
        Ok(code)
    }

    async fn open_activity(
        &self,
        session_id: &str,
        block_id: &str,
    ) -> Result<tokio::sync::mpsc::Receiver<Result<TerminalActivity, RexError>>, RexError> {
        self.control.ensure_attached(session_id).await?;
        let ticket_resp = self
            .control
            .call(
                "data.connect",
                Some(json!({
                    "session_id": session_id,
                    "block_id": block_id,
                    "data_ref_id": "terminal",
                    "subprotocol": DATA_SUBPROTOCOL_TERMINAL,
                })),
                None,
            )
            .await?;
        let ticket = ticket_resp
            .get("ticket")
            .and_then(Value::as_str)
            .ok_or_else(|| RexError::InvalidResponse("data.connect missing ticket".to_owned()))?
            .to_owned();
        open_terminal_activity(self.control.config().endpoint.clone(), ticket).await
    }

    /// Zero-polling push-driven wait until a line matches `pattern`, returning `Ok(None)` on timeout.
    pub async fn wait_for_output(
        &self,
        session_id: &str,
        block_id: &str,
        pattern: &OutputPattern,
        since_mark_id: Option<&str>,
        max_lines: Option<usize>,
        timeout: Duration,
    ) -> Result<Option<OutputMatch>, RexError> {
        let mark = match since_mark_id {
            Some(id) => Some(self.marks.get(id, session_id, block_id)?),
            None => None,
        };
        let deadline = Instant::now() + timeout;
        let mut rx = self.open_activity(session_id, block_id).await?;

        // Wait for Ready first.
        match tokio::time::timeout_at(deadline.into(), rx.recv()).await {
            Ok(Some(Ok(TerminalActivity::Ready))) => {}
            Ok(Some(Err(e))) => return Err(e),
            Ok(None) | Ok(Some(Ok(TerminalActivity::Closed))) => {
                return Err(RexError::BlockClosed(block_id.to_owned()));
            }
            Ok(Some(Ok(_))) => {}
            Err(_) => return Ok(None),
        }

        let mut exit_code = self.last_exit(session_id, block_id).await?;
        loop {
            let text = self.read_tail(session_id, block_id, None, None).await?;
            if let Some(found) = find_output_match(&text, pattern, mark.as_ref(), max_lines)? {
                return Ok(Some(found));
            }
            if let Some(code) = exit_code {
                return Err(RexError::TerminalExited {
                    block_id: block_id.to_owned(),
                    exit_code: Some(code),
                });
            }

            let now = Instant::now();
            if now >= deadline {
                return Ok(None);
            }
            let item = match tokio::time::timeout(deadline - now, rx.recv()).await {
                Ok(Some(v)) => v?,
                Ok(None) => {
                    return Err(RexError::TerminalExited {
                        block_id: block_id.to_owned(),
                        exit_code: None,
                    });
                }
                Err(_) => return Ok(None),
            };
            match item {
                TerminalActivity::Output { .. } => {
                    // Let the burst settle before reading once.
                    let settle_until = (Instant::now() + DEFAULT_SETTLE).min(deadline);
                    tokio::time::sleep_until(settle_until.into()).await;
                    while let Ok(more) = rx.try_recv() {
                        match more? {
                            TerminalActivity::Exited { exit_code: c } => exit_code = Some(c),
                            TerminalActivity::Closed => {
                                return Err(RexError::BlockClosed(block_id.to_owned()));
                            }
                            _ => {}
                        }
                    }
                }
                TerminalActivity::Exited { exit_code: c } => exit_code = Some(c),
                TerminalActivity::Closed => {
                    return Err(RexError::BlockClosed(block_id.to_owned()));
                }
                TerminalActivity::Ready => {}
            }
        }
    }

    /// Waits until a terminal stops emitting output for `quiet_for` (or exits); returns `false` on timeout.
    pub async fn wait_for_quiet(
        &self,
        session_id: &str,
        block_id: &str,
        quiet_for: Duration,
        timeout: Duration,
    ) -> Result<bool, RexError> {
        let deadline = Instant::now() + timeout;
        let mut rx = self.open_activity(session_id, block_id).await?;
        match tokio::time::timeout_at(deadline.into(), rx.recv()).await {
            Ok(Some(Ok(TerminalActivity::Ready))) => {}
            Ok(Some(Err(e))) => return Err(e),
            Ok(None) | Ok(Some(Ok(TerminalActivity::Closed))) => return Ok(true),
            Ok(Some(Ok(TerminalActivity::Exited { .. }))) => return Ok(true),
            Ok(Some(Ok(TerminalActivity::Output { .. }))) => {}
            Err(_) => return Ok(false),
        }

        loop {
            let now = Instant::now();
            if now >= deadline {
                return Ok(false);
            }
            let wait_for = quiet_for.min(deadline - now);
            match tokio::time::timeout(wait_for, rx.recv()).await {
                Err(_) => {
                    // Timed out on `quiet_for` before overall `deadline` => terminal is quiet!
                    return Ok(Instant::now() < deadline || quiet_for <= (deadline - now));
                }
                Ok(Some(Ok(TerminalActivity::Output { .. }))) => continue,
                Ok(Some(Ok(TerminalActivity::Exited { .. } | TerminalActivity::Closed)))
                | Ok(None) => return Ok(true),
                Ok(Some(Ok(TerminalActivity::Ready))) => continue,
                Ok(Some(Err(e))) => return Err(e),
            }
        }
    }

    /// Waits for a terminal's program to exit; returns `Ok(None)` on timeout.
    pub async fn wait_for_exit(
        &self,
        session_id: &str,
        block_id: &str,
        timeout: Duration,
    ) -> Result<Option<i64>, RexError> {
        let mut events = self.control.subscribe_events();
        self.control.ensure_attached(session_id).await?;
        if let Some(code) = self.last_exit(session_id, block_id).await? {
            return Ok(Some(code));
        }

        let deadline = Instant::now() + timeout;
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Ok(None);
            }
            match tokio::time::timeout(deadline - now, events.recv()).await {
                Err(_) => return Ok(None),
                Ok(Err(_)) => {
                    if let Some(code) = self.last_exit(session_id, block_id).await? {
                        return Ok(Some(code));
                    }
                }
                Ok(Ok(ev)) => {
                    if let Some(code) = extract_child_exit(&ev, session_id, block_id) {
                        return Ok(Some(code));
                    }
                }
            }
        }
    }

    /// Waits for the next Rex event matching optional type/session/block filters.
    pub async fn wait_for_event(
        &self,
        event_type: Option<&str>,
        session_id: Option<&str>,
        block_id: Option<&str>,
        timeout: Duration,
    ) -> Result<Option<RexEventMessage>, RexError> {
        let mut events = self.control.subscribe_events();
        if let Some(sid) = session_id {
            self.control.ensure_attached(sid).await?;
        } else {
            let _ = self.control.connect().await?;
        }
        let deadline = Instant::now() + timeout;
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Ok(None);
            }
            match tokio::time::timeout(deadline - now, events.recv()).await {
                Err(_) => return Ok(None),
                Ok(Err(_)) => {
                    return Err(RexError::ConnectionLost(
                        "event subscriber lagged or disconnected".to_owned(),
                    ));
                }
                Ok(Ok(ev)) => {
                    if event_matches(&ev, event_type, session_id, block_id) {
                        return Ok(Some(ev));
                    }
                }
            }
        }
    }

    /// Downloads a regular file on a terminal's machine via `download_begin` + `rex.data.bytes.v1`.
    ///
    /// Relative paths resolve against the terminal foreground process's working directory; a leading
    /// `~` expands to the home directory on the target host.
    #[allow(clippy::too_many_arguments)]
    pub async fn read_file(
        &self,
        session_id: &str,
        block_id: &str,
        path: &str,
        if_none_match: Option<&str>,
        max_bytes: Option<usize>,
        stall_timeout: Option<Duration>,
        request_timeout: Option<Duration>,
    ) -> Result<RexDownloadedFile, RexError> {
        let limit = max_bytes.unwrap_or(DEFAULT_MAX_FILE_BYTES);
        let stall = stall_timeout.unwrap_or(DEFAULT_TRANSFER_STALL_TIMEOUT);
        let data_ref = format!("download:{}", Uuid::new_v4().hyphenated());
        let mut args = json!({
            "ref": data_ref,
            "path": path,
        });
        if let Some(etag) = if_none_match {
            args["if_none_match"] = Value::String(etag.to_owned());
        }

        let resp = self
            .call_block_method(
                session_id,
                block_id,
                "download_begin",
                Some(args),
                request_timeout,
            )
            .await?;

        let info = RexFileInfo {
            path: resp
                .get("path")
                .and_then(Value::as_str)
                .unwrap_or(path)
                .to_owned(),
            name: resp
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            size: resp.get("size").and_then(Value::as_u64).unwrap_or(0),
            modified_at: resp
                .get("modified_at")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            version: resp
                .get("version")
                .and_then(Value::as_str)
                .map(str::to_owned),
        };

        if resp
            .get("not_modified")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            return Ok(RexDownloadedFile {
                info,
                not_modified: true,
                bytes: Vec::new(),
            });
        }

        let ticket = resp
            .get("ticket")
            .and_then(Value::as_str)
            .ok_or_else(|| RexError::InvalidResponse("download_begin missing ticket".to_owned()))?;

        let bytes = download_bytes_stream(
            &self.control.config().endpoint,
            block_id,
            ticket,
            limit,
            stall,
        )
        .await?;

        Ok(RexDownloadedFile {
            info,
            not_modified: false,
            bytes,
        })
    }

    /// Uploads one or more files via `upload_begin` + `rex.data.bytes.v1`; once all files in the
    /// batch arrive, Rex types their shell-escaped stored paths into the terminal.
    pub async fn paste_files(
        &self,
        session_id: &str,
        block_id: &str,
        files: &[RexPasteFile],
        stall_timeout: Option<Duration>,
        request_timeout: Option<Duration>,
    ) -> Result<usize, RexError> {
        if files.is_empty() {
            return Err(RexError::InvalidInput(
                "paste_files requires at least one file".to_owned(),
            ));
        }
        let stall = stall_timeout.unwrap_or(DEFAULT_TRANSFER_STALL_TIMEOUT);
        let batch_id = (files.len() > 1).then(|| Uuid::new_v4().hyphenated().to_string());
        let mut total_bytes = 0usize;

        for (index, file) in files.iter().enumerate() {
            if file.name.trim().is_empty() {
                return Err(RexError::InvalidInput(format!(
                    "paste_files entry {index} has empty file name"
                )));
            }
            let data_ref = format!("upload:{}", Uuid::new_v4().hyphenated());
            let mut args = json!({
                "ref": data_ref,
                "name": file.name,
                "size": file.bytes.len(),
            });
            if let Some(ref batch) = batch_id {
                args["batch"] = Value::String(batch.clone());
                args["index"] = json!(index);
                args["count"] = json!(files.len());
            }
            let resp = self
                .call_block_method(
                    session_id,
                    block_id,
                    "upload_begin",
                    Some(args),
                    request_timeout,
                )
                .await?;
            let ticket = resp.get("ticket").and_then(Value::as_str).ok_or_else(|| {
                RexError::InvalidResponse("upload_begin missing ticket".to_owned())
            })?;

            upload_bytes_stream(
                &self.control.config().endpoint,
                block_id,
                ticket,
                &file.bytes,
                stall,
            )
            .await?;
            total_bytes += file.bytes.len();
        }

        Ok(total_bytes)
    }
}

fn extract_child_exit(ev: &RexEventMessage, session_id: &str, block_id: &str) -> Option<i64> {
    let p = &ev.payload;
    let is_block_event = p.get("type").and_then(Value::as_str) == Some("block_event");
    if !is_block_event {
        return None;
    }
    let inner = p.get("payload")?;
    if inner.get("session_id").and_then(Value::as_str) != Some(session_id)
        || inner.get("block_id").and_then(Value::as_str) != Some(block_id)
    {
        return None;
    }
    let name = inner.get("name").and_then(Value::as_str)?;
    if name == "child_exited" {
        return inner.pointer("/payload/exit_code").and_then(Value::as_i64);
    }
    None
}

fn event_matches(
    ev: &RexEventMessage,
    event_type: Option<&str>,
    session_id: Option<&str>,
    block_id: Option<&str>,
) -> bool {
    let p = &ev.payload;
    if let Some(want_type) = event_type {
        let top = p.get("type").and_then(Value::as_str);
        let nested_name = p.pointer("/payload/name").and_then(Value::as_str);
        let nested_type = p.pointer("/payload/type").and_then(Value::as_str);
        if top != Some(want_type)
            && nested_name != Some(want_type)
            && nested_type != Some(want_type)
        {
            return false;
        }
    }
    if let Some(want_sid) = session_id {
        let sid = p
            .get("session_id")
            .or_else(|| p.pointer("/payload/session_id"))
            .or_else(|| p.pointer("/payload/session/session_id"))
            .and_then(Value::as_str);
        if sid != Some(want_sid) {
            return false;
        }
    }
    if let Some(want_bid) = block_id {
        let bid = p
            .get("block_id")
            .or_else(|| p.pointer("/payload/block_id"))
            .and_then(Value::as_str);
        if bid != Some(want_bid) {
            return false;
        }
    }
    true
}

/// Multi-host runtime pool caching one persistent [`RexHostClient`] per host label/address.
#[derive(Clone)]
pub struct RexRuntimePool {
    local: Arc<RexHostClient>,
    remotes: Arc<Mutex<HashMap<String, Arc<RexHostClient>>>>,
}

impl RexRuntimePool {
    pub fn new(local_config: RexConfig) -> Self {
        Self {
            local: Arc::new(RexHostClient::new(local_config)),
            remotes: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn local(&self) -> Arc<RexHostClient> {
        self.local.clone()
    }

    /// Returns a client for `"local"` (or `None`) or resolves a host label/address via `hosts.list()`.
    pub async fn client_for(&self, host: Option<&str>) -> Result<Arc<RexHostClient>, RexError> {
        let Some(name) = host
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "local")
        else {
            return Ok(self.local.clone());
        };

        if let Some(cached) = self.remotes.lock().await.get(name).cloned() {
            return Ok(cached);
        }

        // Direct address (socket path or URL) works without querying hosts.list.
        let endpoint_str = if name.starts_with('/')
            || name.starts_with("unix://")
            || name.starts_with("http://")
            || name.starts_with("https://")
            || name.starts_with("ws://")
            || name.starts_with("wss://")
            || name.contains(':')
        {
            name.to_owned()
        } else {
            let list = self.local.call("hosts.list", None, None).await?;
            let found = list
                .get("hosts")
                .and_then(Value::as_array)
                .and_then(|hosts| {
                    hosts.iter().find(|h| {
                        h.get("label")
                            .and_then(Value::as_str)
                            .is_some_and(|l| l.eq_ignore_ascii_case(name))
                    })
                })
                .and_then(|h| h.get("endpoints"))
                .and_then(Value::as_array)
                .and_then(|eps| eps.first())
                .and_then(Value::as_str)
                .map(str::to_owned);
            found.ok_or_else(|| RexError::HostNotFound(name.to_owned()))?
        };

        let cfg = RexConfig::with_address(&endpoint_str)?;
        let client = Arc::new(RexHostClient::new(cfg));
        self.remotes
            .lock()
            .await
            .insert(name.to_owned(), client.clone());
        Ok(client)
    }
}
