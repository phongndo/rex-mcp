use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::data::{
    DATA_SUBPROTOCOL_TERMINAL, DEFAULT_TRANSFER_STALL_TIMEOUT, RexByteDownload, TerminalActivity,
    UploadContent, open_terminal_activity, send_upload,
};
use crate::follow::{FollowAlignment, FollowCursor, follow_step};
use crate::text::{
    OutputMatch, OutputPattern, RexMarkStore, RexTerminalMark, RexTerminalText, find_output_match,
};
use crate::{RexConfig, RexControl, RexError, RexEventMessage, RexWelcomeInfo};

const MAX_TERMINAL_BYTES: usize = 15 << 20;
const DEFAULT_TAIL_BYTES: usize = 65_536;
const DEFAULT_SETTLE: Duration = Duration::from_millis(100);
/// How long the echo of a typed line must be quiet before `write_line` presses Return, and the
/// most it waits for that.
const RETURN_SETTLE: Duration = Duration::from_millis(100);
const RETURN_SETTLE_MAX: Duration = Duration::from_secs(1);
pub const DEFAULT_MAX_FILE_BYTES: usize = 1_048_576;

/// Metadata returned by `com.superlogical.terminal.download_begin`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct RexFileInfo {
    pub path: String,
    pub name: String,
    pub size: u64,
    #[serde(alias = "modified_at")]
    pub modified_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

/// Result of [`RexHostClient::follow`].
#[derive(Clone, Debug, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct RexFollowResult {
    /// Pass to the next call to continue after these lines.
    pub cursor: String,
    pub lines: Vec<String>,
    /// The last line while the program runs: a prompt, a progress bar, or a finished line nothing
    /// has followed yet. Omitted once the program exits.
    pub partial: Option<String>,
    pub alignment: FollowAlignment,
    /// Lines dropped because more than `maxLines` arrived since the cursor.
    pub skipped: usize,
    pub exit_code: Option<i64>,
    pub timed_out: bool,
}

/// How [`RexHostClient::wait_for_output`] ended, short of timing out.
#[derive(Clone, Debug)]
pub enum OutputWait {
    /// A line matched.
    Matched(OutputMatch),
    /// The program exited, with this code, before any line matched.
    Exited(i64),
}

/// A block Rex has closed, as its kept events tell it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RexClosedBlock {
    /// Its program's exit code, when Rex reported the program's exit before the close.
    pub exit_code: Option<i64>,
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

/// Borrowed upload input validated before any file in the batch is reserved.
pub struct RexUploadFile<'a> {
    name: &'a str,
    content: UploadContent<'a>,
    size: usize,
}

impl<'a> RexUploadFile<'a> {
    pub fn bytes(name: &'a str, bytes: &'a [u8]) -> Self {
        Self {
            name,
            content: UploadContent::Bytes(bytes),
            size: bytes.len(),
        }
    }

    pub fn base64(name: &'a str, encoded: &'a str) -> Result<Self, RexError> {
        let bytes = encoded.as_bytes();
        if !bytes.len().is_multiple_of(4) {
            return Err(RexError::InvalidInput("invalid base64 length".into()));
        }
        let (body, last) = bytes.split_at(bytes.len().saturating_sub(4));
        if !body
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
        {
            return Err(RexError::InvalidInput("invalid base64 character".into()));
        }
        let mut tail = [0; 3];
        let tail_len = base64::engine::general_purpose::STANDARD
            .decode_slice(last, &mut tail)
            .map_err(|e| RexError::InvalidInput(format!("invalid base64: {e}")))?;
        Ok(Self {
            name,
            size: body.len() / 4 * 3 + tail_len,
            content: UploadContent::Base64(encoded),
        })
    }

    pub fn size(&self) -> usize {
        self.size
    }
}

#[derive(Deserialize)]
struct DownloadReply {
    #[serde(flatten)]
    info: RexFileInfo,
    #[serde(default)]
    not_modified: bool,
    ticket: Option<String>,
}

impl DownloadReply {
    fn parse(raw: Value, validator: Option<&str>) -> Result<Self, RexError> {
        let reply: Self = serde_json::from_value(raw).map_err(|e| {
            RexError::InvalidResponse(format!("invalid download_begin response: {e}"))
        })?;
        if reply.not_modified == reply.ticket.is_some()
            || (reply.not_modified
                && (validator.is_none() || reply.info.version.as_deref() != validator))
        {
            return Err(RexError::InvalidResponse(
                "expected a download ticket or a validated not_modified reply".into(),
            ));
        }
        Ok(reply)
    }
}

/// High-level Rex client bound to one Rex server (local or remote host).
#[derive(Clone)]
pub struct RexHostClient {
    control: RexControl,
    marks: RexMarkStore,
    activity: crate::activity::ActivityHub,
    /// Events kept for cursor-based waits, recorded once the first wait starts.
    events: Arc<crate::event_log::EventLog>,
    recording: Arc<std::sync::Once>,
    /// One lock per terminal, held while `write_line` types a line and presses Return, so lines
    /// sent to the same terminal at once never interleave.
    line_locks: Arc<std::sync::Mutex<HashMap<BlockKey, Arc<tokio::sync::Mutex<()>>>>>,
}

/// A terminal: its session and block IDs.
type BlockKey = (String, String);

/// A terminal's turn to take input, from [`RexHostClient::input_turn`]. Input from others
/// waits until it is dropped.
pub struct InputTurn(
    #[allow(dead_code, reason = "held for its drop, which ends the turn")]
    tokio::sync::OwnedMutexGuard<()>,
);

/// One step of input for [`RexHostClient::send_input`].
#[derive(Clone, Debug)]
pub enum InputStep {
    /// A Rex `block.event` event, such as a paste or a key press.
    Event(Value),
    /// Wait until the terminal prints nothing for this long (or four times as long at most),
    /// for a program that takes a moment before the next input counts: some TUIs ignore an
    /// Enter that arrives right after a paste.
    Settle(Duration),
}

/// The outcome of [`RexHostClient::wait_for_event`].
#[derive(Clone, Debug)]
pub enum RexEventWait {
    /// A matching event. Pass `cursor` to the next wait to continue after it.
    Arrived {
        event: RexEventMessage,
        cursor: String,
        /// Events between the starting cursor and this one may have been missed.
        gap: bool,
    },
    /// Nothing matched in time. Pass `cursor` to the next wait to keep the place.
    TimedOut {
        cursor: String,
        /// Events between the starting cursor and `cursor` may have been missed. The next wait
        /// starts after them, so this is the only report of them.
        gap: bool,
    },
}

impl RexHostClient {
    pub fn new(config: RexConfig) -> Self {
        Self {
            control: RexControl::new(config),
            marks: RexMarkStore::new(),
            activity: Default::default(),
            events: Arc::new(crate::event_log::EventLog::new()),
            recording: Arc::new(std::sync::Once::new()),
            line_locks: Default::default(),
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
            .or_else(|| res.pointer("/results/0/target/session_id"))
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
        let limit = max_bytes
            .unwrap_or(DEFAULT_TAIL_BYTES)
            .min(MAX_TERMINAL_BYTES);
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
        // Without an id, the reply holds the whole output.
        if blob_id.is_none() {
            return Ok(RexTerminalText::from_tail(&first_content, total, false));
        }

        // Read the trailing `limit` bytes through to the end with `blob_read`. A page can be
        // shorter than asked, since Rex budgets its JSON-encoded size.
        let id = blob_id.unwrap();
        let start = total.saturating_sub(limit);
        if start == 0 {
            let mut content = first_content;
            let mut offset = content.len();
            while offset < total {
                let page = self
                    .blob_page(session_id, block_id, id, offset, limit, timeout)
                    .await?;
                let piece = page_text(&page);
                content.push_str(piece);
                offset += piece.len();
                if page_eof(&page) || piece.is_empty() {
                    break;
                }
            }
            return Ok(RexTerminalText::from_tail(&content, total, false));
        }

        // Start one byte early: if that byte ends the line before, the line at `start` is whole.
        // A read that starts inside a character gets each leftover byte back as U+FFFD, three
        // bytes long, which would throw off the offset of the next page. So move forward a byte
        // at a time until the page starts on a character (one is at most four bytes). Pages
        // never end inside one.
        let mut from = start - 1;
        let mut page = self
            .blob_page(session_id, block_id, id, from, limit, timeout)
            .await?;
        while page_text(&page).starts_with('\u{FFFD}') && from < start + 3 {
            from += 1;
            page = self
                .blob_page(session_id, block_id, id, from, limit, timeout)
                .await?;
        }
        let mut content = page_text(&page).to_owned();
        let mut offset = from + content.len();
        let mut eof = page_eof(&page) || content.is_empty();
        while !eof && offset < total {
            let page = self
                .blob_page(session_id, block_id, id, offset, limit, timeout)
                .await?;
            let piece = page_text(&page);
            content.push_str(piece);
            offset += piece.len();
            eof = page_eof(&page) || piece.is_empty();
        }
        if from == start - 1 && content.starts_with('\n') {
            // The line at `start` begins right there: keep all of it.
            content.remove(0);
        } else if let Some(newline) = content.find('\n') {
            // The first line is cut: drop it, unless it is all there is.
            content.drain(..=newline);
        }
        Ok(RexTerminalText::from_tail(&content, total, true))
    }

    async fn blob_page(
        &self,
        session_id: &str,
        block_id: &str,
        id: u64,
        offset: usize,
        max_bytes: usize,
        timeout: Option<Duration>,
    ) -> Result<Value, RexError> {
        self.call_block_method(
            session_id,
            block_id,
            "blob_read",
            Some(json!({ "id": id, "offset": offset, "max_bytes": max_bytes })),
            timeout,
        )
        .await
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
        if content.len() > MAX_TERMINAL_BYTES
            || first["total"]
                .as_u64()
                .is_some_and(|n| n > MAX_TERMINAL_BYTES as u64)
        {
            return Err(RexError::TransferTooLarge {
                max_bytes: MAX_TERMINAL_BYTES,
            });
        }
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
                let piece = page_text(&page);
                if piece.len() > MAX_TERMINAL_BYTES - content.len() {
                    return Err(RexError::TransferTooLarge {
                        max_bytes: MAX_TERMINAL_BYTES,
                    });
                }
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

    /// Marks the terminal, types `text`, presses Return, and returns the pre-command `markId`.
    ///
    /// Once typing starts, the line is finished even if the caller stops waiting: the work runs in
    /// its own task, so the Return is never left unsent for the next caller to type after.
    pub async fn write_line(
        &self,
        session_id: &str,
        block_id: &str,
        text: &str,
        timeout: Option<Duration>,
    ) -> Result<String, RexError> {
        let lock = self.line_lock(session_id, block_id);
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let this = self.clone();
        let (session_id, block_id, text) =
            (session_id.to_owned(), block_id.to_owned(), text.to_owned());
        tokio::spawn(async move {
            let _turn = lock.lock_owned().await;
            // A caller that gave up while waiting for its turn gets nothing typed.
            if done_tx.is_closed() {
                return;
            }
            let result = this.type_line(&session_id, &block_id, &text, timeout).await;
            let _ = done_tx.send(result);
        });
        done_rx
            .await
            .map_err(|_| RexError::ConnectionLost("the line was not typed".into()))?
    }

    /// Sends input to a terminal in order, as one piece: under the same per-terminal lock as
    /// `write_line`, so input to one terminal never interleaves, and in its own task, so once
    /// sending starts it finishes even if the caller stops waiting. A caller that gives up
    /// before its turn sends nothing. If the pane closes partway, such as after an Enter that
    /// ends its program, the rest is dropped without an error.
    pub async fn send_input(
        &self,
        session_id: &str,
        block_id: &str,
        steps: Vec<InputStep>,
        timeout: Option<Duration>,
    ) -> Result<(), RexError> {
        let turn = self.input_turn(session_id, block_id).await;
        self.send_input_in_turn(turn, session_id, block_id, steps, timeout)
            .await
    }

    /// Waits for this terminal's turn to take input: until it is dropped, nothing else sent
    /// through [`send_input`](Self::send_input), `write_line` or another turn reaches the
    /// terminal. Hold it to check a terminal's state and act on it with nothing in between.
    pub async fn input_turn(&self, session_id: &str, block_id: &str) -> InputTurn {
        InputTurn(self.line_lock(session_id, block_id).lock_owned().await)
    }

    /// Like [`send_input`](Self::send_input), in a turn the caller already holds.
    pub async fn send_input_in_turn(
        &self,
        turn: InputTurn,
        session_id: &str,
        block_id: &str,
        steps: Vec<InputStep>,
        timeout: Option<Duration>,
    ) -> Result<(), RexError> {
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let this = self.clone();
        let (session_id, block_id) = (session_id.to_owned(), block_id.to_owned());
        tokio::spawn(async move {
            let _turn = turn;
            if done_tx.is_closed() {
                return;
            }
            let mut result = Ok(());
            let mut sent = 0;
            for step in steps {
                let event = match step {
                    InputStep::Event(event) => event,
                    InputStep::Settle(quiet) => {
                        // At most four times as long, including opening the data stream.
                        let cap = quiet * 4;
                        let settle = this.wait_for_quiet(&session_id, &block_id, quiet, cap);
                        if !matches!(tokio::time::timeout(cap, settle).await, Ok(Ok(_))) {
                            tokio::time::sleep(quiet).await;
                        }
                        continue;
                    }
                };
                let payload =
                    json!({ "session_id": session_id, "block_id": block_id, "event": event });
                if let Err(e) = this
                    .control
                    .call("block.event", Some(payload), timeout)
                    .await
                {
                    // The input so far can end the program and close its pane, as `/exit` and
                    // Enter do; with nothing left to send to, that is not a failure.
                    if sent > 0 && matches!(e, RexError::NotFound(_) | RexError::BlockClosed(_)) {
                        break;
                    }
                    result = Err(if sent == 0 {
                        e
                    } else {
                        RexError::ConnectionLost(format!(
                            "only the first {sent} input events were sent ({e}); look at the terminal before sending them again"
                        ))
                    });
                    break;
                }
                sent += 1;
            }
            let _ = done_tx.send(result);
        });
        done_rx
            .await
            .map_err(|_| RexError::ConnectionLost("the input was not sent".into()))?
    }

    fn line_lock(&self, session_id: &str, block_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self.line_locks.lock().unwrap();
        // Forget the locks of terminals nobody is typing into.
        locks.retain(|_, lock| Arc::strong_count(lock) > 1);
        locks
            .entry((session_id.to_owned(), block_id.to_owned()))
            .or_default()
            .clone()
    }

    async fn type_line(
        &self,
        session_id: &str,
        block_id: &str,
        text: &str,
        timeout: Option<Duration>,
    ) -> Result<String, RexError> {
        let mark_id = self.mark(session_id, block_id, timeout).await?;
        if !text.is_empty() {
            self.write(session_id, block_id, text, timeout).await?;
            // Return goes in a write of its own once the echo settles. Sent together, a long line
            // reads as a paste to TUIs such as Claude Code, which take the CR in as pasted text
            // instead of submitting. The cap covers opening the data stream too.
            let settle =
                self.wait_for_quiet(session_id, block_id, RETURN_SETTLE, RETURN_SETTLE_MAX);
            let settled = tokio::time::timeout(RETURN_SETTLE_MAX, settle).await;
            if !matches!(settled, Ok(Ok(_))) {
                tokio::time::sleep(RETURN_SETTLE).await;
            }
        }
        let mut pressed = self.write(session_id, block_id, "\r", timeout).await;
        if pressed.is_err() && !text.is_empty() {
            pressed = self.write(session_id, block_id, "\r", timeout).await;
        }
        match pressed {
            Ok(()) => Ok(mark_id),
            Err(
                e @ (RexError::NotFound(_)
                | RexError::BlockClosed(_)
                | RexError::SessionNotFound(_)),
            ) => Err(e),
            Err(e) if !text.is_empty() => Err(RexError::ConnectionLost(format!(
                "the line was typed but Return could not be pressed ({e}); press enter with sendKeys \
                 rather than writing the line again (markId {mark_id})"
            ))),
            Err(e) => Err(e),
        }
    }

    async fn write(
        &self,
        session_id: &str,
        block_id: &str,
        data: &str,
        timeout: Option<Duration>,
    ) -> Result<(), RexError> {
        self.call_block_method(
            session_id,
            block_id,
            "write",
            Some(json!({ "data": data })),
            timeout,
        )
        .await?;
        Ok(())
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

    /// Subscribes to the block's shared terminal activity stream, opening it if needed.
    async fn open_activity(
        &self,
        session_id: &str,
        block_id: &str,
    ) -> Result<crate::activity::ActivityRx, RexError> {
        self.control.ensure_attached(session_id).await?;
        self.activity
            .subscribe(session_id, block_id, || async {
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
                    .ok_or_else(|| {
                        RexError::InvalidResponse("data.connect missing ticket".to_owned())
                    })?
                    .to_owned();
                open_terminal_activity(self.control.config().endpoint.clone(), ticket).await
            })
            .await
    }

    /// Zero-polling push-driven wait until a line matches `pattern`, returning `Ok(None)` on
    /// timeout. A program that exits before any line matches ends the wait too, with its code:
    /// the match can no longer come, and the exit is usually what the caller needed to know.
    pub async fn wait_for_output(
        &self,
        session_id: &str,
        block_id: &str,
        pattern: &OutputPattern,
        since_mark_id: Option<&str>,
        max_lines: Option<usize>,
        timeout: Duration,
    ) -> Result<Option<OutputWait>, RexError> {
        let mark = match since_mark_id {
            Some(id) => Some(self.marks.get(id, session_id, block_id)?),
            None => None,
        };
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| RexError::InvalidInput("wait deadline out of range".into()))?;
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
                return Ok(Some(OutputWait::Matched(found)));
            }
            if let Some(code) = exit_code {
                return Ok(Some(OutputWait::Exited(code)));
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

    /// Returns the complete lines printed since `cursor` (an opaque string from an earlier call),
    /// waiting up to `timeout` for at least one when none are new yet. Without a cursor, returns
    /// the newest `max_lines` lines as a starting point.
    pub async fn follow(
        &self,
        session_id: &str,
        block_id: &str,
        cursor: Option<&str>,
        max_lines: usize,
        max_bytes: Option<usize>,
        timeout: Duration,
    ) -> Result<RexFollowResult, RexError> {
        let cursor = cursor
            .map(|raw| FollowCursor::decode(raw, session_id, block_id))
            .transpose()?;
        let max_lines = max_lines.clamp(1, 2_000);
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| RexError::InvalidInput("wait deadline out of range".into()))?;
        // Subscribe before the first read so output printed in between still wakes the wait.
        let mut rx = if cursor.is_some() && !timeout.is_zero() {
            let mut rx = self.open_activity(session_id, block_id).await?;
            match rx.recv().await {
                Some(Ok(_)) => {}
                Some(Err(e)) => return Err(e),
                None => return Err(RexError::BlockClosed(block_id.to_owned())),
            }
            Some(rx)
        } else {
            None
        };
        let mut exit_code = self.last_exit(session_id, block_id).await?;
        loop {
            let text = self
                .read_tail(session_id, block_id, max_bytes, None)
                .await?;
            let step = follow_step(&text, cursor.as_ref(), exit_code.is_some(), max_lines);
            let news = !step.lines.is_empty()
                || matches!(
                    step.alignment,
                    FollowAlignment::Start | FollowAlignment::Unaligned
                );
            let waiting = rx.is_some() && exit_code.is_none() && Instant::now() < deadline;
            if news || !waiting {
                return Ok(RexFollowResult {
                    cursor: step.next.encode(session_id, block_id),
                    timed_out: !news && exit_code.is_none() && rx.is_some(),
                    lines: step.lines,
                    partial: step.partial,
                    alignment: step.alignment,
                    skipped: step.skipped,
                    exit_code,
                });
            }
            let Some(activity) = rx.as_mut() else {
                unreachable!("waiting requires a subscription")
            };
            match tokio::time::timeout_at(deadline.into(), activity.recv()).await {
                // Timed out: one last read reports the final state.
                Err(_) => {}
                Ok(None) | Ok(Some(Ok(TerminalActivity::Closed))) => {
                    return Err(RexError::BlockClosed(block_id.to_owned()));
                }
                Ok(Some(Err(e))) => return Err(e),
                Ok(Some(Ok(TerminalActivity::Exited { exit_code: code }))) => {
                    exit_code = Some(code);
                }
                Ok(Some(Ok(_))) => {
                    let settle_until = (Instant::now() + DEFAULT_SETTLE).min(deadline);
                    tokio::time::sleep_until(settle_until.into()).await;
                    while let Ok(more) = activity.try_recv() {
                        match more? {
                            TerminalActivity::Exited { exit_code: code } => exit_code = Some(code),
                            TerminalActivity::Closed => {
                                return Err(RexError::BlockClosed(block_id.to_owned()));
                            }
                            _ => {}
                        }
                    }
                }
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
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| RexError::InvalidInput("wait deadline out of range".into()))?;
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
        // Events arrive on the control connection that holds the attachment, so watch that one:
        // a dropped connection would otherwise look like a timeout.
        let disconnected = self.control.attach_watch(session_id).await?.wait();
        tokio::pin!(disconnected);
        if let Some(code) = self.last_exit(session_id, block_id).await? {
            return Ok(Some(code));
        }

        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| RexError::InvalidInput("wait deadline out of range".into()))?;
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Ok(None);
            }
            let event = tokio::select! {
                biased;
                event = tokio::time::timeout(deadline - now, events.recv()) => event,
                () = &mut disconnected => {
                    return Err(RexError::ConnectionLost(format!(
                        "control connection dropped while waiting for block `{block_id}` to exit"
                    )));
                }
            };
            match event {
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
                    if is_block_closed(&ev, session_id, block_id) {
                        return Err(RexError::BlockClosed(block_id.to_owned()));
                    }
                }
            }
        }
    }

    /// Starts keeping `session_id`'s events, so how a block there ended can still be read once
    /// Rex has closed it: a pane started on a program closes when the program exits.
    pub async fn keep_exits(&self, session_id: &str) -> Result<(), RexError> {
        let log = &self.events;
        self.recording
            .call_once(|| crate::event_log::spawn_recorder(&self.control, log));
        self.control.ensure_attached(session_id).await
    }

    /// How `block_id` ended, once the kept events say Rex closed it, waiting up to `wait` for
    /// its close to arrive. `None` when no close of it is kept: it may still be open, or it
    /// closed before its session's events were kept.
    pub async fn closed_block(&self, block_id: &str, wait: Duration) -> Option<RexClosedBlock> {
        let log = &self.events;
        let deadline = Instant::now() + wait;
        let find = |name: &str| {
            log.scan(log.first(), |ev| {
                event_matches(ev, Some(name), None, Some(block_id))
            })
            .hit
        };
        loop {
            // Register for the next event before scanning, so none slips between the two.
            let changed = log.changed().notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if let Some((closed_at, _)) = find("block_closed") {
                // Only an exit before the close is the program's own: closing a pane while its
                // program runs ends the program too.
                let exit_code = find("child_exited")
                    .filter(|(exited_at, _)| *exited_at < closed_at)
                    .and_then(|(_, ev)| {
                        ev.view()
                            .and_then(|v| v.fields.get("exit_code").and_then(Value::as_i64))
                    });
                return Some(RexClosedBlock { exit_code });
            }
            if tokio::time::timeout_at(deadline.into(), changed)
                .await
                .is_err()
            {
                return None;
            }
        }
    }

    /// The blocks Rex closed in `session_id` after `block_id`, as the kept events tell it, so a
    /// caller can tell whether a closed pane was the last to close under its name. Empty while
    /// no close of `block_id` is kept, since events arrive in order. `None` when events in
    /// between were lost, so any block may have closed. A close that names no session counts.
    pub fn closed_after(&self, session_id: &str, block_id: &str) -> Option<Vec<String>> {
        let log = &self.events;
        let closed = |ev: &RexEventMessage, block: Option<&str>| {
            ev.view().is_some_and(|event| {
                event.name == "block_closed"
                    && event.session_id.is_none_or(|sid| sid == session_id)
                    && block.is_none_or(|block| event.block_id == Some(block))
            })
        };
        let Some((mut at, _)) = log.scan(log.first(), |ev| closed(ev, Some(block_id))).hit else {
            return Some(Vec::new());
        };
        let mut later = Vec::new();
        loop {
            let scan = log.scan(at + 1, |ev| closed(ev, None));
            if scan.gap {
                return None;
            }
            let Some((position, ev)) = scan.hit else {
                return Some(later);
            };
            // A close that names no block may be any block's.
            later.push(ev.view().and_then(|event| event.block_id)?.to_owned());
            at = position;
        }
    }

    /// Waits for the next Rex event matching optional type/session/block filters.
    /// Waits for the first event matching the filters after `after`, a cursor from an earlier
    /// wait, or, without one, for the next event from now on. Events are kept between calls,
    /// so one that arrives between two waits is still found. A cursor from before a dropped
    /// connection, or older than the kept events, reports `gap`. Fails with `ConnectionLost`
    /// if the connection to Rex drops during the wait.
    pub async fn wait_for_event(
        &self,
        after: Option<&str>,
        event_type: Option<&str>,
        session_id: Option<&str>,
        block_id: Option<&str>,
        timeout: Duration,
    ) -> Result<RexEventWait, RexError> {
        let log = &self.events;
        self.recording
            .call_once(|| crate::event_log::spawn_recorder(&self.control, log));
        // Without a cursor, the wait is for events received from now on: take the connection's
        // receive count before attaching, so events Rex sends right after the attach count.
        let since = after.is_none().then(|| self.control.received_count());
        let (mut from, stale) = match after.map(|c| log.parse_cursor(c)) {
            Some(Some(position)) => (position, false),
            // A cursor from an earlier rex-mcp process: everything kept is new to the caller.
            Some(None) => (log.first(), true),
            None => (0, false),
        };
        let disconnected = match session_id {
            Some(sid) => self.control.attach_watch(sid).await?,
            None => self.control.connect_watch().await?,
        }
        .wait();
        tokio::pin!(disconnected);
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| RexError::InvalidInput("wait deadline out of range".into()))?;
        let mut gap = stale;
        loop {
            // Register for the next event before scanning, so none slips between the two.
            let changed = log.changed().notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            // Skip what was received before the wait began, including events the recorder
            // stores only now.
            if let Some(since) = since {
                from = from.max(log.position_of(since));
            }
            let scan = log.scan(from, |ev| {
                event_matches(ev, event_type, session_id, block_id)
            });
            gap |= scan.gap;
            if let Some((position, event)) = scan.hit {
                return Ok(RexEventWait::Arrived {
                    event,
                    cursor: log.cursor(position + 1),
                    gap,
                });
            }
            from = scan.next;
            // Checked after every scan, so a stream of unrelated events can't outlast the deadline.
            if Instant::now() >= deadline {
                return Ok(RexEventWait::TimedOut {
                    cursor: log.cursor(from),
                    gap,
                });
            }
            tokio::select! {
                biased;
                () = &mut disconnected => {
                    return Err(RexError::ConnectionLost(
                        "control connection dropped while waiting for an event".to_owned(),
                    ));
                }
                () = &mut changed => {}
                () = tokio::time::sleep_until(deadline.into()) => {
                    return Ok(RexEventWait::TimedOut { cursor: log.cursor(from), gap });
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
        let (info, stream) = self
            .open_file(
                session_id,
                block_id,
                path,
                if_none_match,
                limit as u64,
                stall_timeout,
                request_timeout,
            )
            .await?;
        let not_modified = stream.is_none();
        let bytes = match stream {
            Some(mut stream) => stream.read_page(limit).await?.0,
            None => Vec::new(),
        };
        Ok(RexDownloadedFile {
            info,
            bytes,
            not_modified,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn open_file(
        &self,
        session_id: &str,
        block_id: &str,
        path: &str,
        if_none_match: Option<&str>,
        max_bytes: u64,
        stall_timeout: Option<Duration>,
        request_timeout: Option<Duration>,
    ) -> Result<(RexFileInfo, Option<RexByteDownload>), RexError> {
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

        let reply = DownloadReply::parse(resp, if_none_match)?;
        if reply.ticket.is_some() && reply.info.size > max_bytes {
            return Err(RexError::TransferTooLarge {
                max_bytes: usize::try_from(max_bytes).unwrap_or(usize::MAX),
            });
        }
        let stream = match reply.ticket {
            Some(ticket) => Some(
                RexByteDownload::open(
                    &self.control.config().endpoint,
                    block_id,
                    &ticket,
                    max_bytes,
                    stall,
                )
                .await?,
            ),
            None => None,
        };
        Ok((reply.info, stream))
    }

    /// Creates a detached dial tunnel block in `session_id` that connects to `host:port` on the
    /// Rex server's machine for every stream this client opens. Returns the block ID.
    pub async fn create_dial_tunnel(
        &self,
        session_id: &str,
        host: &str,
        port: u16,
        label: Option<&str>,
        client_address: Option<&str>,
        timeout: Option<Duration>,
    ) -> Result<String, RexError> {
        // Tunnels belong to the calling client only while it is attached to the session.
        self.control.ensure_attached(session_id).await?;
        let created = self
            .control
            .call(
                "session.new_block",
                Some(crate::tunnel::dial_block_args(
                    session_id,
                    host,
                    port,
                    label,
                    client_address,
                )),
                timeout,
            )
            .await?;
        created
            .get("block_id")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| {
                RexError::InvalidResponse("session.new_block returned no block_id".into())
            })
    }

    /// Opens one TCP connection through a dial tunnel this client owns.
    pub async fn open_tunnel_stream(
        &self,
        session_id: &str,
        block_id: &str,
        timeout: Option<Duration>,
    ) -> Result<crate::RexTunnelStream, RexError> {
        self.control.ensure_attached(session_id).await?;
        let ticket = self
            .control
            .call(
                "data.connect",
                Some(crate::tunnel::conn_ticket_args(session_id, block_id)),
                timeout,
            )
            .await?;
        let ticket = ticket
            .get("ticket")
            .and_then(Value::as_str)
            .ok_or_else(|| RexError::InvalidResponse("data.connect missing ticket".into()))?;
        crate::tunnel::open_tunnel_stream(
            &self.control.config().endpoint,
            ticket,
            timeout.unwrap_or(DEFAULT_TRANSFER_STALL_TIMEOUT),
        )
        .await
    }

    /// Closes a block, ending the program or tunnel in it.
    pub async fn close_block(
        &self,
        session_id: &str,
        block_id: &str,
        timeout: Option<Duration>,
    ) -> Result<(), RexError> {
        self.control
            .call(
                "block.close",
                Some(json!({ "session_id": session_id, "block_id": block_id })),
                timeout,
            )
            .await
            .map(|_| ())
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
        let sources: Vec<_> = files
            .iter()
            .map(|f| RexUploadFile::bytes(&f.name, &f.bytes))
            .collect();
        self.paste_sources(
            session_id,
            block_id,
            &sources,
            stall_timeout,
            request_timeout,
        )
        .await
    }

    pub async fn paste_sources(
        &self,
        session_id: &str,
        block_id: &str,
        files: &[RexUploadFile<'_>],
        stall_timeout: Option<Duration>,
        request_timeout: Option<Duration>,
    ) -> Result<usize, RexError> {
        if files.is_empty() || files.iter().any(|f| f.name.trim().is_empty()) {
            return Err(RexError::InvalidInput(
                "at least one file is required, each with a nonempty name".into(),
            ));
        }
        let total_bytes = files
            .iter()
            .try_fold(0usize, |sum, f| sum.checked_add(f.size))
            .ok_or_else(|| RexError::InvalidInput("upload size overflow".into()))?;
        let stall = stall_timeout.unwrap_or(DEFAULT_TRANSFER_STALL_TIMEOUT);
        let batch_id = (files.len() > 1).then(|| Uuid::new_v4().hyphenated().to_string());
        for (index, file) in files.iter().enumerate() {
            let data_ref = format!("upload:{}", Uuid::new_v4().hyphenated());
            let mut args = json!({
                "ref": data_ref,
                "name": file.name,
                "size": file.size,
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

            send_upload(
                &self.control.config().endpoint,
                block_id,
                ticket,
                file.content,
                stall,
            )
            .await?;
        }

        Ok(total_bytes)
    }
}

fn extract_child_exit(ev: &RexEventMessage, session_id: &str, block_id: &str) -> Option<i64> {
    let event = ev.view()?;
    if event.name == "child_exited"
        && event.event_type == "block_event"
        && event.session_id == Some(session_id)
        && event.block_id == Some(block_id)
    {
        event.fields.get("exit_code").and_then(Value::as_i64)
    } else {
        None
    }
}

fn is_block_closed(ev: &RexEventMessage, session_id: &str, block_id: &str) -> bool {
    ev.view().is_some_and(|event| {
        event.name == "block_closed"
            && event.session_id.is_none_or(|sid| sid == session_id)
            && event.block_id == Some(block_id)
    })
}

fn event_matches(
    ev: &RexEventMessage,
    event_type: Option<&str>,
    session_id: Option<&str>,
    block_id: Option<&str>,
) -> bool {
    let Some(event) = ev.view() else {
        // An unfiltered wait matches any activity, including events without a parseable view.
        return event_type.is_none() && session_id.is_none() && block_id.is_none();
    };
    event_type
        .is_none_or(|name| [event.name, event.event_type, event.envelope_type].contains(&name))
        && session_id.is_none_or(|sid| event.session_id == Some(sid))
        && block_id.is_none_or(|bid| event.block_id == Some(bid))
}

/// A server address rather than a host label.
fn is_direct_address(name: &str) -> bool {
    name.starts_with('/')
        || name.starts_with("unix://")
        || name.starts_with("http://")
        || name.starts_with("https://")
        || name.starts_with("ws://")
        || name.starts_with("wss://")
        || name.contains(':')
}

/// The text of a `blob_read` page (`data`), or of a `format` reply (`content`).
fn page_eof(page: &Value) -> bool {
    page.get("eof").and_then(Value::as_bool).unwrap_or(false)
}

fn page_text(page: &Value) -> &str {
    page.get("data")
        .or_else(|| page.get("content"))
        .and_then(Value::as_str)
        .unwrap_or("")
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
    /// Forgets the clients of hosts named by label, so the next call looks the label up in
    /// `hosts.list` again. Call it after the local host list changes.
    pub async fn forget_host_labels(&self) {
        self.remotes
            .lock()
            .await
            .retain(|name, _| is_direct_address(name));
    }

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
        let endpoint_str = if is_direct_address(name) {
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

#[cfg(test)]
mod file_transfer_tests {
    use super::*;

    #[test]
    fn cached_file_requires_a_matching_validator_and_real_metadata() {
        let mut reply = json!({"path": "/file", "name": "file", "size": 12, "modified_at": "2026-01-01T00:00:00Z",
            "not_modified": true, "version": "v1"});
        assert!(DownloadReply::parse(reply.clone(), Some("v1")).is_ok());
        assert!(DownloadReply::parse(reply.clone(), Some("v2")).is_err());
        assert!(DownloadReply::parse(reply.clone(), None).is_err());
        let mut no_version = reply.clone();
        no_version.as_object_mut().unwrap().remove("version");
        assert!(DownloadReply::parse(no_version, Some("v1")).is_err());
        reply.as_object_mut().unwrap().remove("size");
        assert!(DownloadReply::parse(reply, Some("v1")).is_err());
    }

    #[test]
    fn validates_entire_base64_batch_input_before_upload() {
        for s in ["", "Zm9v", "Zg==", "YmFyZm9vZg=="] {
            assert_eq!(
                RexUploadFile::base64("x", s).unwrap().size(),
                base64::engine::general_purpose::STANDARD
                    .decode(s)
                    .unwrap()
                    .len()
            );
        }
        for s in ["A", "ab=cZg==", "Zh==", "____", "Zg==!!!!"] {
            assert!(RexUploadFile::base64("x", s).is_err(), "{s}");
        }
    }
}

#[cfg(test)]
mod event_tests {
    use super::*;

    #[test]
    fn matches_a_wire_child_exit_and_preserves_its_original_envelope() {
        let body = json!({"type":"session_event","payload":{"session_id":"session:1","event":{
            "type":"block_event","payload":{"block_id":"block:2","creator_name":"com.superlogical.terminal",
            "name":"child_exited","payload":{"exit_code":7}}}}});
        let event = RexEventMessage {
            seq: 5,
            payload: body.clone(),
            ..RexEventMessage::default()
        };
        assert_eq!(extract_child_exit(&event, "session:1", "block:2"), Some(7));
        assert_eq!(extract_child_exit(&event, "session:other", "block:2"), None);
        for kind in ["child_exited", "block_event", "session_event"] {
            assert!(event_matches(
                &event,
                Some(kind),
                Some("session:1"),
                Some("block:2")
            ));
        }
        assert!(!event_matches(
            &event,
            Some("child_exited"),
            None,
            Some("block:other")
        ));
        assert_eq!(event.payload, body);
    }

    #[test]
    fn an_unfiltered_wait_matches_events_without_a_parseable_view() {
        let event = RexEventMessage {
            seq: 6,
            payload: json!({"type":"session_event","payload":{"session_id":"session:1","event":{
                "type":"block_event","payload":{"block_id":"block:2"}}}}),
            ..RexEventMessage::default()
        };
        assert!(event.view().is_none());
        assert!(event_matches(&event, None, None, None));
        assert!(!event_matches(&event, None, Some("session:1"), None));
        assert!(!event_matches(&event, Some("block_event"), None, None));
    }

    #[tokio::test]
    async fn forgetting_host_labels_keeps_direct_addresses() {
        let pool = RexRuntimePool::new(RexConfig::with_address("ws://127.0.0.1:1").unwrap());
        let direct = pool.client_for(Some("ws://127.0.0.1:2")).await.unwrap();
        pool.remotes.lock().await.insert(
            "studio".to_owned(),
            Arc::new(RexHostClient::new(
                RexConfig::with_address("ws://127.0.0.1:3").unwrap(),
            )),
        );
        pool.forget_host_labels().await;
        let remotes = pool.remotes.lock().await;
        assert!(
            !remotes.contains_key("studio"),
            "a label is looked up again"
        );
        assert!(Arc::ptr_eq(&remotes["ws://127.0.0.1:2"], &direct));
    }
}
