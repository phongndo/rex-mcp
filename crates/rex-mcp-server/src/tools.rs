//! The Rex tool catalog as Rust types.
//!
//! Each tool is a unit type implementing [`RexTool`]: its name, description, required scope,
//! input type, output type and the error codes it can fail with. The catalog, the input and
//! output JSON Schemas, `rex_describe`, `tools/list` and the dispatcher all come from these
//! definitions, so Code Mode and Tools mode cannot drift apart.

use std::collections::BTreeMap;

use rex_client::{OutputMatch, RexEventMessage, RexFileInfo, RexFollowResult};
use rex_policy::Scope;
use schemars::JsonSchema;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::catalog::OperationKind;
use crate::error::{ErrorCode, ToolError};
use crate::schema::{Bool, EnvValue, Id, LinePattern, Millis, Null, RexResponse};
use crate::webhooks::{SubscribeRequest, SubscribeResponse, WebhookSummary};

/// One Rex tool: everything rex-mcp needs to describe, authorize and run it.
pub trait RexTool: 'static {
    /// Operation name without the `rex_` prefix, such as `terminals_waitForExit`.
    const NAME: &'static str;
    const DESCRIPTION: &'static str;
    const SCOPE: Scope;
    /// Mutates the Rex target.
    const MUTATION: bool;
    const DESTRUCTIVE: bool;
    const KIND: OperationKind;
    /// Codes this tool can fail with, beyond the policy and connection codes every tool shares.
    const ERRORS: &'static [ErrorCode];
    /// Calls Rex's API and can relay Rex's own error codes.
    const REX_API: bool;
    /// Results are always small JSON objects, so `tools/list` advertises the output schema and
    /// every result carries `structuredContent`.
    const STRUCTURED: bool;

    type Input: DeserializeOwned + JsonSchema;
    type Output: Serialize + JsonSchema;
}

/// Parses a tool's arguments. A top-level key in canonical snake_case (`session_id`) is an alias
/// of its camelCase name (`sessionId`), matching how the dispatcher reads targets for its
/// permission checks: the camelCase key wins, and the two must not disagree. Other spellings
/// (`session_id_`, `_sessionId`) are never aliases, so no key can stand in for a checked one.
pub fn parse_input<T: RexTool>(args: &Map<String, Value>) -> Result<T::Input, ToolError> {
    let normalized = normalize_args(T::NAME, args.clone())?;
    // Keep the field path (`files[0].base64`, `chunkBytes`) in type errors.
    serde_path_to_error::deserialize(Value::Object(normalized)).map_err(|e| {
        let path = e.path().to_string();
        let inner = e.into_inner();
        let hint = unknown_keys_hint::<T>(args);
        if path.is_empty() || path == "." {
            ToolError::invalid_input(format!("rex_{}: {inner}{hint}", T::NAME))
        } else {
            ToolError::invalid_input(format!("rex_{}: `{path}`: {inner}{hint}", T::NAME))
        }
    })
}

/// Argument names an operation's input also reads (`#[serde(alias)]`), by operation.
const ARGUMENT_ALIASES: &[(&str, &str)] = &[("terminals_waitForOutput", "pattern")];

/// For a call that failed to parse: the keys it passed that the tool doesn't take, which are
/// usually a guessed name for a missing one (`pattern` for `match`).
fn unknown_keys_hint<T: RexTool>(args: &Map<String, Value>) -> String {
    let mut known = crate::suggest::schema_keys(&crate::schema::input_schema::<T::Input>());
    // Other names the input reads, which its schema doesn't list.
    known.extend(
        ARGUMENT_ALIASES
            .iter()
            .filter(|(tool, _)| *tool == T::NAME)
            .map(|(_, key)| (*key).to_owned()),
    );
    if known.is_empty() {
        return String::new();
    }
    // A few are enough to show what went wrong; more would only cost time and text.
    let unknown: Vec<&String> = args
        .keys()
        .filter(|k| !known.contains(*k) && !known.contains(&snake_to_camel(k)))
        .take(3)
        .collect();
    if unknown.is_empty() {
        return String::new();
    }
    let mut hint: String = unknown
        .iter()
        .map(|k| {
            let near = crate::suggest::similar(k, known.iter().map(String::as_str));
            format!(
                ". It doesn't take `{k}`{}",
                crate::suggest::did_you_mean(&near)
            )
        })
        .collect();
    if !hint.contains("did you mean") {
        let all: Vec<&str> = known.iter().map(String::as_str).collect();
        hint.push_str(&format!("; its arguments: {}", all.join(", ")));
    }
    hint
}

/// Rewrites top-level canonical snake_case keys to camelCase, once, before any permission check,
/// so policy, approval records and handlers all read the same map. A key and its alias must agree.
pub fn normalize_args(
    tool: &str,
    args: Map<String, Value>,
) -> Result<Map<String, Value>, ToolError> {
    let mut normalized = Map::with_capacity(args.len());
    for (key, value) in &args {
        let camel = snake_to_camel(key);
        if camel == *key || camel_to_snake(&camel) != *key {
            normalized
                .entry(key.clone())
                .or_insert_with(|| value.clone());
            continue;
        }
        match args.get(&camel) {
            Some(other) if other != value => {
                return Err(ToolError::invalid_input(format!(
                    "rex_{tool}: `{key}` and `{camel}` disagree; pass one"
                )));
            }
            Some(_) => {}
            None => {
                normalized.insert(camel, value.clone());
            }
        }
    }
    Ok(normalized)
}

/// Serializes a tool's typed result into its wire JSON.
pub fn emit<T: RexTool>(output: T::Output) -> Result<Value, ToolError> {
    serde_json::to_value(output)
        .map_err(|e| ToolError::internal(format!("rex_{}: cannot encode result: {e}", T::NAME)))
}

pub(crate) fn camel_to_snake(key: &str) -> String {
    let mut out = String::with_capacity(key.len() + 4);
    for ch in key.chars() {
        if ch.is_ascii_uppercase() {
            out.push('_');
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}

fn snake_to_camel(key: &str) -> String {
    if !key.contains('_') {
        return key.to_owned();
    }
    let mut out = String::with_capacity(key.len());
    let mut upper = false;
    for ch in key.chars() {
        if ch == '_' {
            upper = !out.is_empty();
        } else if upper {
            out.push(ch.to_ascii_uppercase());
            upper = false;
        } else {
            out.push(ch);
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Shared input pieces
// ---------------------------------------------------------------------------------------------

/// Options every tool accepts.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct CallOptions {
    /// Optional Rex host label (from hosts.list) or server address; defaults to "local".
    pub host: Option<String>,
    /// Per-request deadline in milliseconds (default 10000).
    pub request_timeout_ms: Option<Millis>,
}

/// No arguments beyond the shared options.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
pub struct NoArgs {
    #[serde(flatten)]
    pub options: CallOptions,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct SessionArgs {
    /// Rex session: its ID (session:<uuid>), its label, or the end of its ID.
    pub session_id: Id,
    #[serde(flatten)]
    pub options: CallOptions,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ListBlocksArgs {
    /// Rex session: its ID (session:<uuid>), its label, or the end of its ID.
    pub session_id: Id,
    /// Also say what is in each terminal: its working directory (`cwd`), the program in its
    /// foreground (`program`), and whether its program has exited (`exited`, `exit_code`).
    /// Check them before reusing a pane. Each terminal costs a call to Rex.
    pub details: Option<bool>,
    #[serde(flatten)]
    pub options: CallOptions,
}

/// A terminal or other block inside a session.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct BlockTarget {
    /// Rex session: its ID (session:<uuid>), its label, or the end of its ID.
    pub session_id: Id,
    /// Rex block in the session: its ID (block:<uuid>), its label, or the end of its ID.
    pub block_id: Id,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
pub struct BlockArgs {
    #[serde(flatten)]
    pub target: BlockTarget,
    #[serde(flatten)]
    pub options: CallOptions,
}

/// How a new terminal starts: the options of Rex's terminal block.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct TerminalOptions {
    /// Working directory for the terminal.
    pub cwd: Option<String>,
    /// A program and its arguments to run instead of an interactive shell. Unless `shell` is
    /// "none", it runs through the shell's login environment, so PATH from the profile applies.
    pub command: Option<Vec<String>>,
    /// The shell to start, or to run `command` through, such as /bin/zsh. "none" starts
    /// `command` directly. Defaults to the user's shell.
    pub shell: Option<String>,
    /// Start the shell as a login shell, which reads the account's profile. Rex's default is true.
    pub login: Option<bool>,
    /// Also read the shell's interactive startup files, such as ~/.zshrc, before running
    /// `command`, for programs whose PATH is set there.
    pub interactive: Option<bool>,
    /// Keep the terminal open after its program exits, so its output can still be read.
    /// By default Rex closes it (a program that fails quickly stays open either way).
    pub keep_open: Option<bool>,
    /// Text to type into the terminal once its program starts. No newline is added.
    pub initial_input: Option<String>,
    /// Directories to put at the front of the program's PATH, in order.
    pub path_prepend: Option<Vec<String>>,
    /// The terminal's starting size.
    pub size: Option<TerminalSize>,
    /// Environment variables for the program: a string sets one and `null` removes it. A login
    /// shell's startup files can still change them. Rex before 1.0.1 ignores this.
    pub env: Option<BTreeMap<String, EnvValue>>,
}

/// A terminal size in character cells.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, JsonSchema)]
pub struct TerminalSize {
    /// Width in columns, 1 to 65535.
    pub columns: u32,
    /// Height in rows, 1 to 65535.
    pub rows: u32,
}

impl TerminalOptions {
    /// These options, with each one left out taken from `base`.
    pub fn or(self, base: TerminalOptions) -> TerminalOptions {
        TerminalOptions {
            cwd: self.cwd.or(base.cwd),
            command: self.command.or(base.command),
            shell: self.shell.or(base.shell),
            login: self.login.or(base.login),
            interactive: self.interactive.or(base.interactive),
            keep_open: self.keep_open.or(base.keep_open),
            initial_input: self.initial_input.or(base.initial_input),
            path_prepend: self.path_prepend.or(base.path_prepend),
            size: self.size.or(base.size),
            env: self.env.or(base.env),
        }
    }

    /// True when no option is set, so Rex's defaults apply.
    pub fn is_empty(&self) -> bool {
        self.to_rex_options().is_empty()
    }

    /// The options as Rex's terminal block reads them (snake_case).
    pub fn to_rex_options(&self) -> Map<String, Value> {
        let mut opts = Map::new();
        let mut put = |key: &str, value: Value| {
            opts.insert(key.to_owned(), value);
        };
        if let Some(cwd) = &self.cwd {
            put("cwd", Value::String(cwd.clone()));
        }
        if let Some(command) = &self.command {
            put("command", serde_json::json!(command));
        }
        if let Some(shell) = &self.shell {
            put("shell", Value::String(shell.clone()));
        }
        // A login start names the program `-name`, which a multi-call binary such as
        // coreutils reads as an unknown tool: without a shell, start it as itself.
        let shellless = self.shell.as_deref() == Some("none");
        if let Some(login) = self.login.or(shellless.then_some(false)) {
            put("login", Value::Bool(login));
        }
        if let Some(interactive) = self.interactive {
            put("interactive", Value::Bool(interactive));
        }
        if let Some(keep_open) = self.keep_open {
            put("exit", serde_json::json!({ "on_completion": !keep_open }));
        }
        if let Some(input) = &self.initial_input {
            put("initial_input", Value::String(input.clone()));
        }
        if let Some(dirs) = &self.path_prepend {
            put("path_prepend", serde_json::json!(dirs));
        }
        if let Some(size) = self.size {
            put("size", serde_json::json!(size));
        }
        if let Some(env) = &self.env {
            put("env", serde_json::json!(env));
        }
        opts
    }

    /// A Rex layout holding one terminal block with these options.
    pub fn layout(&self, label: Option<&str>) -> Value {
        let mut block = serde_json::json!({ "flavor": TERMINAL_FLAVOR });
        if let Some(label) = label {
            block["label"] = Value::String(label.to_owned());
        }
        let opts = self.to_rex_options();
        if !opts.is_empty() {
            block["options"] = Value::Object(opts);
        }
        serde_json::json!({ "block": block })
    }
}

/// The flavor of Rex's terminal block that runs a shell or a command.
pub const TERMINAL_FLAVOR: &str = "com.superlogical.terminal.shell";

// ---------------------------------------------------------------------------------------------
// Shared outputs
// ---------------------------------------------------------------------------------------------

/// A position in a terminal's output.
#[derive(Clone, Debug, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct MarkResult {
    /// Pass as `since` to rex_terminals_waitForOutput.
    pub mark_id: String,
}

/// A wait that ran out of time. Not an error: check `timedOut` first.
#[derive(Clone, Debug, Default, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct TimedOut {
    pub timed_out: Bool<true>,
}

/// Either the awaited outcome (`timedOut: false`) or `{ timedOut: true }`.
#[derive(Clone, Debug, Serialize, JsonSchema)]
#[serde(untagged)]
pub enum Wait<T> {
    Done(T),
    TimedOut(TimedOut),
}

impl<T> Wait<T> {
    pub fn from_option(value: Option<T>) -> Self {
        value.map_or_else(|| Wait::TimedOut(TimedOut::default()), Wait::Done)
    }
}

// ---------------------------------------------------------------------------------------------
// Terminals: waits and marks
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct WaitForExitArgs {
    #[serde(flatten)]
    pub target: BlockTarget,
    /// How long to wait, in milliseconds (at most 600000).
    pub timeout_ms: Millis,
    #[serde(flatten)]
    pub options: CallOptions,
}

/// How the terminal's program ended.
#[derive(Clone, Debug, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ExitStatus {
    /// The program's exit code. A non-zero code is a normal result, not a tool error.
    pub exit_code: i64,
    /// Always `null`; kept for compatibility.
    pub error: Null,
}

/// The program exited within the deadline.
#[derive(Clone, Debug, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct Exited {
    pub timed_out: Bool<false>,
    pub exit: ExitStatus,
}

impl Exited {
    pub fn new(exit_code: i64) -> Self {
        Self {
            timed_out: Bool,
            exit: ExitStatus {
                exit_code,
                error: Null,
            },
        }
    }
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct WaitForOutputArgs {
    #[serde(flatten)]
    pub target: BlockTarget,
    /// The pattern a line must match: a string the line contains, such as "Listening on", or
    /// `{ type: "regex", value }`. Also read as `pattern`.
    #[serde(rename = "match", alias = "pattern")]
    pub pattern: LinePattern,
    /// markId from rex_terminals_writeLine or rex_terminals_mark.
    pub since: Option<String>,
    /// Only search this many trailing lines.
    #[schemars(range(min = 1))]
    pub lines: Option<usize>,
    /// How long to wait, in milliseconds (at most 600000).
    pub timeout_ms: Millis,
    #[serde(flatten)]
    pub options: CallOptions,
}

/// A line matched.
#[derive(Clone, Debug, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct Matched {
    pub timed_out: Bool<false>,
    #[serde(rename = "match")]
    pub found: OutputMatch,
}

/// What ended a wait for output in time: a line matched, or the program exited first.
#[derive(Clone, Debug, Serialize, JsonSchema)]
#[serde(untagged)]
pub enum OutputOutcome {
    Matched(Matched),
    /// The program exited before any line matched; no match can come now.
    Exited(Exited),
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct WaitForQuietArgs {
    #[serde(flatten)]
    pub target: BlockTarget,
    /// How long the terminal must stay silent, in milliseconds.
    #[schemars(range(min = 1))]
    pub quiet_for_ms: Millis,
    /// How long to wait, in milliseconds (at most 600000).
    pub timeout_ms: Millis,
    #[serde(flatten)]
    pub options: CallOptions,
}

/// The terminal went quiet or its program exited.
#[derive(Clone, Debug, Default, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct Quiet {
    pub timed_out: Bool<false>,
    pub quiet: Bool<true>,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct WriteLineArgs {
    #[serde(flatten)]
    pub target: BlockTarget,
    /// The line to type. Return is pressed after it.
    pub text: String,
    #[serde(flatten)]
    pub options: CallOptions,
}

// ---------------------------------------------------------------------------------------------
// Terminals: reading
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReadTailArgs {
    #[serde(flatten)]
    pub target: BlockTarget,
    /// Size of the terminal tail to read (default 65536).
    #[schemars(range(min = 1))]
    pub max_bytes: Option<usize>,
    /// Drop blank padding and an empty input box, as for reading an agent's reply.
    pub trim: Option<bool>,
    #[serde(flatten)]
    pub options: CallOptions,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct ReadTailResult {
    pub lines: Vec<String>,
    /// Older output was cut off.
    pub truncated: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ScreenFormat {
    Text,
    Html,
    Vt,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReadArgs {
    #[serde(flatten)]
    pub target: BlockTarget,
    pub format: Option<ScreenFormat>,
    pub trim: Option<bool>,
    pub unwrap: Option<bool>,
    #[serde(flatten)]
    pub options: CallOptions,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct FollowArgs {
    #[serde(flatten)]
    pub target: BlockTarget,
    /// Opaque cursor from the previous call; omit to start.
    pub cursor: Option<String>,
    /// How long to wait for new lines (default 0: return immediately).
    pub timeout_ms: Option<Millis>,
    /// Most lines to return (default 200); older new lines are counted in `skipped`.
    #[schemars(range(min = 1, max = 2000))]
    pub max_lines: Option<usize>,
    /// Size of the terminal tail to read (default 65536). Raise it for chatty programs.
    #[schemars(range(min = 1))]
    pub max_bytes: Option<usize>,
    #[serde(flatten)]
    pub options: CallOptions,
}

// ---------------------------------------------------------------------------------------------
// Terminals: files
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum FileEncoding {
    Utf8,
    Base64,
}

impl FileEncoding {
    pub fn as_str(self) -> &'static str {
        match self {
            FileEncoding::Utf8 => "utf8",
            FileEncoding::Base64 => "base64",
        }
    }
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReadFileArgs {
    #[serde(flatten)]
    pub target: BlockTarget,
    /// File path (relative to terminal cwd, ~, or absolute).
    pub path: Id,
    /// Response encoding (default "utf8").
    #[schemars(extend("x-nullable" = true))]
    pub encoding: Option<FileEncoding>,
    /// Maximum total bytes. Whole-file reads default to 1 MiB and must fit the MCP response. Chunked reads have no default total limit.
    #[schemars(range(min = 1))]
    #[schemars(extend("x-nullable" = true))]
    pub max_bytes: Option<u64>,
    /// Read in base64 pages of this many bytes. Decode each page separately. Until done, pass cursor and offset + bytesRead with the same host, session, block and path. Idle cursors expire after 60 seconds.
    #[schemars(range(min = 1, max = 1048576))]
    #[schemars(extend("x-nullable" = true))]
    pub chunk_bytes: Option<u64>,
    /// Release this download cursor without reading another page.
    #[schemars(extend("x-nullable" = true))]
    pub close_cursor: Option<bool>,
    /// Continue an existing chunked download.
    #[schemars(extend("x-nullable" = true))]
    pub cursor: Option<String>,
    /// Expected byte offset when continuing a download.
    #[schemars(extend("x-nullable" = true))]
    pub offset: Option<u64>,
    /// Cached file version from a prior readFile response.
    #[schemars(extend("x-nullable" = true))]
    pub if_none_match: Option<String>,
    #[serde(flatten)]
    pub options: CallOptions,
}

/// The file has not changed since `ifNoneMatch`.
#[derive(Clone, Debug, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct FileNotModified {
    pub info: RexFileInfo,
    pub not_modified: Bool<true>,
}

/// The whole file, inline.
#[derive(Clone, Debug, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct FileContent {
    pub info: RexFileInfo,
    pub not_modified: Bool<false>,
    pub encoding: FileEncoding,
    pub bytes_read: usize,
    pub content: String,
}

/// One base64 page of a chunked read.
#[derive(Clone, Debug, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct FilePage {
    pub info: RexFileInfo,
    pub not_modified: Bool<false>,
    pub encoding: FileEncoding,
    pub bytes_read: usize,
    /// Byte offset of this page in the file.
    pub offset: u64,
    /// No pages remain.
    pub done: bool,
    /// Pass back to read the next page; `null` when done.
    pub cursor: Option<String>,
    pub content: String,
}

/// The cursor was released (`closeCursor: true`).
#[derive(Clone, Debug, Default, Serialize, JsonSchema)]
pub struct CursorClosed {
    pub closed: Bool<true>,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
#[serde(untagged)]
pub enum ReadFileResult {
    NotModified(FileNotModified),
    Page(FilePage),
    Content(FileContent),
    Closed(CursorClosed),
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
pub struct PasteFile {
    /// File basename.
    pub name: String,
    /// UTF-8 file content (mutually exclusive with base64).
    #[schemars(extend("x-nullable" = true))]
    pub text: Option<String>,
    /// Standard base64 file bytes (mutually exclusive with text).
    #[schemars(extend("x-nullable" = true))]
    pub base64: Option<String>,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct PasteFilesArgs {
    #[serde(flatten)]
    pub target: BlockTarget,
    /// At most 16 MiB of decoded input across the batch.
    #[schemars(length(min = 1, max = 64))]
    pub files: Vec<PasteFile>,
    #[serde(flatten)]
    pub options: CallOptions,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct PasteResult {
    pub pasted: usize,
    pub total_bytes: usize,
}

// ---------------------------------------------------------------------------------------------
// Passthrough inputs
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct SessionLabelArgs {
    /// Rex session: its ID (session:<uuid>), its label, or the end of its ID.
    pub session_id: Id,
    #[schemars(required)]
    pub label: Option<String>,
    #[serde(flatten)]
    pub options: CallOptions,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreateSessionArgs {
    pub label: Option<String>,
    /// How the first terminal starts, unless `initialWindows` is given.
    #[serde(flatten)]
    pub terminal: TerminalOptions,
    /// Rex wire windows to create, each with a layout. Defaults to one terminal window; pass
    /// `[]` for a session with no windows.
    pub initial_windows: Option<Vec<Value>>,
    #[serde(flatten)]
    pub options: CallOptions,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreateWindowArgs {
    /// Rex session: its ID (session:<uuid>), its label, or the end of its ID.
    pub session_id: Id,
    /// The window's label.
    pub label: Option<String>,
    /// The label under Rex's own name, accepted as before windows_create built its request.
    #[schemars(skip)]
    pub window_label: Option<String>,
    pub focus: Option<bool>,
    /// How the window's terminal starts, unless `layout` is given.
    #[serde(flatten)]
    pub terminal: TerminalOptions,
    /// Explicit Rex wire layout object. Defaults to one terminal.
    pub layout: Option<Map<String, Value>>,
    #[serde(flatten)]
    pub options: CallOptions,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct WindowArgs {
    /// Rex session: its ID (session:<uuid>), its label, or the end of its ID.
    pub session_id: Id,
    /// Rex window: its ID (window:<uuid>), its label, or its position, such as 2. Required, so a
    /// missing ID never closes whichever window happens to be active.
    pub window_id: Id,
    #[serde(flatten)]
    pub options: CallOptions,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct FocusWindowArgs {
    /// Rex session: its ID (session:<uuid>), its label, or the end of its ID.
    pub session_id: Id,
    /// Rex window: its ID (window:<uuid>), its label, or its position, such as 2.
    pub window_id: Id,
    #[serde(flatten)]
    pub options: CallOptions,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct WindowLabelArgs {
    /// Rex session: its ID (session:<uuid>), its label, or the end of its ID.
    pub session_id: Id,
    /// Rex window: its ID (window:<uuid>), its label, or its position, such as 2.
    pub window_id: Id,
    #[schemars(required)]
    pub label: Option<String>,
    #[serde(flatten)]
    pub options: CallOptions,
}

/// A block for a Rex method that also accepts other ways to name it (such as `windowId`):
/// `blockId` is advertised as required but Rex decides.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct LooseBlockArgs {
    /// Rex session: its ID (session:<uuid>), its label, or the end of its ID.
    pub session_id: Id,
    /// Rex block in the session: its ID (block:<uuid>), its label, or the end of its ID.
    #[schemars(required)]
    pub block_id: Option<String>,
    #[serde(flatten)]
    pub options: CallOptions,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ZoomArgs {
    /// Rex session: its ID (session:<uuid>), its label, or the end of its ID.
    pub session_id: Id,
    /// Rex block in the session: its ID (block:<uuid>), its label, or the end of its ID. Pass
    /// this or `windowId`.
    pub block_id: Option<String>,
    /// Instead of `blockId`: a window whose focused block to zoom, without making it active.
    pub window_id: Option<String>,
    /// true to zoom, false to restore the layout. Left out, it switches between the two.
    pub zoomed: Option<bool>,
    #[serde(flatten)]
    pub options: CallOptions,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ResizeArgs {
    /// Rex session: its ID (session:<uuid>), its label, or the end of its ID.
    pub session_id: Id,
    /// The kind of border: `horizontal` between left and right panes, `vertical` between top
    /// and bottom ones.
    pub direction: SplitDirection,
    /// A pane left of the border, or above it for `vertical`: its ID, label, or the end of its ID.
    pub before_block_id: Id,
    /// A pane right of the border, or below it for `vertical`: its ID, label, or the end of its ID.
    pub after_block_id: Id,
    /// The share of the split's space the `before` side gets, greater than 0 and less than 1.
    pub ratio: f64,
    #[serde(flatten)]
    pub options: CallOptions,
}

#[derive(Clone, Copy, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum SplitDirection {
    Horizontal,
    Vertical,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct BlockLabelArgs {
    /// Rex session: its ID (session:<uuid>), its label, or the end of its ID.
    pub session_id: Id,
    /// Rex block in the session: its ID (block:<uuid>), its label, or the end of its ID.
    pub block_id: Id,
    #[schemars(required)]
    pub label: Option<String>,
    #[serde(flatten)]
    pub options: CallOptions,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct SendEventArgs {
    #[serde(flatten)]
    pub target: BlockTarget,
    /// A Rex input event, such as a key press or paste.
    pub event: Map<String, Value>,
    #[serde(flatten)]
    pub options: CallOptions,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct WriteArgs {
    #[serde(flatten)]
    pub target: BlockTarget,
    /// Raw text or escape sequences.
    pub data: String,
    #[serde(flatten)]
    pub options: CallOptions,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ListDirArgs {
    #[serde(flatten)]
    pub target: BlockTarget,
    pub path: Option<String>,
    pub include_files: Option<bool>,
    #[serde(flatten)]
    pub options: CallOptions,
}

#[derive(Clone, Copy, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Placement {
    Right,
    Left,
    Above,
    Below,
}

impl Placement {
    /// Rex's `direction` and `side` for a split that puts the new block here.
    pub fn split(self) -> (&'static str, &'static str) {
        match self {
            Placement::Right => ("horizontal", "after"),
            Placement::Left => ("horizontal", "before"),
            Placement::Below => ("vertical", "after"),
            Placement::Above => ("vertical", "before"),
        }
    }
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct SplitBesideArgs {
    /// Rex session: its ID (session:<uuid>), its label, or the end of its ID.
    pub session_id: Id,
    /// Block (ID, label or end of its ID) or split ID to place beside; defaults to the focused block.
    pub anchor_id: Option<String>,
    /// Rex window: its ID (window:<uuid>), its label, or its position, such as 2. Without
    /// `anchorId`, the pane goes beside that window's focused block; an anchor already names
    /// its window, so this is left out then.
    pub window_id: Option<String>,
    /// Where the new pane goes beside the anchor. Defaults to right, as `rex split` does.
    pub placement: Option<Placement>,
    pub ratio: Option<f64>,
    pub focus: Option<bool>,
    /// How the new terminal starts, unless `layout` is given.
    #[serde(flatten)]
    pub terminal: TerminalOptions,
    pub label: Option<String>,
    /// Explicit Rex wire layout object.
    pub layout: Option<Map<String, Value>>,
    #[serde(flatten)]
    pub options: CallOptions,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct RunArgs {
    /// Rex session: its ID (session:<uuid>), its label, or the end of its ID.
    pub session_id: Id,
    /// A shell command line, run with `sh -c`, such as "cargo test 2>&1 | tail". Pass this or
    /// `command`.
    pub script: Option<String>,
    /// How the terminal starts. `keepOpen` leaves the pane open after the program exits;
    /// otherwise it is closed once its output has been read.
    #[serde(flatten)]
    pub terminal: TerminalOptions,
    /// Block to open the pane beside. Defaults to the caller's own pane (`here.blockId`) when
    /// it is in this session, and otherwise to the focused block.
    pub anchor_id: Option<String>,
    /// Where to put the pane beside the anchor. Defaults to below.
    pub placement: Option<Placement>,
    /// Open the pane in a new window instead of beside a block.
    pub new_window: Option<bool>,
    /// Fraction of the split the new pane's side gets, between 0 and 1.
    pub ratio: Option<f64>,
    /// Focus the new pane. Defaults to false, so the user's focus stays where it is.
    pub focus: Option<bool>,
    /// The pane's label.
    pub label: Option<String>,
    /// How long to wait for the program to exit, in milliseconds (default 60000, at most
    /// 600000). A program still running then keeps running in its pane: pass more for a build
    /// or a test run.
    pub timeout_ms: Option<Millis>,
    /// Most bytes of trailing output to return (default 16384).
    #[schemars(range(min = 1))]
    pub max_bytes: Option<usize>,
    #[serde(flatten)]
    pub options: CallOptions,
}

/// The outcome of `terminals_run`.
#[derive(Clone, Debug, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct RunResult {
    /// True when the program was still running at `timeoutMs`. It keeps running in `blockId`;
    /// wait on it with rex_terminals_waitForExit.
    pub timed_out: bool,
    /// The program's exit code, or -1 when a signal ended it. `null` when it timed out. A
    /// non-zero code is a normal result, not a tool error.
    pub exit_code: Option<i64>,
    /// The last lines the program printed, newest last.
    pub output: String,
    /// True when earlier output was left out to fit `maxBytes`.
    pub truncated: bool,
    /// The pane the program ran in.
    pub block_id: String,
    /// True when the pane was closed after its output was read.
    pub closed: bool,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct RestartArgs {
    /// Rex session: its ID (session:<uuid>), its label, or the end of its ID.
    pub session_id: Id,
    /// The terminal to restart: its ID (block:<uuid>), its label, or the end of its ID.
    pub block_id: Id,
    /// A shell command line, run with `sh -c`, such as "npm run dev". Pass this or `command`,
    /// or neither to rerun the pane's own: the command this server started it with, or else the
    /// running program's command line, read on its machine.
    pub script: Option<String>,
    /// How the new terminal starts. `cwd` defaults to the old program's working directory, or,
    /// once it has exited, the one this server last saw it in. `keepOpen` defaults to true, so
    /// a program that fails again leaves its output to read.
    #[serde(flatten)]
    pub terminal: TerminalOptions,
    /// The new pane's label. Defaults to the old pane's.
    pub label: Option<String>,
    #[serde(flatten)]
    pub options: CallOptions,
}

/// The outcome of `terminals_restart`.
#[derive(Clone, Debug, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct RestartResult {
    /// The new pane, in the old one's place.
    pub block_id: String,
    /// The command the new pane runs: the one passed, or the one the old pane was started with
    /// when this server started it, or else the one its program is running, read on its machine.
    pub command: Vec<String>,
    /// Where the command came from when none was passed: `started`, how this server started
    /// the pane, or `process`, the running program's command line, without the environment
    /// it was started with.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command_from: Option<&'static str>,
    /// The pane that was closed.
    pub previous_block_id: String,
    /// The new pane's label.
    pub label: Option<String>,
    /// The old program's exit code, when it had exited. `null` when it was still running and
    /// the restart stopped it.
    pub previous_exit_code: Option<i64>,
    /// When the old program had exited, the last lines it printed, newest last: they closed
    /// with its pane.
    pub previous_output: Option<String>,
}

/// Where a floating layer sits: `[x, y, w, h]` as fractions of its window's width and height.
pub type Bounds = [f64; 4];

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreateLayerArgs {
    /// Rex session: its ID (session:<uuid>), its label, or the end of its ID.
    pub session_id: Id,
    /// Rex window: its ID (window:<uuid>), its label, or its position, such as 2. Defaults to
    /// the active window.
    pub window_id: Option<String>,
    /// Where the layer sits: `[x, y, w, h]` as fractions of the window, such as
    /// `[0.6, 0.6, 0.38, 0.38]` for the bottom-right corner.
    pub bounds: Bounds,
    /// Focus the window and the layer's first block. Defaults to false.
    pub focus: Option<bool>,
    /// The terminal's label.
    pub label: Option<String>,
    /// How the layer's terminal starts, unless `layout` is given.
    #[serde(flatten)]
    pub terminal: TerminalOptions,
    /// Explicit Rex wire layout object. Defaults to one terminal.
    pub layout: Option<Map<String, Value>>,
    #[serde(flatten)]
    pub options: CallOptions,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct FloatBlockArgs {
    /// Rex session: its ID (session:<uuid>), its label, or the end of its ID.
    pub session_id: Id,
    /// Rex block in the session: its ID (block:<uuid>), its label, or the end of its ID.
    pub block_id: Id,
    /// Where the new layer sits: `[x, y, w, h]` as fractions of the window.
    pub bounds: Bounds,
    #[serde(flatten)]
    pub options: CallOptions,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct LayerArgs {
    /// Rex session: its ID (session:<uuid>), its label, or the end of its ID.
    pub session_id: Id,
    /// The floating layer's ID (layer:<uuid>), from rex_sessions_view.
    pub layer_id: Id,
    #[serde(flatten)]
    pub options: CallOptions,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ResizeLayerArgs {
    /// Rex session: its ID (session:<uuid>), its label, or the end of its ID.
    pub session_id: Id,
    /// The floating layer's ID (layer:<uuid>), from rex_sessions_view.
    pub layer_id: Id,
    /// The layer's new position and size: `[x, y, w, h]` as fractions of the window.
    pub bounds: Bounds,
    #[serde(flatten)]
    pub options: CallOptions,
}

#[derive(Clone, Copy, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum LayerState {
    Normal,
    Minimized,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct LayerStateArgs {
    /// Rex session: its ID (session:<uuid>), its label, or the end of its ID.
    pub session_id: Id,
    /// The floating layer's ID (layer:<uuid>), from rex_sessions_view.
    pub layer_id: Id,
    pub state: LayerState,
    /// Also raise the layer, focus its last focused block and activate its window.
    pub focus: Option<bool>,
    #[serde(flatten)]
    pub options: CallOptions,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct StackLayerArgs {
    /// Rex session: its ID (session:<uuid>), its label, or the end of its ID.
    pub session_id: Id,
    /// The floating layer's ID (layer:<uuid>), from rex_sessions_view.
    pub layer_id: Id,
    /// Another floating layer in the window to place it next to. Defaults to the very front
    /// (raise) or back (lower).
    pub relative_layer_id: Option<String>,
    #[serde(flatten)]
    pub options: CallOptions,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct MoveBlockArgs {
    /// Rex session: its ID (session:<uuid>), its label, or the end of its ID.
    pub session_id: Id,
    /// Rex block in the session: its ID (block:<uuid>), its label, or the end of its ID.
    pub block_id: Id,
    /// The block to place it beside, which must be in a window: its ID, label, or the end of its
    /// ID.
    pub anchor_block_id: Id,
    /// Where it goes beside the anchor. Defaults to right.
    pub placement: Option<Placement>,
    /// Fraction of the space the left or top block gets, between 0 and 1. Defaults to 0.5.
    pub ratio: Option<f64>,
    #[serde(flatten)]
    pub options: CallOptions,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct SwapBlocksArgs {
    /// Rex session: its ID (session:<uuid>), its label, or the end of its ID.
    pub session_id: Id,
    /// Rex block in the session: its ID (block:<uuid>), its label, or the end of its ID.
    pub block_id: Id,
    /// The other block: its ID, label, or the end of its ID.
    pub other_block_id: Id,
    #[serde(flatten)]
    pub options: CallOptions,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct MoveWindowArgs {
    /// Rex session: its ID (session:<uuid>), its label, or the end of its ID.
    pub session_id: Id,
    /// Rex window: its ID (window:<uuid>), its label, or its position, such as 2.
    pub window_id: Id,
    /// The window to place it just before. Defaults to the end.
    pub before_window_id: Option<String>,
    #[serde(flatten)]
    pub options: CallOptions,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct SendKeysArgs {
    #[serde(flatten)]
    pub target: BlockTarget,
    /// Keys to press in order, as `rex send-key` writes them: `enter`, `ctrl+c`, `shift+tab`,
    /// `alt+left`, `up`, `esc`, `f5`, `A`, `?`, or a physical key such as `[KeyQ]`. Modifiers
    /// are shift, ctrl, alt and super (cmd). Printable keys use a US layout; to type text, use
    /// rex_terminals_write. One key may be passed as a string.
    #[schemars(length(min = 1, max = 256))]
    #[serde(deserialize_with = "crate::schema::one_or_more")]
    pub keys: Vec<String>,
    #[serde(flatten)]
    pub options: CallOptions,
}

/// Result of rex_terminals_sendKeys.
#[derive(Clone, Debug, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct KeysSent {
    /// How many keys were pressed and released.
    pub sent: usize,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ResizeTerminalArgs {
    #[serde(flatten)]
    pub target: BlockTarget,
    /// Width in columns, 1 to 65535.
    #[schemars(range(min = 1, max = 65535))]
    pub columns: u32,
    /// Height in rows, 1 to 65535.
    #[schemars(range(min = 1, max = 65535))]
    pub rows: u32,
    #[serde(flatten)]
    pub options: CallOptions,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ClipboardReadArgs {
    #[serde(flatten)]
    pub target: BlockTarget,
    /// The copy to read, from a `clipboard_written` event or an earlier reply. Defaults to the
    /// newest.
    pub id: Option<u64>,
    /// Byte offset to read from, for text too large for one reply.
    pub offset: Option<u64>,
    /// Most bytes to return (Rex's default is 49152).
    pub max_bytes: Option<u64>,
    #[serde(flatten)]
    pub options: CallOptions,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct HostPutArgs {
    /// The host entry to add, or to store in place of the entry with the same `id`, shaped as
    /// rex_hosts_list returns them. (`host`, as on every tool, picks the Rex server to change.)
    pub entry: Map<String, Value>,
    #[serde(flatten)]
    pub options: CallOptions,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct HostRemoveArgs {
    /// The ID of the host to remove, from rex_hosts_list.
    pub id: String,
    #[serde(flatten)]
    pub options: CallOptions,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ResolveArgs {
    /// Labels, positions, or ID suffixes to resolve.
    pub queries: Vec<String>,
    /// What each query may name: any of "session", "window" and "block", which is the default,
    /// or "client" on its own to look up a connected Rex app.
    pub kinds: Option<Vec<String>>,
    #[serde(flatten)]
    pub options: CallOptions,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct SessionForBlockArgs {
    /// The block's full ID (block:<uuid>), such as the one REX_BLOCK holds.
    pub block_id: Id,
    #[serde(flatten)]
    pub options: CallOptions,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct SessionForBlockResult {
    /// `null` when the block is unknown or outside your grant.
    pub session_id: Option<String>,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct PerformArgs {
    pub client_id: Option<String>,
    pub action: String,
    pub args: Option<Map<String, Value>>,
    #[serde(flatten)]
    pub options: CallOptions,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct StopArgs {
    pub if_idle: Option<bool>,
    #[serde(flatten)]
    pub options: CallOptions,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ApiCallArgs {
    /// Exact Rex control API method name.
    pub method: Id,
    /// Raw snake_case JSON payload.
    pub payload: Option<Map<String, Value>>,
    #[serde(flatten)]
    pub options: CallOptions,
}

// ---------------------------------------------------------------------------------------------
// Approvals
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalWaitArgs {
    pub approval_id: Id,
    /// How long to wait for a decision (default 0: check once).
    pub timeout_ms: Option<Millis>,
    #[serde(flatten)]
    pub options: CallOptions,
}

/// The user's decision. Only `approved` runs the original call.
#[derive(Clone, Debug, Serialize, JsonSchema)]
#[serde(
    tag = "status",
    rename_all = "lowercase",
    rename_all_fields = "camelCase"
)]
pub enum ApprovalWaitResult {
    /// No decision yet; call again.
    Pending {
        approval_id: String,
    },
    Denied {
        approval_id: String,
    },
    Expired {
        approval_id: String,
    },
    /// The original call ran once: `result` holds its result, or `error`/`failure` its error.
    Approved {
        approval_id: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        result: Option<Value>,
        /// The original call's error text (`<code>: <message>`).
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<String>,
        /// The original call's tagged error object.
        #[serde(skip_serializing_if = "Option::is_none")]
        failure: Option<Value>,
    },
}

// ---------------------------------------------------------------------------------------------
// Tunnels
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum BodyEncoding {
    #[default]
    Utf8,
    Base64,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct FetchArgs {
    /// Session to hold the temporary tunnel block.
    pub session_id: Id,
    #[schemars(range(min = 1, max = 65535))]
    pub port: u16,
    /// Host to connect to from the Rex machine (default 127.0.0.1).
    pub target_host: Option<String>,
    /// HTTP method (default GET).
    pub method: Option<String>,
    /// Request target starting with / (default /).
    pub path: Option<String>,
    pub headers: Option<BTreeMap<String, String>>,
    pub body: Option<String>,
    pub body_encoding: Option<BodyEncoding>,
    /// Response body cap (default 1 MiB).
    #[schemars(range(min = 1, max = 8388608))]
    pub max_bytes: Option<u64>,
    /// Whole-request deadline (default 30000, max 120000).
    #[schemars(range(min = 1))]
    pub timeout_ms: Option<Millis>,
    #[serde(flatten)]
    pub options: CallOptions,
}

/// What a fetch got: a response, or a connection nothing accepted.
#[derive(Clone, Debug, Serialize, JsonSchema)]
#[serde(untagged)]
pub enum FetchOutcome {
    Response(FetchResult),
    /// Nothing is listening on the port: no server runs there, such as one just stopped.
    Refused(Refused),
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct Refused {
    pub refused: Bool<true>,
    /// Such as "nothing is listening on 127.0.0.1:3000".
    pub message: String,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct FetchResult {
    pub refused: Bool<false>,
    pub status: u16,
    pub status_text: Option<String>,
    /// Response headers; repeated headers are joined with ", ".
    pub headers: BTreeMap<String, String>,
    /// `base64` when the body is not valid UTF-8.
    pub encoding: BodyEncoding,
    pub body: String,
    pub bytes_read: usize,
    /// The body exceeded `maxBytes` and was cut off.
    pub truncated: bool,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ForwardArgs {
    /// Session to hold the tunnel block.
    pub session_id: Id,
    #[schemars(range(min = 1, max = 65535))]
    pub port: u16,
    /// Host to connect to from the Rex machine (default 127.0.0.1).
    pub target_host: Option<String>,
    /// Local loopback port (default 0: any free port).
    pub listen_port: Option<u16>,
    #[serde(flatten)]
    pub options: CallOptions,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ForwardSummary {
    pub forward_id: String,
    /// Local `127.0.0.1:<port>` address to connect to.
    pub address: String,
    /// `host:port` on the Rex machine.
    pub target: String,
    pub host: String,
    pub session_id: String,
    pub block_id: String,
    pub connections: u64,
    pub active: bool,
    /// Why the forward stopped, or `null` while active.
    pub stopped: Option<String>,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct ForwardList {
    pub forwards: Vec<ForwardSummary>,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct CloseForwardArgs {
    pub forward_id: Id,
    #[serde(flatten)]
    pub options: CallOptions,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ForwardClosed {
    pub closed: Bool<true>,
    pub forward_id: String,
}

// ---------------------------------------------------------------------------------------------
// Events and webhooks
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct WaitForEventArgs {
    /// Event name, event type, or envelope type to match.
    #[serde(rename = "type")]
    pub event_type: Option<String>,
    /// The `cursor` from an earlier result. The wait returns the first matching event after it,
    /// including events that arrived between the two calls. Without it, the wait is for the
    /// next event from now on. Pass it with the same filters.
    pub after: Option<String>,
    pub session_id: Option<String>,
    pub block_id: Option<String>,
    /// How long to wait, in milliseconds (at most 600000).
    pub timeout_ms: Millis,
    #[serde(flatten)]
    pub options: CallOptions,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct EventArrived {
    pub timed_out: Bool<false>,
    pub event: RexEventMessage,
    /// Pass as `after` to wait for the next matching event without missing any.
    pub cursor: String,
    /// True when events between `after` and this one may have been missed: the connection to
    /// Rex dropped, rex-mcp restarted, or the cursor is older than the events rex-mcp keeps.
    pub gap: bool,
}

/// No matching event arrived in time. Not an error: check `timedOut` first.
#[derive(Clone, Debug, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct EventTimedOut {
    pub timed_out: Bool<true>,
    /// Pass as `after` to keep waiting from the same place.
    pub cursor: String,
    /// True when events between `after` and `cursor` may have been missed, as for an event.
    pub gap: bool,
}

/// Either a matching event (`timedOut: false`) or `{ timedOut: true, cursor }`.
#[derive(Clone, Debug, Serialize, JsonSchema)]
#[serde(untagged)]
pub enum EventWait {
    Arrived(EventArrived),
    TimedOut(EventTimedOut),
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
pub struct SubscribeArgs {
    #[serde(flatten)]
    pub request: SubscribeRequest,
    #[serde(flatten)]
    pub options: CallOptions,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct WebhookList {
    pub webhooks: Vec<WebhookSummary>,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
pub struct UnsubscribeArgs {
    /// Webhook subscription ID (wh_...).
    pub id: Id,
    #[serde(flatten)]
    pub options: CallOptions,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct Unsubscribed {
    /// False when no such lease was active.
    pub unsubscribed: bool,
    pub id: String,
}

// ---------------------------------------------------------------------------------------------
// Agents: programs that report their status with OSC 7501
// ---------------------------------------------------------------------------------------------

/// An agent's state, as its program reports it; none if it reports nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum AgentStatus {
    Idle,
    Working,
    Done,
    Blocked,
    Error,
    None,
    Exited,
}

/// The command that resumes an agent's session, such as ["claude", "--resume", "<id>"], and
/// the directory it runs in, as its program reported them with OSC 7577.
#[derive(Clone, Debug, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct AgentResume {
    pub program: Option<String>,
    pub command: Vec<String>,
    pub cwd: Option<String>,
    /// Rex would run it without asking.
    pub trusted: bool,
}

/// A pane whose program reports its status, and that status. Built from the server's own
/// record of the agent (`agents::Agent::view`), which keeps each field with the states it
/// belongs to.
#[derive(Clone, Debug, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct AgentState {
    pub session_id: String,
    pub block_id: String,
    pub label: Option<String>,
    pub state: AgentStatus,
    /// The state before: `working` then `idle` usually means interrupted.
    pub previous_state: Option<AgentStatus>,
    /// With `blocked`: permission, question or auth.
    pub kind: Option<String>,
    /// A line from the program.
    pub msg: Option<String>,
    /// The program's name for itself.
    pub app: Option<String>,
    pub progress: Option<u64>,
    pub updated_at: Option<String>,
    pub exit_code: Option<i64>,
    /// Named actions for rex_agents_act.
    pub actions: Vec<String>,
    /// Its tasks.
    pub tasks: Vec<AgentTask>,
    /// How to resume its session. Needs rex:files.
    pub resume: Option<AgentResume>,
    pub resume_withheld: Option<String>,
}

/// A task an agent reports as a child record, such as a subagent.
#[derive(Clone, Debug, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct AgentTask {
    pub id: String,
    pub state: AgentStatus,
    pub title: Option<String>,
    pub msg: Option<String>,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct AgentsListArgs {
    /// Rex session: its ID (session:<uuid>), its label, or the end of its ID. Without it, every
    /// session the grant may read.
    pub session_id: Option<String>,
    /// Also list panes whose program reports no status (state `none`).
    pub include_all: Option<bool>,
    #[serde(flatten)]
    pub options: CallOptions,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct AgentList {
    pub agents: Vec<AgentState>,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct AgentsStartArgs {
    /// Rex session: its ID (session:<uuid>), its label, or the end of its ID.
    pub session_id: Id,
    /// The agent's program and how its terminal starts. `command` is required, such as
    /// ["claude", "--model", "sonnet"].
    #[serde(flatten)]
    pub terminal: TerminalOptions,
    /// The pane's label, which later calls can use instead of its ID.
    pub label: Option<String>,
    /// Open the agent beside this block instead of in a new window.
    pub anchor_id: Option<String>,
    /// Where to put the pane beside `anchorId`. Defaults to right.
    pub placement: Option<Placement>,
    /// Fraction of the split the new pane gets, between 0 and 1. Only with `anchorId`.
    pub ratio: Option<f64>,
    /// Focus the new pane. Defaults to false.
    pub focus: Option<bool>,
    /// How long to wait for the program's first status report, in milliseconds (default 30000,
    /// at most 600000). A program that reports nothing is still started: its state is `none`.
    pub timeout_ms: Option<Millis>,
    #[serde(flatten)]
    pub options: CallOptions,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct AgentStarted {
    /// The new pane's window, when it opened in a new window.
    pub window_id: Option<String>,
    pub agent: AgentState,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct AgentsWaitForArgs {
    /// Rex session: its ID (session:<uuid>), its label, or the end of its ID. Without it, every
    /// session on the host the grant may read.
    pub session_id: Option<String>,
    /// The agents to watch: block IDs, labels or ID ends, in `sessionId`. Defaults to every
    /// pane that reports a status, including ones that start reporting during the wait.
    pub block_ids: Option<Vec<String>>,
    /// The states to wait for, such as ["blocked", "done", "exited"].
    #[schemars(length(min = 1))]
    pub states: Vec<AgentStatus>,
    /// The `cursor` from an earlier result: wait only for agents whose state changed since it,
    /// including between the calls. Without it, agents already in one of `states` return at once.
    pub after: Option<String>,
    /// How long to wait, in milliseconds (at most 600000).
    pub timeout_ms: Millis,
    #[serde(flatten)]
    pub options: CallOptions,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct AgentWait {
    /// True when no watched agent reached one of `states` in time.
    pub timed_out: bool,
    /// Every watched agent in one of `states`: all of them that already were, or the one whose
    /// change arrived. Empty when it timed out.
    pub agents: Vec<AgentState>,
    /// Pass back as `after` to wait for the next change without missing any.
    pub cursor: String,
    /// True when some changes may have been missed. The result then comes from a fresh look
    /// at every watched agent.
    pub gap: bool,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct AgentsActArgs {
    #[serde(flatten)]
    pub target: BlockTarget,
    /// A named action from the agent's `actions`, such as approve or interrupt, instead of
    /// `keys`.
    pub action: Option<String>,
    /// Empty the input line before pasting.
    pub clear_input: Option<bool>,
    /// Text to paste, such as a prompt, sent as a real paste.
    pub paste: Option<String>,
    /// Press Enter after `paste`. Defaults to true.
    pub submit: Option<bool>,
    /// Keys to press after any paste, as rex_terminals_sendKeys takes them.
    pub keys: Option<Vec<String>>,
    /// Wait for one of these states before sending, such as ["idle", "done"] for a prompt.
    pub when: Option<Vec<AgentStatus>>,
    /// States that confirm the input took effect, such as ["working"]. Default: any change,
    /// within 15 s unless the agent was working. `[]` is for input that changes no state:
    /// the screen changing confirms it, within 3 s. A slash command such as /new is confirmed
    /// that way too, by either.
    pub expect: Option<Vec<AgentStatus>>,
    /// Quiet time before sending, in milliseconds (default 300; 0 sends at once).
    pub settle_ms: Option<Millis>,
    /// Then wait for the turn to end; stops early at blocked, error or exited.
    pub finish: Option<bool>,
    /// Total wait for `when`, the confirmation and `finish`, in milliseconds (at most 600000).
    pub timeout_ms: Millis,
    #[serde(flatten)]
    pub options: CallOptions,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct AgentActed {
    /// True when the input was sent. False when the agent never reached `when` in time, left
    /// it again, or quit before the input's turn came.
    pub sent: bool,
    /// True when the agent reached a state in `expect`, or changed state. False means the
    /// input may not have been taken: look at the screen before sending it again.
    pub confirmed: bool,
    /// With `finish`: true when it finished the turn, false when it stopped at blocked, error
    /// or exited, or ran out of time.
    pub finished: Option<bool>,
    /// The agent's state at the end.
    pub agent: AgentState,
    /// Pass as `after` to rex_agents_waitFor on this agent to continue without missing a change.
    pub cursor: String,
}

// ---------------------------------------------------------------------------------------------
// The catalog
// ---------------------------------------------------------------------------------------------

macro_rules! tools {
    ($(
        $ty:ident = $name:literal {
            $desc:expr,
            scope: $scope:ident,
            mutation: $mutation:literal,
            destructive: $destructive:literal,
            kind: $kind:expr,
            input: $input:ty,
            output: $output:ty,
            errors: [$($err:ident),* $(,)?],
            rex_api: $rex_api:literal,
            structured: $structured:literal $(,)?
        }
    )*) => {
        $(
            #[doc = concat!("`rex_", $name, "`")]
            pub struct $ty;

            impl $ty {
                pub const NAME: &'static str = $name;
            }

            impl RexTool for $ty {
                const NAME: &'static str = $name;
                const DESCRIPTION: &'static str = $desc;
                const SCOPE: Scope = Scope::$scope;
                const MUTATION: bool = $mutation;
                const DESTRUCTIVE: bool = $destructive;
                const KIND: OperationKind = $kind;
                const ERRORS: &'static [ErrorCode] = &[$(ErrorCode::$err),*];
                const REX_API: bool = $rex_api;
                const STRUCTURED: bool = $structured;
                type Input = $input;
                type Output = $output;
            }
        )*

        /// Every tool, in catalog order (search ranks ties by this order).
        pub(crate) fn catalog_specs() -> Vec<crate::catalog::OperationSpec> {
            vec![$(crate::catalog::OperationSpec::of::<$ty>()),*]
        }
    };
}

use OperationKind::{BlockMethod, Composed, ControlMethod};

tools! {
    // --- High-frequency working loop ---
    SessionsView = "sessions_view" {
        "Inspect one session's windows, layouts, and blocks with their IDs.",
        scope: RexRead, mutation: false, destructive: false,
        kind: ControlMethod("session.view"),
        input: SessionArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    BlocksSplitBeside = "blocks_splitBeside" {
        "Open a new terminal or block beside an anchor block: on its right, or at `placement` left, above or below. Returns the new blockIds, and blockId when it made one pane.",
        scope: RexLayout, mutation: true, destructive: true,
        kind: Composed,
        input: SplitBesideArgs, output: RexResponse,
        errors: [RexProgramNotFound], rex_api: true, structured: false,
    }
    TerminalsWriteLine = "terminals_writeLine" {
        "Record a mark before typing text + Return into a terminal. Returns { markId } for rex_terminals_waitForOutput({ since }).",
        scope: RexWrite, mutation: true, destructive: true,
        kind: Composed,
        input: WriteLineArgs, output: MarkResult,
        errors: [RexDataRejected, RexDataStreamFailed, RexBlockClosed], rex_api: true, structured: true,
    }
    TerminalsWaitForOutput = "terminals_waitForOutput" {
        "Zero-polling wait until a terminal line matches a substring or ReDoS-safe regex. Pass `since` (markId) to ignore prior scrollback and echoed commands. Resolves to { timedOut: false, match }, to { timedOut: false, exit: { exitCode } } when the program exits before any line matches, or to { timedOut: true }: check which before reading `match`. A pane you started on a program closes when it exits; waiting on it after that still resolves to its exit.",
        scope: RexRead, mutation: false, destructive: false,
        kind: Composed,
        input: WaitForOutputArgs, output: Wait<OutputOutcome>,
        errors: [RexTerminalExited, RexBlockClosed, RexUnknownMark, RexDataRejected, RexDataStreamFailed],
        rex_api: true, structured: true,
    }
    TerminalsRun = "terminals_run" {
        "Run a command in a new pane, wait for it to exit, and return its exit code and the end of its output: one call instead of split, writeLine, waitForExit and readTail. Pass `command` (argv) or `script` (a shell line). The pane opens beside your own without taking focus and is closed afterwards unless `keepOpen`; on timeout the program keeps running and `blockId` names its pane. Pagers print straight through (PAGER, GIT_PAGER and the like are `cat`) and the terminal is 200 columns wide, unless `env` or `size` says otherwise.",
        scope: RexWrite, mutation: true, destructive: true,
        kind: Composed,
        input: RunArgs, output: RunResult,
        errors: [RexBlockClosed, RexProgramNotFound], rex_api: true, structured: true,
    }
    TerminalsRestart = "terminals_restart" {
        "Restart a terminal's program, such as a dev server that crashed or needs a fresh start: opens a new terminal running `command` (argv) or `script` (a shell line) in the old one's place, with its label, zoom and focus, and closes the old one. A program still running is stopped first, so a server's replacement finds its port free. Leave the command out to rerun the pane's own: the one this server started it with, or else the running program's command line, read on its machine (Linux, and only for a program the pane was started on, not a shell); pass it otherwise, as Rex doesn't keep a pane's command. `cwd` defaults to the old program's working directory. When the old program had exited, the result has its exit code and last lines.",
        scope: RexSessionAdmin, mutation: true, destructive: true,
        kind: Composed,
        input: RestartArgs, output: RestartResult,
        errors: [RexProgramNotFound], rex_api: true, structured: true,
    }
    TerminalsMark = "terminals_mark" {
        "Mark the current end of a terminal's output and return { markId }.",
        scope: RexRead, mutation: false, destructive: false,
        kind: Composed,
        input: BlockArgs, output: MarkResult,
        errors: [], rex_api: true, structured: true,
    }
    TerminalsWaitForQuiet = "terminals_waitForQuiet" {
        "Wait until a terminal prints nothing for quietForMs (or exits), ideal for TUIs and interactive prompts settling. Resolves to { timedOut: false, quiet: true } or { timedOut: true }.",
        scope: RexRead, mutation: false, destructive: false,
        kind: Composed,
        input: WaitForQuietArgs, output: Wait<Quiet>,
        errors: [RexDataRejected, RexDataStreamFailed], rex_api: true, structured: true,
    }
    TerminalsWaitForExit = "terminals_waitForExit" {
        "Wait for a terminal's program to exit. Resolves to { timedOut: false, exit: { exitCode } } (any exit code, including non-zero) or { timedOut: true }. Fails with RexConnectionLost if the connection to Rex drops and RexBlockClosed if the pane closes first, except a pane you started on a program, which closes when it exits: that resolves to its exit, even after it has closed.",
        scope: RexRead, mutation: false, destructive: false,
        kind: Composed,
        input: WaitForExitArgs, output: Wait<Exited>,
        errors: [RexBlockClosed], rex_api: true, structured: true,
    }
    TerminalsReadTail = "terminals_readTail" {
        "Read a terminal's trailing lines without fetching full scrollback; `trim` drops a TUI's blank padding and empty input box.",
        scope: RexRead, mutation: false, destructive: false,
        kind: Composed,
        input: ReadTailArgs, output: ReadTailResult,
        errors: [], rex_api: true, structured: false,
    }
    TerminalsRead = "terminals_read" {
        "Read a terminal's full screen and scrollback (text, html, or vt), automatically paging via blob_read. Returns a string.",
        scope: RexRead, mutation: false, destructive: false,
        kind: Composed,
        input: ReadArgs, output: String,
        errors: [RexTransferTooLarge], rex_api: true, structured: false,
    }
    // --- Sessions ---
    SessionsList = "sessions_list" {
        "List sessions on the target Rex server with IDs and labels.",
        scope: RexRead, mutation: false, destructive: false,
        kind: ControlMethod("session.list"),
        input: NoArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    SessionsCreate = "sessions_create" {
        "Create a new Rex session (workspace) with one terminal window, or with the windows `initialWindows` lists (`[]` for none).",
        scope: RexSessionAdmin, mutation: true, destructive: true,
        kind: Composed,
        input: CreateSessionArgs, output: RexResponse,
        errors: [RexProgramNotFound], rex_api: true, structured: false,
    }
    SessionsDestroy = "sessions_destroy" {
        "Destroy a session and close every block in it.",
        scope: RexSessionAdmin, mutation: true, destructive: true,
        kind: ControlMethod("session.destroy"),
        input: SessionArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    SessionsSetLabel = "sessions_setLabel" {
        "Rename a session's label.",
        scope: RexLayout, mutation: true, destructive: false,
        kind: ControlMethod("session.set_label"),
        input: SessionLabelArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    SessionsListBlocks = "sessions_listBlocks" {
        "List every block (pane) in a session, including detached blocks, which have no `window_id`. With `details`, each terminal also says its working directory, its foreground program and whether that has exited: check them before reusing a pane.",
        scope: RexRead, mutation: false, destructive: false,
        kind: ControlMethod("session.list_blocks"),
        input: ListBlocksArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    // --- Floating layers ---
    LayersCreate = "layers_create" {
        "Open a floating pane (layer) over a window, with one terminal unless `layout` says otherwise. `bounds` is [x, y, w, h] as fractions of the window.",
        scope: RexLayout, mutation: true, destructive: true,
        kind: Composed,
        input: CreateLayerArgs, output: RexResponse,
        errors: [RexProgramNotFound], rex_api: true, structured: false,
    }
    LayersFloat = "layers_float" {
        "Move a block out of its window's layout into a new floating layer at `bounds`.",
        scope: RexLayout, mutation: true, destructive: false,
        kind: ControlMethod("session.float_block"),
        input: FloatBlockArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    LayersResize = "layers_resize" {
        "Move or resize a floating layer to `bounds`.",
        scope: RexLayout, mutation: true, destructive: false,
        kind: ControlMethod("session.resize_layer"),
        input: ResizeLayerArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    LayersSetState = "layers_setState" {
        "Minimize a floating layer or return it to normal, optionally raising and focusing it.",
        scope: RexLayout, mutation: true, destructive: false,
        kind: ControlMethod("session.set_layer_state"),
        input: LayerStateArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    LayersRaise = "layers_raise" {
        "Move a floating layer to the front, or just above another floating layer.",
        scope: RexLayout, mutation: true, destructive: false,
        kind: ControlMethod("session.raise_layer"),
        input: StackLayerArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    LayersLower = "layers_lower" {
        "Move a floating layer to the back, or just below another floating layer.",
        scope: RexLayout, mutation: true, destructive: false,
        kind: ControlMethod("session.lower_layer"),
        input: StackLayerArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    LayersClose = "layers_close" {
        "Close a floating layer and every block in it.",
        scope: RexSessionAdmin, mutation: true, destructive: true,
        kind: ControlMethod("session.close_layer"),
        input: LayerArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    // --- Moving blocks and windows ---
    BlocksMove = "blocks_move" {
        "Move a block, or place a detached one, beside another block at placement right, left, above or below.",
        scope: RexLayout, mutation: true, destructive: false,
        kind: Composed,
        input: MoveBlockArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    BlocksSwap = "blocks_swap" {
        "Swap the places of two blocks.",
        scope: RexLayout, mutation: true, destructive: false,
        kind: ControlMethod("session.swap_blocks"),
        input: SwapBlocksArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    BlocksDetach = "blocks_detach" {
        "Take a block out of its window without closing it; it keeps running. Place it again with rex_blocks_move.",
        scope: RexLayout, mutation: true, destructive: false,
        kind: ControlMethod("session.detach_block"),
        input: BlockArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    WindowsMove = "windows_move" {
        "Move a window (tab) to another place in the session's window order.",
        scope: RexLayout, mutation: true, destructive: false,
        kind: ControlMethod("session.move_window"),
        input: MoveWindowArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    // --- Windows ---
    WindowsCreate = "windows_create" {
        "Create a new window (tab) inside a session, with one terminal unless `layout` says otherwise.",
        scope: RexLayout, mutation: true, destructive: true,
        kind: Composed,
        input: CreateWindowArgs, output: RexResponse,
        errors: [RexProgramNotFound], rex_api: true, structured: false,
    }
    WindowsClose = "windows_close" {
        "Close a window and every block in it.",
        scope: RexSessionAdmin, mutation: true, destructive: true,
        kind: ControlMethod("session.close_window"),
        input: WindowArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    WindowsFocus = "windows_focus" {
        "Make a window active in a session.",
        scope: RexLayout, mutation: true, destructive: false,
        kind: ControlMethod("session.focus_window"),
        input: FocusWindowArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    WindowsSetLabel = "windows_setLabel" {
        "Set a window's label.",
        scope: RexLayout, mutation: true, destructive: false,
        kind: ControlMethod("session.set_window_label"),
        input: WindowLabelArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    // --- Blocks & Layers ---
    BlocksClose = "blocks_close" {
        "Close a block (pane) and end its program. A pane you started on a program closes itself when the program exits; closing it after that returns { already_closed: true }.",
        scope: RexSessionAdmin, mutation: true, destructive: true,
        kind: ControlMethod("block.close"),
        input: LooseBlockArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    BlocksFocus = "blocks_focus" {
        "Focus a block and activate its window.",
        scope: RexLayout, mutation: true, destructive: false,
        kind: ControlMethod("session.focus_block"),
        input: BlockArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    BlocksZoom = "blocks_zoom" {
        "Zoom or unzoom a block to fill its window.",
        scope: RexLayout, mutation: true, destructive: false,
        kind: ControlMethod("session.zoom_block"),
        input: ZoomArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    BlocksResize = "blocks_resize" {
        "Move the border between two panes in a window: `ratio` is the share the pane before the border (left, or above for `vertical`) gets.",
        scope: RexLayout, mutation: true, destructive: false,
        kind: ControlMethod("session.resize_pane"),
        input: ResizeArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    BlocksSetLabel = "blocks_setLabel" {
        "Set a block's display label.",
        scope: RexLayout, mutation: true, destructive: false,
        kind: ControlMethod("session.set_block_label"),
        input: BlockLabelArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    BlocksDescribe = "blocks_describe" {
        "Describe a block's details, methods, events, and actions.",
        scope: RexRead, mutation: false, destructive: false,
        kind: ControlMethod("session.describe_block"),
        input: BlockArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    BlocksSendEvent = "blocks_sendEvent" {
        "Send a low-level input event (key press, paste) to a block.",
        scope: RexWrite, mutation: true, destructive: true,
        kind: ControlMethod("block.event"),
        input: SendEventArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    // --- Terminals (direct block methods) ---
    TerminalsWrite = "terminals_write" {
        "Type raw text or escape sequences (e.g. \\r, \\u0003 for Ctrl-C) into a terminal.",
        scope: RexWrite, mutation: true, destructive: true,
        kind: BlockMethod("write"),
        input: WriteArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    TerminalsProcess = "terminals_process" {
        "Inspect processes running in a terminal (shell, foreground job, and last exit).",
        scope: RexRead, mutation: false, destructive: false,
        kind: BlockMethod("process"),
        input: BlockArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    TerminalsPwd = "terminals_pwd" {
        "Get the terminal's last reported working directory.",
        scope: RexRead, mutation: false, destructive: false,
        kind: BlockMethod("pwd"),
        input: BlockArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    TerminalsTitle = "terminals_title" {
        "Get the terminal's current title and the process that set it.",
        scope: RexRead, mutation: false, destructive: false,
        kind: BlockMethod("title"),
        input: BlockArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    TerminalsPorts = "terminals_ports" {
        "List TCP ports programs in this terminal are listening on.",
        scope: RexRead, mutation: false, destructive: false,
        kind: BlockMethod("ports"),
        input: BlockArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    TerminalsProgramStatus = "terminals_programStatus" {
        "Read OSC 7501 program status (working, blocked, idle, finished, failed).",
        scope: RexRead, mutation: false, destructive: false,
        kind: BlockMethod("program_status"),
        input: BlockArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    TerminalsModes = "terminals_modes" {
        "Inspect active terminal modes such as alternate screen.",
        scope: RexRead, mutation: false, destructive: false,
        kind: BlockMethod("modes"),
        input: BlockArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    TerminalsInputMode = "terminals_inputMode" {
        "Inspect terminal input modes (e.g. whether echo is disabled for a password prompt).",
        scope: RexRead, mutation: false, destructive: false,
        kind: BlockMethod("input_mode"),
        input: BlockArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    TerminalsListDir = "terminals_listDir" {
        "List subdirectories (and optionally files) relative to a terminal's working directory.",
        scope: RexFiles, mutation: false, destructive: false,
        kind: BlockMethod("list_dir"),
        input: ListDirArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    TerminalsReadFile = "terminals_readFile" {
        "Download a regular file from a terminal's machine via rex.data.bytes.v1 (supports relative paths, ~, ifNoneMatch, maxBytes, utf8/base64).",
        scope: RexFiles, mutation: false, destructive: false,
        kind: Composed,
        input: ReadFileArgs, output: ReadFileResult,
        errors: [RexBusy, RexTransferTooLarge, RexTransferIncomplete, RexTransferStalled, RexDataRejected, RexDataStreamFailed],
        rex_api: true, structured: false,
    }
    TerminalsPasteFiles = "terminals_pasteFiles" {
        "Upload one or more files via rex.data.bytes.v1 so Rex stores them and types their shell-escaped paths into the terminal.",
        scope: RexWrite, mutation: true, destructive: true,
        kind: Composed,
        input: PasteFilesArgs, output: PasteResult,
        errors: [RexBusy, RexTransferTooLarge, RexTransferIncomplete, RexTransferStalled, RexDataRejected, RexDataStreamFailed],
        rex_api: true, structured: true,
    }
    TerminalsSendKeys = "terminals_sendKeys" {
        "Press keys in a terminal, such as [\"ctrl+c\"], [\"up\", \"enter\"] or [\"esc\", \":\", \"w\", \"q\", \"enter\"], the way `rex send-key` does: for TUIs, prompts and interrupting programs. Use rex_terminals_write to type text.",
        scope: RexWrite, mutation: true, destructive: true,
        kind: Composed,
        input: SendKeysArgs, output: KeysSent,
        errors: [], rex_api: true, structured: true,
    }
    TerminalsSize = "terminals_size" {
        "Get a terminal's size in columns and rows, its owner, and the size each client asked for.",
        scope: RexRead, mutation: false, destructive: false,
        kind: BlockMethod("size"),
        input: BlockArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    TerminalsResize = "terminals_resize" {
        "Ask for a terminal size in columns and rows. It applies at once if no client owns the block, and otherwise when this connection owns it.",
        scope: RexLayout, mutation: true, destructive: false,
        kind: BlockMethod("resize"),
        input: ResizeTerminalArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    TerminalsClipboardRead = "terminals_clipboardRead" {
        "Read text a program in the terminal copied to the clipboard (OSC 52). Rex keeps each copy for about a minute. Needs rex:files, since copies can hold secrets.",
        scope: RexFiles, mutation: false, destructive: false,
        kind: BlockMethod("clipboard_read"),
        input: ClipboardReadArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    TerminalsClear = "terminals_clear" {
        "Clear a terminal's screen and scrollback.",
        scope: RexSessionAdmin, mutation: true, destructive: true,
        kind: BlockMethod("clear"),
        input: BlockArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    TerminalsReset = "terminals_reset" {
        "Reset a terminal to its initial state while keeping its program running.",
        scope: RexSessionAdmin, mutation: true, destructive: true,
        kind: BlockMethod("reset"),
        input: BlockArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    TerminalsFollow = "terminals_follow" {
        "Stream a terminal's output incrementally. Without cursor, returns the newest lines and a cursor. With cursor, returns only complete lines printed since it, waiting up to timeoutMs for at least one. `partial` is the terminal's last line while its program runs: a prompt or progress bar, or a finished line nothing has followed yet (it moves into `lines` once more output arrives or the program exits). alignment `unaligned` means the terminal was cleared, or more was printed than the read window holds so earlier lines were missed: treat it as a reset. Loop on the returned cursor to tail a build or server log.",
        scope: RexRead, mutation: false, destructive: false,
        kind: Composed,
        input: FollowArgs, output: RexFollowResult,
        errors: [RexBlockClosed, RexDataRejected, RexDataStreamFailed], rex_api: true, structured: false,
    }
    ApprovalsWait = "approvals_wait" {
        "After a call fails with `ApprovalRequired: {approvalId, ...}`, wait up to timeoutMs for the user to decide on the rex-mcp host. If approved, runs the original call exactly once and returns { status: \"approved\", result | error }; otherwise { status: \"pending\" | \"denied\" | \"expired\" }. Never repeat the original call yourself.",
        scope: RexRead, mutation: false, destructive: false,
        kind: Composed,
        input: ApprovalWaitArgs, output: ApprovalWaitResult,
        errors: [RexNotSupported], rex_api: false, structured: false,
    }
    // --- Tunnels ---
    TunnelsFetch = "tunnels_fetch" {
        "Send one HTTP/1.1 request to a port on the Rex host's machine through a temporary Rex tunnel, e.g. to check a dev server started in a terminal (`port` 3000, `path` \"/health\"). targetHost defaults to 127.0.0.1 on that machine. Redirects are not followed. Returns { refused: false, status, headers, body } (utf8, or base64 when binary) up to maxBytes, or { refused: true, message } when nothing is listening on the port, as after stopping a server: check `refused` before reading `status`.",
        scope: RexWrite, mutation: true, destructive: false,
        kind: Composed,
        input: FetchArgs, output: FetchOutcome,
        errors: [RexTunnelFailed, RexDataRejected, RexDataStreamFailed], rex_api: true, structured: false,
    }
    TunnelsForward = "tunnels_forward" {
        "Forward a loopback port on the MCP server's machine to targetHost:port on the Rex host's machine (like ssh -L), so local tools and browsers can reach a remote dev server. Listens on 127.0.0.1 only; listenPort 0 picks a free port. Requires an unrestricted grant. Close with tunnels_close.",
        scope: RexWrite, mutation: true, destructive: false,
        kind: Composed,
        input: ForwardArgs, output: ForwardSummary,
        errors: [RexBusy, RexForwardFailed], rex_api: true, structured: true,
    }
    TunnelsList = "tunnels_list" {
        "List this grant's port forwards with their local address, target, connection count, and whether they stopped (and why).",
        scope: RexRead, mutation: false, destructive: false,
        kind: Composed,
        input: NoArgs, output: ForwardList,
        errors: [], rex_api: false, structured: true,
    }
    TunnelsClose = "tunnels_close" {
        "Stop one of this grant's port forwards and close its tunnel block.",
        scope: RexWrite, mutation: true, destructive: true,
        kind: Composed,
        input: CloseForwardArgs, output: ForwardClosed,
        errors: [], rex_api: false, structured: true,
    }
    // --- Events, Webhooks, Targets, Hosts, Clients, Server, Creators ---
    TerminalsResumeRecords = "terminals_resumeRecords" {
        "List the commands that programs in a terminal reported with OSC 7577 for resuming them, such as `claude --resume <session id>` with its directory. The record a restart would use is marked chosen. A command can hold a secret, so this needs rex:files.",
        scope: RexFiles, mutation: false, destructive: false,
        kind: BlockMethod("program_resume_records"),
        input: BlockArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    AgentsList = "agents_list" {
        "List agents: panes whose program reports its status with OSC 7501, such as Claude Code, with each one's state (idle, working, done, blocked, error), what it waits for, its message, and how to resume its session. One session, or every session the grant may read.",
        scope: RexRead, mutation: false, destructive: false,
        kind: Composed,
        input: AgentsListArgs, output: AgentList,
        errors: [], rex_api: true, structured: true,
    }
    AgentsStart = "agents_start" {
        "Start an agent's program, such as [\"claude\"], in a new pane (a new window unless `anchorId`), and wait for its first status report. Returns its state; a prompt it shows at startup, such as a folder trust question, comes back as `blocked` with its message.",
        scope: RexWrite, mutation: true, destructive: true,
        kind: Composed,
        input: AgentsStartArgs, output: AgentStarted,
        errors: [RexBlockClosed, RexProgramNotFound], rex_api: true, structured: true,
    }
    AgentsWaitFor = "agents_waitFor" {
        "Wait until any agent of a session (or of every session) is in one of `states`, such as [\"blocked\", \"done\", \"exited\"]. Returns every watched agent already there, or the first to get there, and a `cursor`: pass it back as `after` to get only agents that changed since, without missing any.",
        scope: RexRead, mutation: false, destructive: false,
        kind: Composed,
        input: AgentsWaitForArgs, output: AgentWait,
        errors: [], rex_api: true, structured: true,
    }
    AgentsAct = "agents_act" {
        "Send an agent input and confirm it took effect: wait for a state (`when`), paste text and press Enter, or do a named `action` or press `keys`; then wait for a state change (`expect`), and with `finish` for the turn to end.",
        scope: RexWrite, mutation: true, destructive: true,
        kind: Composed,
        input: AgentsActArgs, output: AgentActed,
        errors: [RexBlockClosed], rex_api: true, structured: true,
    }
    EventsWaitFor = "events_waitFor" {
        "Wait for a Rex event matching optional type, sessionId, and blockId filters. Resolves to { timedOut: false, event, cursor, gap } or { timedOut: true, cursor, gap }. Pass `cursor` back as `after` to get the next matching event without missing any that arrived between calls; `gap: true` means some may have been missed.",
        scope: RexRead, mutation: false, destructive: false,
        kind: Composed,
        input: WaitForEventArgs, output: EventWait,
        errors: [], rex_api: true, structured: true,
    }
    WebhooksSubscribe = "webhooks_subscribe" {
        "Subscribe an HTTPS webhook lease (HMAC-SHA256 signed via X-Rex-Signature-256) to receive Rex events like child_exited or program_status_changed without polling.",
        scope: RexRead, mutation: false, destructive: false,
        kind: Composed,
        input: SubscribeArgs, output: SubscribeResponse,
        errors: [RexRefused], rex_api: true, structured: true,
    }
    WebhooksList = "webhooks_list" {
        "List your active Rex event webhook leases (never returns signing secrets).",
        scope: RexRead, mutation: false, destructive: false,
        kind: Composed,
        input: NoArgs, output: WebhookList,
        errors: [], rex_api: false, structured: true,
    }
    WebhooksUnsubscribe = "webhooks_unsubscribe" {
        "Cancel and remove one of your active Rex event webhook leases by id.",
        scope: RexRead, mutation: false, destructive: true,
        kind: Composed,
        input: UnsubscribeArgs, output: Unsubscribed,
        errors: [RexNotFound], rex_api: false, structured: true,
    }
    TargetsResolve = "targets_resolve" {
        "Resolve labels, positions, or short IDs into full Rex IDs.",
        scope: RexRead, mutation: false, destructive: false,
        kind: ControlMethod("target.resolve"),
        input: ResolveArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    TargetsSessionForBlock = "targets_sessionForBlock" {
        "Find the session that holds a block. Use it when only REX_BLOCK is set: Rex 0.1.0-preview.23 and later no longer set REX_SESSION.",
        scope: RexRead, mutation: false, destructive: false,
        kind: Composed,
        input: SessionForBlockArgs, output: SessionForBlockResult,
        errors: [], rex_api: true, structured: true,
    }
    HostsList = "hosts_list" {
        "List saved Rex hosts (other Rex servers reachable by label).",
        scope: RexRead, mutation: false, destructive: false,
        kind: ControlMethod("hosts.list"),
        input: NoArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    HostsPut = "hosts_put" {
        "Add an entry to the Rex server's host list, or replace the one with the same id. Pass the entry as `entry`.",
        scope: RexServerAdmin, mutation: true, destructive: true,
        kind: Composed,
        input: HostPutArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    HostsRemove = "hosts_remove" {
        "Remove a host from the Rex server's host list.",
        scope: RexServerAdmin, mutation: true, destructive: true,
        kind: ControlMethod("hosts.remove"),
        input: HostRemoveArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    ClientsList = "clients_list" {
        "List clients (Rex apps, CLIs, agents) connected to the server.",
        scope: RexRead, mutation: false, destructive: false,
        kind: ControlMethod("client.list"),
        input: NoArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    ClientsPerform = "clients_perform" {
        "Ask another connected Rex client (e.g. Rex.app) to perform an action.",
        scope: RexClient, mutation: true, destructive: true,
        kind: ControlMethod("client.perform"),
        input: PerformArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    CreatorsList = "creators_list" {
        "List every block creator and flavor the connected Rex server supports.",
        scope: RexRead, mutation: false, destructive: false,
        kind: ControlMethod("block_creator.list"),
        input: NoArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    ServerStatus = "server_status" {
        "Get Rex server identity, session count, config, and Tailscale status.",
        scope: RexRead, mutation: false, destructive: false,
        kind: ControlMethod("server.status"),
        input: NoArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    ServerVersion = "server_version" {
        "Get the connected Rex server's version and build metadata.",
        scope: RexRead, mutation: false, destructive: false,
        kind: ControlMethod("server.version"),
        input: NoArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    ServerWhoami = "server_whoami" {
        "Inspect how Rex identifies this connection and account.",
        scope: RexRead, mutation: false, destructive: false,
        kind: ControlMethod("server.whoami"),
        input: NoArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    ServerHelp = "server_help" {
        "Fetch the Rex server's live self-documenting API schema catalog (help.all).",
        scope: RexRead, mutation: false, destructive: false,
        kind: ControlMethod("help.all"),
        input: NoArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    ServerReloadConfig = "server_reloadConfig" {
        "Reload the Rex server's configuration file.",
        scope: RexServerAdmin, mutation: true, destructive: false,
        kind: ControlMethod("server.config_reload"),
        input: NoArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    ServerStop = "server_stop" {
        "Shut the Rex server down (with ifIdle, only when unused).",
        scope: RexServerAdmin, mutation: true, destructive: true,
        kind: ControlMethod("server.stop"),
        input: StopArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
    ApiCall = "api_call" {
        "Forward-compatible escape hatch: call any Rex server API method from server_help by exact method name.",
        scope: RexServerAdmin, mutation: true, destructive: true,
        kind: Composed,
        input: ApiCallArgs, output: RexResponse,
        errors: [], rex_api: true, structured: false,
    }
}

// ---------------------------------------------------------------------------------------------
// The three Code Mode meta tools
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchArgs {
    /// Keywords matching tool names or descriptions.
    pub query: Option<String>,
    /// Namespace such as terminals, blocks, sessions, windows, server, hosts.
    pub namespace: Option<String>,
    /// Max results (default 8).
    #[schemars(range(min = 1))]
    pub limit: Option<usize>,
}

#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DescribeArgs {
    /// Tool names, with or without the `rex_` prefix.
    #[serde(
        default,
        alias = "tools",
        alias = "paths",
        deserialize_with = "crate::schema::names"
    )]
    pub names: Option<Vec<String>>,
    /// One tool name.
    pub name: Option<String>,
    /// Keywords, which `rex_search` takes: accepted here so a search sent to the wrong tool
    /// still describes what it finds.
    #[schemars(skip)]
    pub query: Option<String>,
    /// A namespace, as for `query`.
    #[schemars(skip)]
    pub namespace: Option<String>,
    /// A script, which `rex_execute` runs: read only to say so.
    #[schemars(skip)]
    pub code: Option<Value>,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ExecuteArgs {
    /// Async JS/TS function body; use top-level await and return.
    #[serde(alias = "script")]
    pub code: String,
    /// Wall-clock deadline in ms (default 120000).
    #[schemars(range(min = 100, max = 600000))]
    pub timeout_ms: Option<Millis>,
}

/// What a `rex_execute` script returned.
#[derive(Clone, Debug, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ExecuteResult {
    /// The script's return value.
    pub value: Value,
    /// `console.*` output, one entry per call.
    pub console: Vec<String>,
    pub wall_time_ms: u64,
    pub tool_calls: usize,
}

/// Codes `rex_execute` itself fails with. Tool failures inside a script are thrown to the
/// script as `RexToolError`s and only surface here if uncaught (as `ScriptError`).
pub const EXECUTE_ERRORS: &[ErrorCode] = &[
    ErrorCode::RexInvalidInput,
    ErrorCode::SyntaxError,
    ErrorCode::ScriptError,
    ErrorCode::OutOfMemory,
    ErrorCode::OutOfFuel,
    ErrorCode::Timeout,
    ErrorCode::EngineError,
    ErrorCode::RexTransferTooLarge,
];

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_program_started_without_a_shell_is_not_a_login_one() {
        let direct = TerminalOptions {
            command: Some(vec!["uname".into(), "-sr".into()]),
            shell: Some("none".into()),
            ..Default::default()
        };
        assert_eq!(direct.to_rex_options()["login"], json!(false));
        let asked = TerminalOptions {
            login: Some(true),
            ..direct.clone()
        };
        assert_eq!(asked.to_rex_options()["login"], json!(true));
        let shelled = TerminalOptions {
            shell: None,
            ..direct
        };
        assert!(!shelled.to_rex_options().contains_key("login"));
    }

    #[test]
    fn snake_case_arguments_alias_camel_case() {
        let args = json!({ "session_id": "s", "block_id": "B", "timeout_ms": 5, "blockId": "B" });
        let parsed = parse_input::<TerminalsWaitForExit>(args.as_object().unwrap()).unwrap();
        assert_eq!(parsed.target.session_id.as_str(), "s");
        assert_eq!(parsed.target.block_id.as_str(), "B");
        assert_eq!(parsed.timeout_ms, Millis(5));
        assert_eq!(snake_to_camel("request_timeout_ms"), "requestTimeoutMs");
    }

    #[test]
    fn a_terminals_env_says_null_removes_a_variable() {
        let schema = crate::schema::input_schema::<RunArgs>();
        let value = &schema["properties"]["env"]["additionalProperties"];
        assert_eq!(value["type"], json!(["string", "null"]), "{value}");
    }

    #[test]
    fn wait_for_output_takes_a_plain_string_under_match_or_pattern() {
        let substring = |s: &str| rex_client::OutputPattern::Substring {
            value: s.to_owned(),
        };
        for key in ["match", "pattern"] {
            let args = json!({ "sessionId": "s", "blockId": "b", key: "ready", "timeoutMs": 1 });
            let parsed = parse_input::<TerminalsWaitForOutput>(args.as_object().unwrap()).unwrap();
            assert_eq!(parsed.pattern.0, substring("ready"), "{key}");
        }
        let both = json!({ "sessionId": "s", "blockId": "b", "match": "a", "pattern": "b", "timeoutMs": 1 });
        let err = parse_input::<TerminalsWaitForOutput>(both.as_object().unwrap()).unwrap_err();
        assert!(
            err.message.contains("duplicate field `match`"),
            "{}",
            err.message
        );
    }

    #[test]
    fn only_the_canonical_snake_spelling_aliases_a_field() {
        // The dispatcher authorizes `sessionId`, else `session_id`; no other key may override it.
        for smuggled in ["session_id_", "_session_id", "session__id", "_sessionId"] {
            let args = json!({
                "session_id": "session:allowed", smuggled: "session:victim",
                "blockId": "b", "timeoutMs": 1,
            });
            let parsed = parse_input::<TerminalsWaitForExit>(args.as_object().unwrap()).unwrap();
            assert_eq!(
                parsed.target.session_id.as_str(),
                "session:allowed",
                "{smuggled}"
            );
        }
        let both = json!({ "sessionId": "a", "session_id": "b", "blockId": "b", "timeoutMs": 1 });
        let err = parse_input::<TerminalsWaitForExit>(both.as_object().unwrap()).unwrap_err();
        assert_eq!(err.code, ErrorCode::RexInvalidInput);
        let same = json!({ "sessionId": "a", "session_id": "a", "blockId": "b", "timeoutMs": 1 });
        parse_input::<TerminalsWaitForExit>(same.as_object().unwrap()).unwrap();
    }

    #[test]
    fn type_errors_name_the_field() {
        let err = parse_input::<TerminalsReadFile>(
            json!({ "sessionId": "s", "blockId": "b", "path": "p", "chunkBytes": "big" })
                .as_object()
                .unwrap(),
        )
        .unwrap_err();
        assert!(err.message.contains("`chunkBytes`"), "{err}");
        let err = parse_input::<TerminalsPasteFiles>(
            json!({ "sessionId": "s", "blockId": "b", "files": [{ "name": "a", "base64": 1 }] })
                .as_object()
                .unwrap(),
        )
        .unwrap_err();
        assert!(err.message.contains("`files[0].base64`"), "{err}");
    }

    #[test]
    fn invalid_arguments_are_tagged_and_name_the_tool() {
        let err = parse_input::<TerminalsWaitForExit>(
            json!({ "sessionId": "s", "blockId": "b" })
                .as_object()
                .unwrap(),
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::RexInvalidInput);
        assert!(
            err.to_string()
                .starts_with("RexInvalidInput: rex_terminals_waitForExit: ")
        );
        assert!(err.message.contains("timeoutMs"), "{err}");
    }

    #[test]
    fn passthrough_tools_leave_presence_checks_to_rex() {
        // Rex's block.close accepts windowId instead of blockId; set_label may clear a label.
        let close = crate::catalog::build_catalog()
            .into_iter()
            .find(|op| op.name == BlocksClose::NAME)
            .unwrap();
        assert!(close.requires("blockId"), "still advertised as before");
        close
            .validate(
                json!({ "session_id": "s", "window_id": "w" })
                    .as_object()
                    .unwrap(),
            )
            .unwrap();
        assert!(
            close
                .validate(
                    json!({ "session_id": "s", "block_id": 7 })
                        .as_object()
                        .unwrap()
                )
                .is_err(),
            "types are still checked"
        );
        parse_input::<SessionsSetLabel>(json!({ "sessionId": "s" }).as_object().unwrap()).unwrap();
    }

    #[test]
    fn wait_for_exit_results_keep_their_wire_shape() {
        let exited = emit::<TerminalsWaitForExit>(Wait::Done(Exited::new(1))).unwrap();
        assert_eq!(
            exited,
            json!({ "timedOut": false, "exit": { "exitCode": 1, "error": null } })
        );
        let timed_out = emit::<TerminalsWaitForExit>(Wait::from_option(None)).unwrap();
        assert_eq!(timed_out, json!({ "timedOut": true }));
    }
}
