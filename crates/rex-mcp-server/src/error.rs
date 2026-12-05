//! Typed tool errors with stable codes.
//!
//! Every failure a tool reports is a [`ToolError`]: a stable [`ErrorCode`], a readable message
//! and optional structured details. Its `Display` form, `Code: message`, is the text MCP clients
//! and Code Mode scripts have always seen, so `message.startsWith("RexSessionNotFound:")` keeps
//! working. [`ToolError::to_json`] is the tagged form (`{ _tag, code, message, ...details }`) that
//! Code Mode throws as a `RexToolError` and Tools mode attaches to the result's `_meta`.

use std::fmt;

use rex_client::RexError;
use rex_codemode::{CallOutcome, CodeModeError, CodeModeFailure, ScriptProgress};
use schemars::JsonSchema;
use serde::Serialize;
use serde_json::{Map, Value, json};

macro_rules! error_codes {
    ($( $(#[doc = $doc:literal])+ $code:ident ),+ $(,)?) => {
        /// Stable machine-readable error codes. A code's spelling never changes.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, JsonSchema)]
        pub enum ErrorCode {
            $( $(#[doc = $doc])+ $code, )+
        }

        impl ErrorCode {
            pub const ALL: &'static [ErrorCode] = &[$(ErrorCode::$code),+];

            pub fn as_str(self) -> &'static str {
                match self { $(ErrorCode::$code => stringify!($code),)+ }
            }

            pub fn description(self) -> &'static str {
                match self { $(ErrorCode::$code => concat!($($doc),+).trim_ascii(),)+ }
            }

            pub fn parse(code: &str) -> Option<ErrorCode> {
                match code { $(stringify!($code) => Some(ErrorCode::$code),)+ _ => None }
            }
        }
    };
}

error_codes! {
    /// The caller's grant does not allow this call. Do not retry it.
    PolicyDenied,
    /// The grant may ask the user. Details carry `approvalId`; call `rex_approvals_wait` with it.
    ApprovalRequired,
    /// Arguments are missing, malformed, or out of range.
    RexInvalidInput,
    /// rex-mcp or Rex is configured incorrectly (for example a bad server address).
    RexConfigurationError,
    /// rex-mcp could not connect to the Rex server.
    RexConnectionError,
    /// The Rex server rejected the protocol handshake.
    RexHandshakeError,
    /// The Rex server speaks an API revision this rex-mcp does not support.
    RexUnsupportedApiRevision,
    /// The connection to Rex dropped during the call. A mutation may already have run.
    RexConnectionLost,
    /// A Rex request did not answer within `requestTimeoutMs`. Details carry `method` and `timeoutMs`.
    RexRequestTimeout,
    /// Rex answered with something rex-mcp could not interpret.
    RexInvalidResponse,
    /// Rex rejected the request as malformed.
    RexBadRequest,
    /// The target (block, window, file, webhook, ...) does not exist.
    RexNotFound,
    /// The session does not exist.
    RexSessionNotFound,
    /// The Rex server has no such API method.
    RexMethodNotFound,
    /// The request conflicts with the target's current state.
    RexConflict,
    /// The target does not support this operation.
    RexNotSupported,
    /// Rex or rex-mcp refused the request (for example a blocked webhook destination).
    RexRefused,
    /// The Rex client asked to perform an action is not connected.
    RexClientUnavailable,
    /// The request or response exceeds a Rex size limit.
    RexTooLarge,
    /// The operation needs a newer Rex API revision.
    RexRevisionTooLow,
    /// The Rex server timed out internally.
    RexServerTimeout,
    /// Rex reported an error code rex-mcp does not know. Details carry `serverCode` and `status`.
    RexServerError,
    /// Rex rejected a data stream. Details carry `reason`.
    RexDataRejected,
    /// A Rex data stream failed.
    RexDataStreamFailed,
    /// A file transfer ended early.
    RexTransferIncomplete,
    /// A transfer or result exceeds its size budget. Details may carry `maxBytes`.
    RexTransferTooLarge,
    /// A transfer stopped sending data. Details carry `stallMs`.
    RexTransferStalled,
    /// The block closed. Details carry `blockId`.
    RexBlockClosed,
    /// The terminal's program exited before the wait was satisfied. Details carry `blockId` and `exitCode`.
    RexTerminalExited,
    /// The program a new terminal was to run does not exist on the Rex machine, or is a script
    /// whose `#!` interpreter does not. Details carry `program`.
    RexProgramNotFound,
    /// The `since` mark is unknown, expired, or belongs to another terminal. Details carry `markId`.
    RexUnknownMark,
    /// The `host` is not in the Rex hosts list. Details carry `host`.
    RexHostNotFound,
    /// A concurrency limit is reached; finish or close another transfer or forward first.
    RexBusy,
    /// A tunnel connection or HTTP exchange failed.
    RexTunnelFailed,
    /// A port forward could not be opened.
    RexForwardFailed,
    /// The Code Mode script does not parse.
    SyntaxError,
    /// The Code Mode script threw an uncaught exception.
    ScriptError,
    /// The Code Mode script exceeded its memory budget.
    OutOfMemory,
    /// The Code Mode script exceeded its instruction budget.
    OutOfFuel,
    /// The Code Mode script exceeded its wall-clock deadline.
    Timeout,
    /// The Code Mode engine failed.
    EngineError,
    /// rex-mcp failed internally. Please report it.
    RexInternalError,
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A failed tool call.
#[derive(Clone, Debug, PartialEq)]
pub struct ToolError {
    pub code: ErrorCode,
    /// Readable explanation, without the code prefix.
    pub message: String,
    /// Structured fields for the code, such as `exitCode` or `approvalId`.
    pub details: Map<String, Value>,
    /// The message opens with a parenthesized detail that renders attached to the code, as
    /// RexError does for `RexServerError (code): message`.
    attached_detail: bool,
}

impl ToolError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            details: Map::new(),
            attached_detail: false,
        }
    }

    fn with_attached_detail(mut self) -> Self {
        self.attached_detail = true;
        self
    }

    pub fn invalid_input(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::RexInvalidInput, message)
    }

    pub fn denied(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::PolicyDenied, message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::RexInternalError, message)
    }

    pub fn with(mut self, key: &str, value: impl Into<Value>) -> Self {
        self.details.insert(key.to_owned(), value.into());
        self
    }

    pub fn is(&self, code: ErrorCode) -> bool {
        self.code == code
    }

    /// Parses the legacy `Code: message` form. Unknown prefixes become `RexInternalError` so a
    /// mistyped code is visible rather than silently reclassified.
    pub fn from_tagged(text: &str) -> Self {
        let end = text
            .find(|c: char| !c.is_ascii_alphanumeric())
            .unwrap_or(text.len());
        let (code, rest) = text.split_at(end);
        if let Some(code) = ErrorCode::parse(code) {
            if let Some(message) = rest.strip_prefix(": ") {
                return Self::new(code, message);
            }
            // `Code (detail): message`, as RexError renders server and data errors.
            if rest.starts_with(" (")
                && matches!(code, ErrorCode::RexServerError | ErrorCode::RexDataRejected)
            {
                return Self::new(code, rest.trim_start()).with_attached_detail();
            }
        }
        Self::internal(text)
    }

    /// The tagged error object: `{ _tag, code, message, ...details }`. `message` keeps the
    /// `Code: ` prefix so it reads the same as the text form.
    pub fn to_json(&self) -> Value {
        let mut obj = Map::with_capacity(self.details.len() + 3);
        for (k, v) in &self.details {
            obj.insert(k.clone(), v.clone());
        }
        obj.insert("_tag".into(), json!(self.code.as_str()));
        obj.insert("code".into(), json!(self.code.as_str()));
        obj.insert("message".into(), json!(self.to_string()));
        Value::Object(obj)
    }
}

impl fmt::Display for ToolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.attached_detail {
            write!(f, "{} {}", self.code, self.message)
        } else {
            write!(f, "{}: {}", self.code, self.message)
        }
    }
}

impl std::error::Error for ToolError {}

impl From<&str> for ToolError {
    fn from(text: &str) -> Self {
        Self::from_tagged(text)
    }
}

impl From<String> for ToolError {
    fn from(text: String) -> Self {
        Self::from_tagged(&text)
    }
}

/// The program a new terminal's command names when Rex could not find it, and whether it was
/// looked up on PATH: Rex says `fork/exec <path>: no such file or directory` for a path, and
/// `executable "<name>" not found in PATH "..."` for a bare name.
fn missing_program(message: &str) -> Option<(&str, bool)> {
    if let Some(at) = message.find("fork/exec ") {
        let rest = &message[at + "fork/exec ".len()..];
        let program = rest.strip_suffix(": no such file or directory")?;
        return (!program.is_empty()).then_some((program, false));
    }
    let rest = &message[message.find("executable \"")? + "executable \"".len()..];
    let (program, rest) = rest.split_once('"')?;
    (rest.starts_with(" not found in PATH") && !program.is_empty()).then_some((program, true))
}

impl From<RexError> for ToolError {
    fn from(err: RexError) -> Self {
        let code = ErrorCode::parse(err.tag()).unwrap_or(ErrorCode::RexInternalError);
        let full = err.to_string();
        if let Some((program, on_path)) = missing_program(&full) {
            // The kernel says the same when a script's `#!` interpreter is missing.
            let message = if on_path {
                format!("`{program}` is not on the Rex machine's PATH")
            } else {
                format!(
                    "`{program}` does not exist on the Rex machine, or it is a script whose \
                     `#!` interpreter does not"
                )
            };
            return ToolError::new(
                ErrorCode::RexProgramNotFound,
                format!(
                    "{message}. Pass a program it has, or a `script` for the shell to run \
                     (without `shell: \"none\"`, a command also runs through the shell)"
                ),
            )
            .with("program", program);
        }
        // RexError renders `Tag: message` (or `Tag (detail): message` for server/data errors).
        let rest = full.strip_prefix(err.tag()).unwrap_or(&full);
        let attached = rest.starts_with(" (")
            && matches!(err, RexError::Server { .. } | RexError::DataRejected { .. });
        let message = rest.trim_start_matches(':').trim_start().to_owned();
        let mut e = ToolError::new(code, message);
        e.attached_detail = attached;
        match err {
            RexError::UnsupportedApiRevision { server, min, max } => e
                .with("serverRevision", server)
                .with("minRevision", min)
                .with("maxRevision", max),
            RexError::RequestTimeout { method, timeout_ms } => {
                e.with("method", method).with("timeoutMs", timeout_ms)
            }
            RexError::Server { code, status, .. } => {
                e.with("serverCode", code).with("status", status)
            }
            RexError::DataRejected { reason, .. } => e.with("reason", reason),
            RexError::TransferTooLarge { max_bytes } => e.with("maxBytes", max_bytes as u64),
            RexError::TransferStalled { stall_ms } => e.with("stallMs", stall_ms),
            RexError::BlockClosed(block_id) => e.with("blockId", block_id),
            RexError::TerminalExited {
                block_id,
                exit_code,
            } => e.with("blockId", block_id).with("exitCode", exit_code),
            RexError::UnknownMark { mark_id, .. } => e.with("markId", mark_id),
            RexError::HostNotFound(host) => e.with("host", host),
            _ => e,
        }
    }
}

impl From<CodeModeError> for ToolError {
    fn from(err: CodeModeError) -> Self {
        let code = match &err {
            CodeModeError::Syntax(_) => ErrorCode::SyntaxError,
            CodeModeError::Runtime(_) => ErrorCode::ScriptError,
            CodeModeError::OutOfMemory => ErrorCode::OutOfMemory,
            CodeModeError::OutOfFuel => ErrorCode::OutOfFuel,
            CodeModeError::Timeout(_) => ErrorCode::Timeout,
            CodeModeError::Engine(_) => ErrorCode::EngineError,
        };
        let e = ToolError::from_tagged(&err.to_string());
        let mut e = ToolError { code, ..e };
        // An uncaught tool failure: name the tool error's code too.
        if code == ErrorCode::ScriptError {
            let cause = ToolError::from_tagged(e.message.lines().next().unwrap_or_default());
            if cause.code != ErrorCode::RexInternalError {
                e = e.with("causeCode", cause.code.as_str());
            }
        }
        e
    }
}

/// Most tool calls and console lines a failed script's error lists; the newest are kept.
const MAX_LISTED_CALLS: usize = 20;
const MAX_LISTED_CONSOLE: usize = 10;
const MAX_CONSOLE_LINE_CHARS: usize = 500;

impl From<CodeModeFailure> for ToolError {
    /// The engine's error, then what the script did before it stopped: the calls that returned
    /// (with their IDs), failed, or were still running, and its last console lines. The first
    /// line stays the error's own, which `causeCode` is read from.
    fn from(failure: CodeModeFailure) -> Self {
        let CodeModeFailure { error, progress } = failure;
        let e = ToolError::from(error);
        if progress.calls.is_empty() && progress.console.is_empty() {
            return e;
        }
        let calls = &progress.calls[progress.calls.len().saturating_sub(MAX_LISTED_CALLS)..];
        let console: Vec<String> = progress.console
            [progress.console.len().saturating_sub(MAX_LISTED_CONSOLE)..]
            .iter()
            .map(|line| line.chars().take(MAX_CONSOLE_LINE_CHARS).collect())
            .collect();
        let message = format!("{}{}", e.message.trim_end(), describe_progress(&progress));
        ToolError { message, ..e }
            .with("calls", serde_json::to_value(calls).unwrap_or_default())
            .with("console", console)
    }
}

fn describe_progress(progress: &ScriptProgress) -> String {
    let mut text = String::new();
    let total = progress.calls.len();
    if total > 0 {
        let shown = total.min(MAX_LISTED_CALLS);
        text.push_str(&format!(
            "\n\nBefore it stopped, the script made {total} tool call{}{}:",
            if total == 1 { "" } else { "s" },
            if shown < total {
                format!(", the last {shown} shown")
            } else {
                String::new()
            }
        ));
        for call in &progress.calls[total - shown..] {
            let outcome = match &call.outcome {
                CallOutcome::Returned { result } => format!("returned {result}"),
                CallOutcome::Failed { code } => format!("failed with {code}"),
                CallOutcome::Unfinished => {
                    "was still running, so it may have taken effect".to_owned()
                }
            };
            text.push_str(&format!("\n- {} {outcome}", call.tool));
        }
    }
    if !progress.console.is_empty() {
        let lines = &progress.console[progress.console.len().saturating_sub(MAX_LISTED_CONSOLE)..];
        text.push_str(&format!(
            "\n\nIts console, last {} line{}:",
            lines.len(),
            if lines.len() == 1 { "" } else { "s" }
        ));
        for line in lines {
            text.push('\n');
            text.extend(line.chars().take(MAX_CONSOLE_LINE_CHARS));
            if line.chars().count() > MAX_CONSOLE_LINE_CHARS {
                text.push('…');
            }
        }
    }
    text
}

/// Codes any Rex tool can fail with: policy, input validation, and the connection to Rex.
pub const COMMON_ERRORS: &[ErrorCode] = &[
    ErrorCode::PolicyDenied,
    ErrorCode::ApprovalRequired,
    ErrorCode::RexInvalidInput,
    ErrorCode::RexConfigurationError,
    ErrorCode::RexConnectionError,
    ErrorCode::RexHandshakeError,
    ErrorCode::RexUnsupportedApiRevision,
    ErrorCode::RexConnectionLost,
    ErrorCode::RexRequestTimeout,
    ErrorCode::RexInvalidResponse,
    ErrorCode::RexHostNotFound,
    // Any result can exceed the MCP message budget once encoded.
    ErrorCode::RexTransferTooLarge,
];

/// Codes a passthrough Rex API call can return, mirroring Rex's server error codes.
pub const REX_API_ERRORS: &[ErrorCode] = &[
    ErrorCode::RexBadRequest,
    ErrorCode::RexNotFound,
    ErrorCode::RexSessionNotFound,
    ErrorCode::RexMethodNotFound,
    ErrorCode::RexConflict,
    ErrorCode::RexNotSupported,
    ErrorCode::RexRefused,
    ErrorCode::RexClientUnavailable,
    ErrorCode::RexTooLarge,
    ErrorCode::RexRevisionTooLow,
    ErrorCode::RexServerTimeout,
    ErrorCode::RexServerError,
];

/// JSON Schema of the tagged error object returned by [`ToolError::to_json`], restricted to `codes`.
pub fn error_schema(codes: &[ErrorCode]) -> Value {
    json!({
        "type": "object",
        "description": "A tagged tool error. Switch on `code` (or `_tag`); `message` is `<code>: <text>`. Other fields are details for that code.",
        "properties": {
            "_tag": { "type": "string", "enum": codes.iter().map(|c| c.as_str()).collect::<Vec<_>>() },
            "code": { "type": "string", "enum": codes.iter().map(|c| c.as_str()).collect::<Vec<_>>() },
            "message": { "type": "string" }
        },
        "required": ["_tag", "code", "message"],
        "additionalProperties": true
    })
}

#[cfg(test)]
mod tests {

    #[test]
    fn a_failed_script_lists_what_its_calls_did_after_its_own_error() {
        use rex_codemode::CallRecord;
        let failure = CodeModeFailure {
            error: CodeModeError::Runtime(
                "RexInvalidInput: rex_terminals_waitForOutput: missing field `match`\n    at <anonymous> (script.ts:6:50)".into(),
            ),
            progress: ScriptProgress {
                console: vec!["x".repeat(600)],
                calls: vec![
                    CallRecord {
                        tool: "rex_blocks_splitBeside".into(),
                        outcome: CallOutcome::Returned { result: serde_json::json!({ "blockIds": ["block:new"] }) },
                    },
                    CallRecord {
                        tool: "rex_terminals_waitForOutput".into(),
                        outcome: CallOutcome::Failed { code: "RexInvalidInput".into() },
                    },
                    CallRecord { tool: "rex_terminals_run".into(), outcome: CallOutcome::Unfinished },
                ],
                tool_calls: 3,
            },
        };
        let e = ToolError::from(failure);
        assert_eq!(e.code, ErrorCode::ScriptError);
        assert_eq!(e.details["causeCode"], "RexInvalidInput");
        let text = e.to_string();
        assert!(
            text.starts_with(
                "ScriptError: RexInvalidInput: rex_terminals_waitForOutput: missing field `match`\n"
            ),
            "{text}"
        );
        for expected in [
            "Before it stopped, the script made 3 tool calls:",
            "- rex_blocks_splitBeside returned {\"blockIds\":[\"block:new\"]}",
            "- rex_terminals_waitForOutput failed with RexInvalidInput",
            "- rex_terminals_run was still running, so it may have taken effect",
            "Its console, last 1 line:",
        ] {
            assert!(text.contains(expected), "{expected}\n{text}");
        }
        assert!(text.contains(&format!("{}…", "x".repeat(500))));
        assert_eq!(e.details["calls"][0]["outcome"], "returned");
        assert_eq!(e.details["calls"][2]["outcome"], "unfinished");
    }

    use super::*;

    #[test]
    fn display_keeps_the_legacy_prefix_and_json_is_tagged() {
        let e: ToolError = RexError::TerminalExited {
            block_id: "block:1".into(),
            exit_code: Some(1),
        }
        .into();
        assert_eq!(e.code, ErrorCode::RexTerminalExited);
        assert_eq!(
            e.to_string(),
            "RexTerminalExited: block `block:1` exited with code 1"
        );
        let j = e.to_json();
        assert_eq!(j["_tag"], "RexTerminalExited");
        assert_eq!(j["code"], "RexTerminalExited");
        assert_eq!(j["exitCode"], 1);
        assert_eq!(j["blockId"], "block:1");
        assert!(
            j["message"]
                .as_str()
                .unwrap()
                .starts_with("RexTerminalExited: ")
        );
    }

    #[test]
    fn a_missing_program_has_its_own_code() {
        let err: ToolError = RexError::Server {
            code: "internal".into(),
            status: 500,
            message: "creating \"com.superlogical.terminal.shell\": creating terminal: fork/exec \
                      /usr/bin/python3: no such file or directory"
                .into(),
        }
        .into();
        assert_eq!(err.code, ErrorCode::RexProgramNotFound);
        assert_eq!(err.details["program"], "/usr/bin/python3");
        assert!(
            err.to_string()
                .starts_with("RexProgramNotFound: `/usr/bin/python3` does not exist")
                && err.message.contains("`#!` interpreter"),
            "{err}"
        );
        let bare: ToolError = RexError::BadRequest(
            "creating \"com.superlogical.terminal.shell\": executable \"nope\" not found in PATH \
             \"/usr/bin:/bin\""
                .into(),
        )
        .into();
        assert_eq!(bare.code, ErrorCode::RexProgramNotFound);
        assert_eq!(bare.details["program"], "nope");
        assert!(!bare.message.contains("/usr/bin:/bin"));
        let other: ToolError = RexError::Server {
            code: "internal".into(),
            status: 500,
            message: "fork/exec /bin/sh: permission denied".into(),
        }
        .into();
        assert_eq!(other.code, ErrorCode::RexServerError);
    }

    #[test]
    fn every_rex_error_tag_is_a_known_code() {
        for tag in [
            "RexConfigurationError",
            "RexConnectionError",
            "RexHandshakeError",
            "RexUnsupportedApiRevision",
            "RexConnectionLost",
            "RexRequestTimeout",
            "RexInvalidInput",
            "RexInvalidResponse",
            "RexBadRequest",
            "RexNotFound",
            "RexSessionNotFound",
            "RexMethodNotFound",
            "RexConflict",
            "RexNotSupported",
            "RexRefused",
            "RexClientUnavailable",
            "RexTooLarge",
            "RexRevisionTooLow",
            "RexServerTimeout",
            "RexServerError",
            "RexDataRejected",
            "RexDataStreamFailed",
            "RexTransferIncomplete",
            "RexTransferTooLarge",
            "RexTransferStalled",
            "RexBlockClosed",
            "RexTerminalExited",
            "RexUnknownMark",
            "RexHostNotFound",
        ] {
            assert!(ErrorCode::parse(tag).is_some(), "{tag}");
        }
        let server: ToolError = RexError::Server {
            code: "weird".into(),
            status: 500,
            message: "boom".into(),
        }
        .into();
        assert_eq!(server.code, ErrorCode::RexServerError);
        assert_eq!(server.details["serverCode"], "weird");
        // The text keeps RexError's exact form and survives a round trip through it.
        assert_eq!(server.to_string(), "RexServerError (weird): boom");
        let reparsed = ToolError::from_tagged(&server.to_string());
        assert_eq!(reparsed.code, ErrorCode::RexServerError);
        assert_eq!(reparsed.to_string(), server.to_string());
    }

    #[test]
    fn parses_legacy_strings_and_flags_unknown_codes() {
        let e = ToolError::from("RexBusy: file transfer limit reached");
        assert_eq!(e.code, ErrorCode::RexBusy);
        assert_eq!(e.message, "file transfer limit reached");
        assert_eq!(ToolError::from("Nope: x").code, ErrorCode::RexInternalError);
        // Only RexError's detail form attaches to the code; user text in parentheses does not.
        let script = ToolError::new(ErrorCode::ScriptError, "(retry later)");
        assert_eq!(script.to_string(), "ScriptError: (retry later)");
        assert_eq!(ToolError::from_tagged(&script.to_string()), script);
        for code in ErrorCode::ALL {
            assert!(!code.description().is_empty(), "{code}");
            assert_eq!(ErrorCode::parse(code.as_str()), Some(*code));
        }
    }
}
