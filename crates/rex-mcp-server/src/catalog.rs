use std::collections::BTreeMap;

use rex_policy::{Principal, Scope};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const DEFAULT_SEARCH_LIMIT: usize = 8;

pub const REX_INSTRUCTIONS: &str = r#"Rex MCP controls Rex sessions (workspaces), windows (tabs), blocks (panes/terminals), layers (floating panes), clients, and events across local and remote Rex hosts.

Workflow:
1. Call rex_search({}) first to get `here` ({ sessionId, blockId }) and available namespaces/tools allowed by your grant.
2. In Code Mode, use rex_execute to combine search, split, writeLine, waitForOutput, and readTail in one script — returning only the summary you need.
3. Pass `host` (e.g. "z" or a server URL) on any operation to target another Rex host when your grant allows it; omit `host` for the local Rex server.
4. rex_terminals_writeLine records a mark before typing and returns { markId }; pass { since: markId } to rex_terminals_waitForOutput so old scrollback and the typed command never false-match.
5. Waits (waitForOutput, waitForQuiet, waitForExit, events_waitFor) require timeoutMs and resolve to { timedOut: true } or { timedOut: false, match | quiet | exit | event }.
6. Failures reject with a tagged error prefix such as RexSessionNotFound:, RexTerminalExited:, RexConnectionLost:, or PolicyDenied:.
7. ApprovalRequired: {approvalId, ...} means your grant may ask the user. Tell the user the approvalId, then call rex_approvals_wait({ approvalId, timeoutMs }); it runs the original call once if approved. Never retry the original call.
8. rex_terminals_follow tails output incrementally (pass back its cursor); rex_tunnels_fetch sends HTTP to a port on the Rex machine, e.g. a dev server started in a terminal."#;

#[derive(Clone, Debug)]
pub enum OperationKind {
    /// Direct Rex control API method (payload passed in snake_case).
    ControlMethod(&'static str),
    /// Block method invoked through `block.method` with short name (e.g. `write`, `process`).
    BlockMethod(&'static str),
    /// Custom high-level composed operation handled in `dispatch.rs`.
    Composed,
}

#[derive(Clone, Debug)]
pub struct OperationSpec {
    pub name: &'static str,
    pub namespace: &'static str,
    pub description: &'static str,
    pub scope: Scope,
    /// Mutates the Rex target. MCP side effects also include creating and deleting webhook leases.
    pub is_mutation: bool,
    pub destructive: bool,
    pub kind: OperationKind,
    pub input_schema: Value,
}

impl OperationSpec {
    pub fn read_only(&self) -> bool {
        !self.is_mutation
            && !matches!(
                self.name,
                "webhooks_subscribe" | "webhooks_unsubscribe" | "approvals_wait"
            )
    }

    pub fn open_world(&self) -> bool {
        matches!(
            self.name,
            "webhooks_subscribe"
                | "api_call"
                | "tunnels_fetch"
                | "tunnels_forward"
                | "approvals_wait"
                | "terminals_write"
                | "terminals_writeLine"
                | "terminals_pasteFiles"
                | "blocks_splitBeside"
                | "windows_create"
                | "sessions_create"
                | "clients_perform"
                | "blocks_sendEvent"
        )
    }

    pub fn tool_name(&self) -> String {
        format!("rex_{}", self.name)
    }
}

fn obj_schema(props: Value, required: &[&str]) -> Value {
    let mut map = props.as_object().cloned().unwrap_or_default();
    map.entry("host".to_owned()).or_insert_with(|| {
        json!({
            "type": "string",
            "description": "Optional Rex host label (from hosts.list) or server address; defaults to \"local\"."
        })
    });
    map.entry("requestTimeoutMs".to_owned()).or_insert_with(|| {
        json!({
            "type": "number",
            "description": "Per-request deadline in milliseconds (default 10000)."
        })
    });
    let mut root = json!({
        "type": "object",
        "properties": Value::Object(map),
    });
    if !required.is_empty() {
        root["required"] = json!(required);
    }
    root
}

fn block_target_props(extra: Value) -> Value {
    let mut map = serde_json::Map::new();
    map.insert(
        "sessionId".to_owned(),
        json!({ "type": "string", "description": "Rex session ID (session:<uuid>)." }),
    );
    map.insert(
        "blockId".to_owned(),
        json!({ "type": "string", "description": "Rex block ID (block:<uuid>)." }),
    );
    if let Some(obj) = extra.as_object() {
        for (k, v) in obj {
            map.insert(k.clone(), v.clone());
        }
    }
    Value::Object(map)
}

/// Complete policy-annotated Rex operation catalog exposed via Code Mode and Tools mode.
pub fn build_catalog() -> Vec<OperationSpec> {
    vec![
        // --- High-frequency working loop ---
        OperationSpec {
            name: "sessions_view",
            namespace: "sessions",
            description: "Inspect one session's windows, layouts, and blocks with their IDs.",
            scope: Scope::RexRead,
            is_mutation: false,
            destructive: false,
            kind: OperationKind::ControlMethod("session.view"),
            input_schema: obj_schema(json!({ "sessionId": { "type": "string" } }), &["sessionId"]),
        },
        OperationSpec {
            name: "blocks_splitBeside",
            namespace: "blocks",
            description: "Open a new terminal or block beside an anchor block at placement right, left, above, or below. Returns new blockIds.",
            scope: Scope::RexLayout,
            is_mutation: true,
            destructive: true,
            kind: OperationKind::Composed,
            input_schema: obj_schema(
                json!({
                    "sessionId": { "type": "string" },
                    "anchorId": { "type": "string", "description": "Block or split ID to place beside; defaults to focused block." },
                    "windowId": { "type": "string" },
                    "placement": { "type": "string", "enum": ["right", "left", "above", "below"] },
                    "ratio": { "type": "number" },
                    "focus": { "type": "boolean" },
                    "cwd": { "type": "string", "description": "Working directory for default terminal." },
                    "command": { "type": "array", "items": { "type": "string" }, "description": "Optional argv to run directly in the new terminal." },
                    "label": { "type": "string" },
                    "layout": { "type": "object", "description": "Explicit Rex wire layout object." }
                }),
                &["sessionId", "placement"],
            ),
        },
        OperationSpec {
            name: "terminals_writeLine",
            namespace: "terminals",
            description: "Record a mark before typing text + Return into a terminal. Returns { markId } for rex_terminals_waitForOutput({ since }).",
            scope: Scope::RexWrite,
            is_mutation: true,
            destructive: true,
            kind: OperationKind::Composed,
            input_schema: obj_schema(
                block_target_props(json!({ "text": { "type": "string" } })),
                &["sessionId", "blockId", "text"],
            ),
        },
        OperationSpec {
            name: "terminals_waitForOutput",
            namespace: "terminals",
            description: "Zero-polling wait until a terminal line matches a substring or ReDoS-safe regex. Pass `since` (markId) to ignore prior scrollback and echoed commands.",
            scope: Scope::RexRead,
            is_mutation: false,
            destructive: false,
            kind: OperationKind::Composed,
            input_schema: obj_schema(
                block_target_props(json!({
                    "match": {
                        "type": "object",
                        "properties": {
                            "type": { "type": "string", "enum": ["substring", "regex"] },
                            "value": { "type": "string" },
                            "flags": { "type": "string" }
                        },
                        "required": ["type", "value"]
                    },
                    "since": { "type": "string", "description": "markId from rex_terminals_writeLine or rex_terminals_mark." },
                    "lines": { "type": "integer", "minimum": 1 },
                    "timeoutMs": { "type": "number", "minimum": 0 }
                })),
                &["sessionId", "blockId", "match", "timeoutMs"],
            ),
        },
        OperationSpec {
            name: "terminals_mark",
            namespace: "terminals",
            description: "Mark the current end of a terminal's output and return { markId }.",
            scope: Scope::RexRead,
            is_mutation: false,
            destructive: false,
            kind: OperationKind::Composed,
            input_schema: obj_schema(block_target_props(json!({})), &["sessionId", "blockId"]),
        },
        OperationSpec {
            name: "terminals_waitForQuiet",
            namespace: "terminals",
            description: "Wait until a terminal prints nothing for quietForMs (or exits), ideal for TUIs and interactive prompts settling.",
            scope: Scope::RexRead,
            is_mutation: false,
            destructive: false,
            kind: OperationKind::Composed,
            input_schema: obj_schema(
                block_target_props(json!({
                    "quietForMs": { "type": "number", "minimum": 1 },
                    "timeoutMs": { "type": "number", "minimum": 0 }
                })),
                &["sessionId", "blockId", "quietForMs", "timeoutMs"],
            ),
        },
        OperationSpec {
            name: "terminals_waitForExit",
            namespace: "terminals",
            description: "Wait for a terminal's program to exit and return its exitCode.",
            scope: Scope::RexRead,
            is_mutation: false,
            destructive: false,
            kind: OperationKind::Composed,
            input_schema: obj_schema(
                block_target_props(json!({ "timeoutMs": { "type": "number", "minimum": 0 } })),
                &["sessionId", "blockId", "timeoutMs"],
            ),
        },
        OperationSpec {
            name: "terminals_readTail",
            namespace: "terminals",
            description: "Read the trailing lines of a terminal cheaply without fetching full scrollback.",
            scope: Scope::RexRead,
            is_mutation: false,
            destructive: false,
            kind: OperationKind::Composed,
            input_schema: obj_schema(
                block_target_props(json!({
                    "maxBytes": { "type": "integer", "minimum": 1 }
                })),
                &["sessionId", "blockId"],
            ),
        },
        OperationSpec {
            name: "terminals_read",
            namespace: "terminals",
            description: "Read a terminal's full screen and scrollback (text, html, or vt), automatically paging via blob_read.",
            scope: Scope::RexRead,
            is_mutation: false,
            destructive: false,
            kind: OperationKind::Composed,
            input_schema: obj_schema(
                block_target_props(json!({
                    "format": { "type": "string", "enum": ["text", "html", "vt"] },
                    "trim": { "type": "boolean" },
                    "unwrap": { "type": "boolean" }
                })),
                &["sessionId", "blockId"],
            ),
        },
        // --- Sessions ---
        OperationSpec {
            name: "sessions_list",
            namespace: "sessions",
            description: "List sessions on the target Rex server with IDs and labels.",
            scope: Scope::RexRead,
            is_mutation: false,
            destructive: false,
            kind: OperationKind::ControlMethod("session.list"),
            input_schema: obj_schema(json!({}), &[]),
        },
        OperationSpec {
            name: "sessions_create",
            namespace: "sessions",
            description: "Create a new Rex session (workspace), optionally with initial windows and layouts.",
            scope: Scope::RexSessionAdmin,
            is_mutation: true,
            destructive: true,
            kind: OperationKind::Composed,
            input_schema: obj_schema(
                json!({
                    "label": { "type": "string" },
                    "cwd": { "type": "string" },
                    "initialWindows": { "type": "array" }
                }),
                &[],
            ),
        },
        OperationSpec {
            name: "sessions_destroy",
            namespace: "sessions",
            description: "Destroy a session and close every block in it.",
            scope: Scope::RexSessionAdmin,
            is_mutation: true,
            destructive: true,
            kind: OperationKind::ControlMethod("session.destroy"),
            input_schema: obj_schema(json!({ "sessionId": { "type": "string" } }), &["sessionId"]),
        },
        OperationSpec {
            name: "sessions_setLabel",
            namespace: "sessions",
            description: "Rename a session's label.",
            scope: Scope::RexLayout,
            is_mutation: true,
            destructive: false,
            kind: OperationKind::ControlMethod("session.set_label"),
            input_schema: obj_schema(
                json!({ "sessionId": { "type": "string" }, "label": { "type": "string" } }),
                &["sessionId", "label"],
            ),
        },
        OperationSpec {
            name: "sessions_listBlocks",
            namespace: "sessions",
            description: "List every block in a session, including detached blocks.",
            scope: Scope::RexRead,
            is_mutation: false,
            destructive: false,
            kind: OperationKind::ControlMethod("session.list_blocks"),
            input_schema: obj_schema(json!({ "sessionId": { "type": "string" } }), &["sessionId"]),
        },
        // --- Windows ---
        OperationSpec {
            name: "windows_create",
            namespace: "windows",
            description: "Create a new window (tab) inside a session.",
            scope: Scope::RexLayout,
            is_mutation: true,
            destructive: true,
            kind: OperationKind::ControlMethod("session.new_window"),
            input_schema: obj_schema(
                json!({
                    "sessionId": { "type": "string" },
                    "label": { "type": "string" },
                    "focus": { "type": "boolean" },
                    "layout": { "type": "object" }
                }),
                &["sessionId"],
            ),
        },
        OperationSpec {
            name: "windows_close",
            namespace: "windows",
            description: "Close a window and every block in it.",
            scope: Scope::RexSessionAdmin,
            is_mutation: true,
            destructive: true,
            kind: OperationKind::ControlMethod("session.close_window"),
            input_schema: obj_schema(
                json!({ "sessionId": { "type": "string" }, "windowId": { "type": "string" } }),
                &["sessionId"],
            ),
        },
        OperationSpec {
            name: "windows_focus",
            namespace: "windows",
            description: "Make a window active in a session.",
            scope: Scope::RexLayout,
            is_mutation: true,
            destructive: false,
            kind: OperationKind::ControlMethod("session.focus_window"),
            input_schema: obj_schema(
                json!({ "sessionId": { "type": "string" }, "windowId": { "type": "string" } }),
                &["sessionId", "windowId"],
            ),
        },
        OperationSpec {
            name: "windows_setLabel",
            namespace: "windows",
            description: "Set a window's label.",
            scope: Scope::RexLayout,
            is_mutation: true,
            destructive: false,
            kind: OperationKind::ControlMethod("session.set_window_label"),
            input_schema: obj_schema(
                json!({
                    "sessionId": { "type": "string" },
                    "windowId": { "type": "string" },
                    "label": { "type": "string" }
                }),
                &["sessionId", "label"],
            ),
        },
        // --- Blocks & Layers ---
        OperationSpec {
            name: "blocks_close",
            namespace: "blocks",
            description: "Close a block (pane) and end its program.",
            scope: Scope::RexSessionAdmin,
            is_mutation: true,
            destructive: true,
            kind: OperationKind::ControlMethod("block.close"),
            input_schema: obj_schema(block_target_props(json!({})), &["sessionId", "blockId"]),
        },
        OperationSpec {
            name: "blocks_focus",
            namespace: "blocks",
            description: "Focus a block and activate its window.",
            scope: Scope::RexLayout,
            is_mutation: true,
            destructive: false,
            kind: OperationKind::ControlMethod("session.focus_block"),
            input_schema: obj_schema(block_target_props(json!({})), &["sessionId", "blockId"]),
        },
        OperationSpec {
            name: "blocks_zoom",
            namespace: "blocks",
            description: "Zoom or unzoom a block to fill its window.",
            scope: Scope::RexLayout,
            is_mutation: true,
            destructive: false,
            kind: OperationKind::ControlMethod("session.zoom_block"),
            input_schema: obj_schema(
                block_target_props(json!({ "zoomed": { "type": "boolean" } })),
                &["sessionId", "blockId"],
            ),
        },
        OperationSpec {
            name: "blocks_resize",
            namespace: "blocks",
            description: "Resize a pane border inside a window.",
            scope: Scope::RexLayout,
            is_mutation: true,
            destructive: false,
            kind: OperationKind::ControlMethod("session.resize_pane"),
            input_schema: obj_schema(
                block_target_props(json!({
                    "direction": { "type": "string" },
                    "delta": { "type": "number" }
                })),
                &["sessionId"],
            ),
        },
        OperationSpec {
            name: "blocks_setLabel",
            namespace: "blocks",
            description: "Set a block's display label.",
            scope: Scope::RexLayout,
            is_mutation: true,
            destructive: false,
            kind: OperationKind::ControlMethod("session.set_block_label"),
            input_schema: obj_schema(
                block_target_props(json!({ "label": { "type": "string" } })),
                &["sessionId", "label"],
            ),
        },
        OperationSpec {
            name: "blocks_describe",
            namespace: "blocks",
            description: "Describe a block's details, methods, events, and actions.",
            scope: Scope::RexRead,
            is_mutation: false,
            destructive: false,
            kind: OperationKind::ControlMethod("session.describe_block"),
            input_schema: obj_schema(block_target_props(json!({})), &["sessionId", "blockId"]),
        },
        OperationSpec {
            name: "blocks_sendEvent",
            namespace: "blocks",
            description: "Send a low-level input event (key press, paste) to a block.",
            scope: Scope::RexWrite,
            is_mutation: true,
            destructive: true,
            kind: OperationKind::ControlMethod("block.event"),
            input_schema: obj_schema(
                block_target_props(json!({ "event": { "type": "object" } })),
                &["sessionId", "blockId", "event"],
            ),
        },
        // --- Terminals (direct block methods) ---
        OperationSpec {
            name: "terminals_write",
            namespace: "terminals",
            description: "Type raw text or escape sequences (e.g. \\r, \\u0003 for Ctrl-C) into a terminal.",
            scope: Scope::RexWrite,
            is_mutation: true,
            destructive: true,
            kind: OperationKind::BlockMethod("write"),
            input_schema: obj_schema(
                block_target_props(json!({ "data": { "type": "string" } })),
                &["sessionId", "blockId", "data"],
            ),
        },
        OperationSpec {
            name: "terminals_process",
            namespace: "terminals",
            description: "Inspect processes running in a terminal (shell, foreground job, and last exit).",
            scope: Scope::RexRead,
            is_mutation: false,
            destructive: false,
            kind: OperationKind::BlockMethod("process"),
            input_schema: obj_schema(block_target_props(json!({})), &["sessionId", "blockId"]),
        },
        OperationSpec {
            name: "terminals_pwd",
            namespace: "terminals",
            description: "Get the terminal's last reported working directory.",
            scope: Scope::RexRead,
            is_mutation: false,
            destructive: false,
            kind: OperationKind::BlockMethod("pwd"),
            input_schema: obj_schema(block_target_props(json!({})), &["sessionId", "blockId"]),
        },
        OperationSpec {
            name: "terminals_title",
            namespace: "terminals",
            description: "Get the terminal's current title and the process that set it.",
            scope: Scope::RexRead,
            is_mutation: false,
            destructive: false,
            kind: OperationKind::BlockMethod("title"),
            input_schema: obj_schema(block_target_props(json!({})), &["sessionId", "blockId"]),
        },
        OperationSpec {
            name: "terminals_ports",
            namespace: "terminals",
            description: "List TCP ports programs in this terminal are listening on.",
            scope: Scope::RexRead,
            is_mutation: false,
            destructive: false,
            kind: OperationKind::BlockMethod("ports"),
            input_schema: obj_schema(block_target_props(json!({})), &["sessionId", "blockId"]),
        },
        OperationSpec {
            name: "terminals_programStatus",
            namespace: "terminals",
            description: "Read OSC 7501 program status (working, blocked, idle, finished, failed).",
            scope: Scope::RexRead,
            is_mutation: false,
            destructive: false,
            kind: OperationKind::BlockMethod("program_status"),
            input_schema: obj_schema(block_target_props(json!({})), &["sessionId", "blockId"]),
        },
        OperationSpec {
            name: "terminals_modes",
            namespace: "terminals",
            description: "Inspect active terminal modes such as alternate screen.",
            scope: Scope::RexRead,
            is_mutation: false,
            destructive: false,
            kind: OperationKind::BlockMethod("modes"),
            input_schema: obj_schema(block_target_props(json!({})), &["sessionId", "blockId"]),
        },
        OperationSpec {
            name: "terminals_inputMode",
            namespace: "terminals",
            description: "Inspect terminal input modes (e.g. whether echo is disabled for a password prompt).",
            scope: Scope::RexRead,
            is_mutation: false,
            destructive: false,
            kind: OperationKind::BlockMethod("input_mode"),
            input_schema: obj_schema(block_target_props(json!({})), &["sessionId", "blockId"]),
        },
        OperationSpec {
            name: "terminals_listDir",
            namespace: "terminals",
            description: "List subdirectories (and optionally files) relative to a terminal's working directory.",
            scope: Scope::RexFiles,
            is_mutation: false,
            destructive: false,
            kind: OperationKind::BlockMethod("list_dir"),
            input_schema: obj_schema(
                block_target_props(json!({
                    "path": { "type": "string" },
                    "includeFiles": { "type": "boolean" }
                })),
                &["sessionId", "blockId"],
            ),
        },
        OperationSpec {
            name: "terminals_readFile",
            namespace: "terminals",
            description: "Download a regular file from a terminal's machine via rex.data.bytes.v1 (supports relative paths, ~, ifNoneMatch, maxBytes, utf8/base64).",
            scope: Scope::RexFiles,
            is_mutation: false,
            destructive: false,
            kind: OperationKind::Composed,
            input_schema: obj_schema(
                block_target_props(json!({
                    "path": { "type": "string", "description": "File path (relative to terminal cwd, ~, or absolute)." },
                    "encoding": { "type": ["string","null"], "enum": ["utf8", "base64", null], "description": "Response encoding (default \"utf8\")." },
                    "maxBytes": { "type": ["integer","null"], "minimum": 1, "description": "Maximum total bytes. Whole-file reads default to 1 MiB and must fit the MCP response. Chunked reads have no default total limit." },
                    "chunkBytes": { "type": ["integer","null"], "minimum": 1, "maximum": 1048576, "description": "Read in base64 pages of this many bytes. Decode each page separately. Until done, pass cursor and offset + bytesRead with the same host, session, block and path. Idle cursors expire after 60 seconds." },
                    "closeCursor": { "type": ["boolean","null"], "description": "Release this download cursor without reading another page." },
                    "cursor": { "type": ["string","null"], "description": "Continue an existing chunked download." },
                    "offset": { "type": ["integer","null"], "minimum": 0, "description": "Expected byte offset when continuing a download." },
                    "ifNoneMatch": { "type": ["string","null"], "description": "Cached file version from a prior readFile response." }
                })),
                &["sessionId", "blockId", "path"],
            ),
        },
        OperationSpec {
            name: "terminals_pasteFiles",
            namespace: "terminals",
            description: "Upload one or more files via rex.data.bytes.v1 so Rex stores them and types their shell-escaped paths into the terminal.",
            scope: Scope::RexWrite,
            is_mutation: true,
            destructive: true,
            kind: OperationKind::Composed,
            input_schema: obj_schema(
                block_target_props(json!({
                    "files": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 64,
                        "description": "At most 16 MiB of decoded input across the batch.",
                        "items": {
                            "type": "object",
                            "properties": {
                                "name": { "type": "string", "description": "File basename." },
                                "text": { "type": ["string","null"], "description": "UTF-8 file content (mutually exclusive with base64)." },
                                "base64": { "type": ["string","null"], "description": "Standard base64 file bytes (mutually exclusive with text)." }
                            },
                            "required": ["name"]
                        }
                    }
                })),
                &["sessionId", "blockId", "files"],
            ),
        },
        OperationSpec {
            name: "terminals_clear",
            namespace: "terminals",
            description: "Clear a terminal's screen and scrollback.",
            scope: Scope::RexSessionAdmin,
            is_mutation: true,
            destructive: true,
            kind: OperationKind::BlockMethod("clear"),
            input_schema: obj_schema(block_target_props(json!({})), &["sessionId", "blockId"]),
        },
        OperationSpec {
            name: "terminals_reset",
            namespace: "terminals",
            description: "Reset a terminal to its initial state while keeping its program running.",
            scope: Scope::RexSessionAdmin,
            is_mutation: true,
            destructive: true,
            kind: OperationKind::BlockMethod("reset"),
            input_schema: obj_schema(block_target_props(json!({})), &["sessionId", "blockId"]),
        },
        OperationSpec {
            name: "terminals_follow",
            namespace: "terminals",
            description: "Stream a terminal's output incrementally. Without cursor, returns the newest lines and a cursor. With cursor, returns only complete lines printed since it, waiting up to timeoutMs for at least one. `partial` is the current unfinished line (prompt or progress bar). alignment `unaligned` means the terminal was cleared or scrolled past the window: treat it as a reset. Loop on the returned cursor to tail a build or server log.",
            scope: Scope::RexRead,
            is_mutation: false,
            destructive: false,
            kind: OperationKind::Composed,
            input_schema: obj_schema(
                block_target_props(json!({
                    "cursor": { "type": "string", "description": "Opaque cursor from the previous call; omit to start." },
                    "timeoutMs": { "type": "number", "minimum": 0, "description": "How long to wait for new lines (default 0: return immediately)." },
                    "maxLines": { "type": "number", "minimum": 1, "maximum": 2000, "description": "Most lines to return (default 200); older new lines are counted in `skipped`." },
                    "maxBytes": { "type": "number", "minimum": 1, "description": "Size of the terminal tail to read (default 65536). Raise it for chatty programs." }
                })),
                &["sessionId", "blockId"],
            ),
        },
        OperationSpec {
            name: "approvals_wait",
            namespace: "approvals",
            description: "After a call fails with `ApprovalRequired: {approvalId, ...}`, wait up to timeoutMs for the user to decide on the rex-mcp host. If approved, runs the original call exactly once and returns { status: \"approved\", result | error }; otherwise { status: \"pending\" | \"denied\" | \"expired\" }. Never repeat the original call yourself.",
            scope: Scope::RexRead,
            is_mutation: false,
            destructive: false,
            kind: OperationKind::Composed,
            input_schema: obj_schema(
                json!({
                    "approvalId": { "type": "string" },
                    "timeoutMs": { "type": "number", "minimum": 0, "description": "How long to wait for a decision (default 0: check once)." }
                }),
                &["approvalId"],
            ),
        },
        // --- Tunnels ---
        OperationSpec {
            name: "tunnels_fetch",
            namespace: "tunnels",
            description: "Send one HTTP/1.1 request to a port on the Rex host's machine through a temporary Rex tunnel, e.g. to check a dev server started in a terminal (`port` 3000, `path` \"/health\"). targetHost defaults to 127.0.0.1 on that machine. Redirects are not followed. Returns status, headers, and the body (utf8, or base64 when binary) up to maxBytes.",
            scope: Scope::RexWrite,
            is_mutation: true,
            destructive: false,
            kind: OperationKind::Composed,
            input_schema: obj_schema(
                json!({
                    "sessionId": { "type": "string", "description": "Session to hold the temporary tunnel block." },
                    "port": { "type": "number", "minimum": 1, "maximum": 65535 },
                    "targetHost": { "type": "string", "description": "Host to connect to from the Rex machine (default 127.0.0.1)." },
                    "method": { "type": "string", "description": "HTTP method (default GET)." },
                    "path": { "type": "string", "description": "Request target starting with / (default /)." },
                    "headers": { "type": "object", "additionalProperties": { "type": "string" } },
                    "body": { "type": "string" },
                    "bodyEncoding": { "type": "string", "enum": ["utf8", "base64"] },
                    "maxBytes": { "type": "number", "minimum": 1, "maximum": 8388608, "description": "Response body cap (default 1 MiB)." },
                    "timeoutMs": { "type": "number", "minimum": 1, "description": "Whole-request deadline (default 30000, max 120000)." }
                }),
                &["sessionId", "port"],
            ),
        },
        OperationSpec {
            name: "tunnels_forward",
            namespace: "tunnels",
            description: "Forward a loopback port on the MCP server's machine to targetHost:port on the Rex host's machine (like ssh -L), so local tools and browsers can reach a remote dev server. Listens on 127.0.0.1 only; listenPort 0 picks a free port. Requires an unrestricted grant. Close with tunnels_close.",
            scope: Scope::RexWrite,
            is_mutation: true,
            destructive: false,
            kind: OperationKind::Composed,
            input_schema: obj_schema(
                json!({
                    "sessionId": { "type": "string", "description": "Session to hold the tunnel block." },
                    "port": { "type": "number", "minimum": 1, "maximum": 65535 },
                    "targetHost": { "type": "string", "description": "Host to connect to from the Rex machine (default 127.0.0.1)." },
                    "listenPort": { "type": "number", "minimum": 0, "maximum": 65535, "description": "Local loopback port (default 0: any free port)." }
                }),
                &["sessionId", "port"],
            ),
        },
        OperationSpec {
            name: "tunnels_list",
            namespace: "tunnels",
            description: "List this grant's port forwards with their local address, target, connection count, and whether they stopped (and why).",
            scope: Scope::RexRead,
            is_mutation: false,
            destructive: false,
            kind: OperationKind::Composed,
            input_schema: obj_schema(json!({}), &[]),
        },
        OperationSpec {
            name: "tunnels_close",
            namespace: "tunnels",
            description: "Stop one of this grant's port forwards and close its tunnel block.",
            scope: Scope::RexWrite,
            is_mutation: true,
            destructive: true,
            kind: OperationKind::Composed,
            input_schema: obj_schema(json!({ "forwardId": { "type": "string" } }), &["forwardId"]),
        },
        // --- Events, Webhooks, Targets, Hosts, Clients, Server, Creators ---
        OperationSpec {
            name: "events_waitFor",
            namespace: "events",
            description: "Wait for the next Rex event matching optional type, sessionId, and blockId filters.",
            scope: Scope::RexRead,
            is_mutation: false,
            destructive: false,
            kind: OperationKind::Composed,
            input_schema: obj_schema(
                json!({
                    "type": { "type": "string" },
                    "sessionId": { "type": "string" },
                    "blockId": { "type": "string" },
                    "timeoutMs": { "type": "number", "minimum": 0 }
                }),
                &["timeoutMs"],
            ),
        },
        OperationSpec {
            name: "webhooks_subscribe",
            namespace: "webhooks",
            description: "Subscribe an HTTPS webhook lease (HMAC-SHA256 signed via X-Rex-Signature-256) to receive Rex events like child_exited or program_status_changed without polling.",
            scope: Scope::RexRead,
            is_mutation: false,
            destructive: false,
            kind: OperationKind::Composed,
            input_schema: obj_schema(
                json!({
                    "url": { "type": "string", "description": "HTTPS webhook URL (non-public hosts blocked unless allowlisted by server admin)." },
                    "events": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Event names to forward (default [\"child_exited\", \"program_status_changed\", \"program_status_removed\", \"block_closed\"], or [\"*\"])."
                    },
                    "sessionId": { "type": "string", "description": "Optional session filter." },
                    "blockId": { "type": "string", "description": "Optional block filter." },
                    "secret": { "type": "string", "minLength": 16, "description": "Optional HMAC-SHA256 signing secret (auto-generated if omitted)." },
                    "ttlSec": { "type": "integer", "minimum": 30, "maximum": 3600, "description": "Lease duration in seconds (default 900, max 3600)." },
                    "once": { "type": "boolean", "description": "Auto-unsubscribe after the first successful delivery (default false)." }
                }),
                &["url"],
            ),
        },
        OperationSpec {
            name: "webhooks_list",
            namespace: "webhooks",
            description: "List your active Rex event webhook leases (never returns signing secrets).",
            scope: Scope::RexRead,
            is_mutation: false,
            destructive: false,
            kind: OperationKind::Composed,
            input_schema: obj_schema(json!({}), &[]),
        },
        OperationSpec {
            name: "webhooks_unsubscribe",
            namespace: "webhooks",
            description: "Cancel and remove one of your active Rex event webhook leases by id.",
            scope: Scope::RexRead,
            is_mutation: false,
            destructive: true,
            kind: OperationKind::Composed,
            input_schema: obj_schema(
                json!({ "id": { "type": "string", "description": "Webhook subscription ID (wh_...)." } }),
                &["id"],
            ),
        },
        OperationSpec {
            name: "targets_resolve",
            namespace: "targets",
            description: "Resolve labels, positions, or short IDs into full Rex IDs.",
            scope: Scope::RexRead,
            is_mutation: false,
            destructive: false,
            kind: OperationKind::ControlMethod("target.resolve"),
            input_schema: obj_schema(
                json!({
                    "queries": { "type": "array", "items": { "type": "string" } },
                    "kinds": { "type": "array", "items": { "type": "string" } }
                }),
                &["queries"],
            ),
        },
        OperationSpec {
            name: "targets_sessionForBlock",
            namespace: "targets",
            description: "Resolve a block ID (such as REX_BLOCK on Rex preview.23+) to its owning session ID.",
            scope: Scope::RexRead,
            is_mutation: false,
            destructive: false,
            kind: OperationKind::Composed,
            input_schema: obj_schema(json!({ "blockId": { "type": "string" } }), &["blockId"]),
        },
        OperationSpec {
            name: "hosts_list",
            namespace: "hosts",
            description: "List saved Rex hosts (other Rex servers reachable by label).",
            scope: Scope::RexRead,
            is_mutation: false,
            destructive: false,
            kind: OperationKind::ControlMethod("hosts.list"),
            input_schema: obj_schema(json!({}), &[]),
        },
        OperationSpec {
            name: "clients_list",
            namespace: "clients",
            description: "List clients (Rex apps, CLIs, agents) connected to the server.",
            scope: Scope::RexRead,
            is_mutation: false,
            destructive: false,
            kind: OperationKind::ControlMethod("client.list"),
            input_schema: obj_schema(json!({}), &[]),
        },
        OperationSpec {
            name: "clients_perform",
            namespace: "clients",
            description: "Ask another connected Rex client (e.g. Rex.app) to perform an action.",
            scope: Scope::RexClient,
            is_mutation: true,
            destructive: true,
            kind: OperationKind::ControlMethod("client.perform"),
            input_schema: obj_schema(
                json!({
                    "clientId": { "type": "string" },
                    "action": { "type": "string" },
                    "args": { "type": "object" }
                }),
                &["action"],
            ),
        },
        OperationSpec {
            name: "creators_list",
            namespace: "creators",
            description: "List every block creator and flavor the connected Rex server supports.",
            scope: Scope::RexRead,
            is_mutation: false,
            destructive: false,
            kind: OperationKind::ControlMethod("block_creator.list"),
            input_schema: obj_schema(json!({}), &[]),
        },
        OperationSpec {
            name: "server_status",
            namespace: "server",
            description: "Get Rex server identity, session count, config, and Tailscale status.",
            scope: Scope::RexRead,
            is_mutation: false,
            destructive: false,
            kind: OperationKind::ControlMethod("server.status"),
            input_schema: obj_schema(json!({}), &[]),
        },
        OperationSpec {
            name: "server_version",
            namespace: "server",
            description: "Get the connected Rex server's version and build metadata.",
            scope: Scope::RexRead,
            is_mutation: false,
            destructive: false,
            kind: OperationKind::ControlMethod("server.version"),
            input_schema: obj_schema(json!({}), &[]),
        },
        OperationSpec {
            name: "server_whoami",
            namespace: "server",
            description: "Inspect how Rex identifies this connection and account.",
            scope: Scope::RexRead,
            is_mutation: false,
            destructive: false,
            kind: OperationKind::ControlMethod("server.whoami"),
            input_schema: obj_schema(json!({}), &[]),
        },
        OperationSpec {
            name: "server_help",
            namespace: "server",
            description: "Fetch the Rex server's live self-documenting API schema catalog (help.all).",
            scope: Scope::RexRead,
            is_mutation: false,
            destructive: false,
            kind: OperationKind::ControlMethod("help.all"),
            input_schema: obj_schema(json!({}), &[]),
        },
        OperationSpec {
            name: "server_reloadConfig",
            namespace: "server",
            description: "Reload the Rex server's configuration file.",
            scope: Scope::RexServerAdmin,
            is_mutation: true,
            destructive: false,
            kind: OperationKind::ControlMethod("server.config_reload"),
            input_schema: obj_schema(json!({}), &[]),
        },
        OperationSpec {
            name: "server_stop",
            namespace: "server",
            description: "Shut the Rex server down (with ifIdle, only when unused).",
            scope: Scope::RexServerAdmin,
            is_mutation: true,
            destructive: true,
            kind: OperationKind::ControlMethod("server.stop"),
            input_schema: obj_schema(json!({ "ifIdle": { "type": "boolean" } }), &[]),
        },
        OperationSpec {
            name: "api_call",
            namespace: "api",
            description: "Forward-compatible escape hatch: call any Rex server API method from server_help by exact method name.",
            scope: Scope::RexServerAdmin,
            is_mutation: true,
            destructive: true,
            kind: OperationKind::Composed,
            input_schema: obj_schema(
                json!({
                    "method": { "type": "string", "description": "Exact Rex control API method name." },
                    "payload": { "type": "object", "description": "Raw snake_case JSON payload." }
                }),
                &["method"],
            ),
        },
    ]
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SearchHit {
    pub name: String,
    pub description: String,
    pub scope: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destructive: Option<bool>,
}

/// Filters and ranks operations permitted by `principal`.
pub fn search_operations(
    ops: &[OperationSpec],
    principal: &Principal,
    query: Option<&str>,
    namespace: Option<&str>,
    limit: Option<usize>,
    here: Value,
) -> Value {
    let permitted: Vec<&OperationSpec> = ops
        .iter()
        .filter(|op| principal.policy.has_scope(op.scope))
        .collect();

    let query_words = query.map(split_words).unwrap_or_default();
    let ns = namespace.map(str::trim).filter(|s| !s.is_empty());

    if query_words.is_empty() && ns.is_none() {
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        for op in &permitted {
            *counts.entry(op.namespace).or_insert(0) += 1;
        }
        let namespaces: Vec<Value> = counts
            .into_iter()
            .map(|(name, tools)| json!({ "name": name, "tools": tools }))
            .collect();
        return json!({
            "instructions": REX_INSTRUCTIONS,
            "here": here,
            "grant": {
                "principal": principal.label,
                "scopes": principal.policy.scopes.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
            },
            "namespaces": namespaces,
        });
    }

    let in_ns: Vec<&OperationSpec> = match ns {
        Some(target) => permitted
            .into_iter()
            .filter(|op| op.namespace == target || op.name.starts_with(&format!("{target}_")))
            .collect(),
        None => permitted,
    };

    let ranked: Vec<&OperationSpec> = if query_words.is_empty() {
        in_ns
    } else {
        let mut scored: Vec<(usize, usize, &OperationSpec)> = in_ns
            .into_iter()
            .enumerate()
            .filter_map(|(idx, op)| {
                let name_words = split_words(op.name);
                let desc_words = split_words(op.description);
                let score: usize = query_words
                    .iter()
                    .map(|qw| {
                        if name_words.iter().any(|w| w.starts_with(qw)) {
                            2
                        } else if desc_words.iter().any(|w| w.starts_with(qw)) {
                            1
                        } else {
                            0
                        }
                    })
                    .sum();
                (score > 0).then_some((score, idx, op))
            })
            .collect();
        scored.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
        scored.into_iter().map(|(_, _, op)| op).collect()
    };

    let total = ranked.len();
    let cap = limit.unwrap_or(DEFAULT_SEARCH_LIMIT).max(1);
    let tools: Vec<SearchHit> = ranked
        .into_iter()
        .take(cap)
        .map(|op| SearchHit {
            name: op.tool_name(),
            description: op.description.to_owned(),
            scope: op.scope.as_str().to_owned(),
            destructive: op.destructive.then_some(true),
        })
        .collect();
    json!({ "tools": tools, "total": total })
}

pub fn describe_operation(ops: &[OperationSpec], principal: &Principal, name: &str) -> Value {
    let bare = name.strip_prefix("rex_").unwrap_or(name);
    let Some(op) = ops.iter().find(|o| o.name == bare) else {
        return json!({ "error": format!("unknown tool `{name}`") });
    };
    if !principal.policy.has_scope(op.scope) {
        return json!({
            "error": format!("PolicyDenied: `{name}` requires scope `{}`", op.scope)
        });
    }
    json!({
        "name": op.tool_name(),
        "namespace": op.namespace,
        "description": op.description,
        "scope": op.scope.as_str(),
        "readOnly": op.read_only(),
        "openWorld": op.open_world(),
        "destructive": op.destructive,
        "inputSchema": op.input_schema,
    })
}

fn split_words(text: &str) -> Vec<String> {
    let mut spaced = String::with_capacity(text.len() + 8);
    let mut prev_lower = false;
    for ch in text.chars() {
        if ch.is_ascii_uppercase() && prev_lower {
            spaced.push(' ');
        }
        spaced.push(ch.to_ascii_lowercase());
        prev_lower = ch.is_ascii_lowercase();
    }
    spaced
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_owned)
        .collect()
}
