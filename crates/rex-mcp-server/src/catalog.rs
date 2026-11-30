use std::collections::BTreeMap;
use std::sync::LazyLock;

use rex_policy::{Principal, Scope};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::error::{COMMON_ERRORS, ErrorCode, REX_API_ERRORS, ToolError};
use crate::schema;
use crate::tools::RexTool;

pub const DEFAULT_SEARCH_LIMIT: usize = 8;

pub const REX_INSTRUCTIONS: &str = r#"Rex MCP controls Rex sessions (workspaces), windows (tabs), blocks (panes/terminals), layers (floating panes), clients, and events across local and remote Rex hosts.

Workflow:
1. Call rex_search({}) first to get `here` ({ sessionId, blockId }) and available namespaces/tools allowed by your grant.
2. In Code Mode, use rex_execute to combine search, split, writeLine, waitForOutput, and readTail in one script — returning only the summary you need.
3. sessionId, blockId, anchorId and windowId take a full ID, a label, or the end of an ID (a window also takes its position, such as 2); blocks and windows are looked up in the call's session.
4. Pass `host` (e.g. "z" or a server URL) on any operation to target another Rex host when your grant allows it; omit `host` for the local Rex server.
5. To run a command and get its exit code and output, call rex_terminals_run: one call opens a pane, waits for the exit, reads the output and closes the pane. For an interactive program or a terminal that's already open: rex_terminals_writeLine records a mark before typing and returns { markId }; pass { since: markId } to rex_terminals_waitForOutput so old scrollback and the typed command never false-match.
6. Waits (waitForOutput, waitForQuiet, waitForExit, events_waitFor) require timeoutMs and resolve to { timedOut: true } or { timedOut: false, match | quiet | exit | event }.
7. Failures carry a stable error code. In Code Mode they throw a RexToolError: switch on `e.code` (also `e._tag`), e.g. RexSessionNotFound, RexTerminalExited, RexConnectionLost, PolicyDenied; `e.message` starts with "<code>: ". In tools mode the error text starts with the same prefix. rex_describe lists each tool's outputSchema and error codes.
8. ApprovalRequired: {approvalId, ...} means your grant may ask the user. Tell the user the approvalId, then call rex_approvals_wait({ approvalId, timeoutMs }); it runs the original call once if approved. Never retry the original call.
9. rex_terminals_follow tails output incrementally (pass back its cursor); rex_tunnels_fetch sends HTTP to a port on the Rex machine, e.g. a dev server started in a terminal."#;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperationKind {
    /// Direct Rex control API method (payload passed in snake_case).
    ControlMethod(&'static str),
    /// Block method invoked through `block.method` with short name (e.g. `write`, `process`).
    BlockMethod(&'static str),
    /// Custom high-level composed operation handled in `dispatch.rs`.
    Composed,
}

/// A catalog entry, built once from a [`RexTool`] definition.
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
    /// JSON Schema of the arguments, generated from the tool's input type.
    pub input_schema: Value,
    /// JSON Schema of a successful result, generated from the tool's output type.
    pub output_schema: Value,
    /// Every code this tool can fail with.
    pub errors: Vec<ErrorCode>,
    /// The codes particular to this tool, without the shared groups.
    pub specific_errors: Vec<ErrorCode>,
    /// Calls Rex's API, so it can also fail with every code in [`REX_API_ERRORS`].
    pub rex_api: bool,
    /// Results are small objects that always travel as `structuredContent`, so `tools/list`
    /// can advertise `output_schema`.
    pub structured: bool,
    validate: fn(&Map<String, Value>) -> Result<(), ToolError>,
}

impl OperationSpec {
    pub(crate) fn of<T: RexTool>() -> Self {
        // Tool-specific codes first, then Rex's own, then the ones every tool shares.
        let mut errors: Vec<ErrorCode> = Vec::new();
        let rex_api = if T::REX_API { REX_API_ERRORS } else { &[] };
        for code in T::ERRORS.iter().chain(rex_api).chain(COMMON_ERRORS) {
            if !errors.contains(code) {
                errors.push(*code);
            }
        }
        let mut output_schema = schema::output_schema::<T::Output>();
        // MCP requires an object root; unions of objects are objects too.
        if T::STRUCTURED && output_schema.get("type").is_none() {
            output_schema["type"] = json!("object");
        }
        OperationSpec {
            name: T::NAME,
            namespace: T::NAME.split('_').next().unwrap_or(T::NAME),
            description: T::DESCRIPTION,
            scope: T::SCOPE,
            is_mutation: T::MUTATION,
            destructive: T::DESTRUCTIVE,
            kind: T::KIND,
            input_schema: schema::input_schema::<T::Input>(),
            output_schema,
            errors,
            specific_errors: T::ERRORS.to_vec(),
            rex_api: T::REX_API,
            structured: T::STRUCTURED,
            validate: |args| crate::tools::parse_input::<T>(args).map(drop),
        }
    }

    /// Checks `args` against the tool's input type.
    pub fn validate(&self, args: &Map<String, Value>) -> Result<(), ToolError> {
        (self.validate)(args)
    }

    pub fn requires(&self, field: &str) -> bool {
        self.input_schema["required"]
            .as_array()
            .is_some_and(|keys| keys.iter().any(|k| k == field))
    }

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
                | "terminals_run"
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

    /// `{ code, description }` for each error code, for `rex_describe`.
    pub fn error_docs(&self) -> Vec<Value> {
        self.errors
            .iter()
            .map(|c| json!({ "code": c.as_str(), "description": c.description() }))
            .collect()
    }

    /// The error groups this tool shares with others, by name: see [`shared_error_docs`].
    pub fn shared_error_groups(&self) -> Vec<&'static str> {
        let mut groups = Vec::with_capacity(2);
        if self.rex_api {
            groups.push(REX_API_GROUP);
        }
        groups.push(COMMON_GROUP);
        groups
    }
}

/// Codes every Rex API tool can fail with.
pub const REX_API_GROUP: &str = "rexApi";
/// Codes every tool can fail with: policy, approvals, input and connection failures.
pub const COMMON_GROUP: &str = "common";

fn error_list(codes: &[ErrorCode]) -> Vec<Value> {
    codes
        .iter()
        .map(|c| json!({ "code": c.as_str(), "description": c.description() }))
        .collect()
}

/// `{ group: [{ code, description }] }` for the error groups named by
/// [`OperationSpec::shared_error_groups`], listed once per `rex_describe` response.
pub fn shared_error_docs() -> Value {
    json!({
        REX_API_GROUP: error_list(REX_API_ERRORS),
        COMMON_GROUP: error_list(COMMON_ERRORS),
    })
}

static CATALOG: LazyLock<Vec<OperationSpec>> = LazyLock::new(crate::tools::catalog_specs);

/// Complete policy-annotated Rex operation catalog exposed via Code Mode and Tools mode.
/// Schemas are generated once per process.
pub fn build_catalog() -> Vec<OperationSpec> {
    CATALOG.clone()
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

/// Describes one tool. `errors` lists every code it can fail with. With `compact`, it lists only
/// the tool's own codes and `sharedErrors` names the groups whose codes it also shares, which
/// the caller lists once (see [`shared_error_docs`]).
pub fn describe_operation(
    ops: &[OperationSpec],
    principal: &Principal,
    name: &str,
    compact: bool,
) -> Value {
    let bare = name.strip_prefix("rex_").unwrap_or(name);
    let Some(op) = ops.iter().find(|o| o.name == bare) else {
        return json!({ "error": format!("unknown tool `{name}`") });
    };
    if !principal.policy.has_scope(op.scope) {
        return json!({
            "error": format!("PolicyDenied: `{name}` requires scope `{}`", op.scope)
        });
    }
    let mut desc = json!({
        "name": op.tool_name(),
        "namespace": op.namespace,
        "description": op.description,
        "scope": op.scope.as_str(),
        "readOnly": op.read_only(),
        "openWorld": op.open_world(),
        "destructive": op.destructive,
        "inputSchema": op.input_schema,
        "outputSchema": op.output_schema,
        "errors": if compact { error_list(&op.specific_errors) } else { op.error_docs() },
    });
    if compact {
        desc["sharedErrors"] = json!(op.shared_error_groups());
    }
    // Passthrough results are Rex's own; point at the schema `rex_server_help` reports.
    match op.kind {
        OperationKind::ControlMethod(method) => desc["rexMethod"] = json!(method),
        OperationKind::BlockMethod(method) => desc["rexBlockMethod"] = json!(method),
        OperationKind::Composed => {}
    }
    desc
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
