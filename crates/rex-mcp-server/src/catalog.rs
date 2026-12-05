use std::collections::BTreeMap;
use std::sync::LazyLock;

use rex_policy::{Principal, Scope};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::error::{COMMON_ERRORS, ErrorCode, REX_API_ERRORS, ToolError};
use crate::schema;
use crate::tools::RexTool;

pub const DEFAULT_SEARCH_LIMIT: usize = 8;

/// What every agent is told, in both modes.
macro_rules! common_instructions {
    () => {
        r#"Rex MCP drives Rex, a terminal multiplexer, here and on other Rex hosts. Use it, not the `rex` CLI.

Rex's words: a session is a workspace, a window a tab, a block a pane, a terminal a block that runs a shell or a program, a layer a floating pane, and a label the name any of them shows (renaming is setLabel). Tools are rex_<namespace>_<operation>: panes are rex_blocks_* (splitBeside, close, zoom, move, setLabel), tabs rex_windows_* (create, close, setLabel), what runs in a pane and the files on its machine rex_terminals_* (run, writeLine, sendKeys, readTail, waitForOutput, readFile, listDir), and what a session holds rex_sessions_view and rex_sessions_listBlocks (with details: true, each pane's cwd and program).

- rex_search({}) lists the tools you may use and returns `here`, your own session and pane. Leave out sessionId for your own session. IDs also take a label or an ID's end.
- rex_terminals_run runs a command in a new pane and returns its exit code and output. A pane started on a program closes when it exits.
- For a program that keeps running or reads input, rex_terminals_writeLine returns a markId: pass it as `since` to rex_terminals_waitForOutput so only new output matches. Waits take timeoutMs and return { timedOut: true } rather than failing.
- readFile and listDir resolve relative paths in the named pane's folder. rex_terminals_sendKeys presses keys such as ctrl+c. rex_tunnels_fetch sends HTTP to a port on the Rex machine.
- Errors start with a stable code. ApprovalRequired: give the user its approvalId and call rex_approvals_wait; never retry the call.
- Pass `host` to reach another Rex host. To run another agent, use rex_agents_start, rex_agents_act and rex_agents_waitFor rather than reading its screen or polling its files."#
    };
}

/// The instructions in Code Mode, where the operations are functions inside `rex_execute`.
pub const REX_INSTRUCTIONS: &str = concat!(
    common_instructions!(),
    r#"

Code Mode: rex_search, rex_describe and rex_execute are the only tools. Call every other operation inside a rex_execute script, as `await tools.rex_terminals_run({ script: "cargo test", timeoutMs: 600000 })`; one script can make several calls and return just what you need. `here` is your location and `sleep(ms)` pauses. A failed call throws a RexToolError with `e.code`. rex_describe gives a tool's schema."#
);

/// The instructions in tools mode, where every operation is its own tool.
pub const TOOLS_INSTRUCTIONS: &str = common_instructions!();

/// The instructions for a server in Code Mode or in tools mode.
pub fn instructions(code_mode: bool) -> &'static str {
    if code_mode {
        REX_INSTRUCTIONS
    } else {
        TOOLS_INSTRUCTIONS
    }
}

/// What an unknown tool name is told: the short form of the instructions' "Names".
pub(crate) const NAMING_HINT: &str = "Tools use Rex's words: a pane is a block (rex_blocks_*), a \
    tab is a window (rex_windows_*), and a terminal is a block that runs a program \
    (rex_terminals_*, which also reads the files on its machine); renaming any of them is \
    setLabel, and rex_sessions_view lists a session's tabs and their panes. rex_search({}) \
    lists the tools you may use.";

/// The error for a tool name that isn't one: `unknown tool `x`; did you mean `y`?`, then what
/// Rex calls things.
pub(crate) fn unknown_name(what: &str, name: &str, near: &[&str]) -> String {
    let suggestion = crate::suggest::did_you_mean(near);
    let end = if suggestion.is_empty() { "." } else { "" };
    format!("unknown {what} `{name}`{suggestion}{end} {NAMING_HINT}")
}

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
    /// Takes a session that the call may leave out: the session of the block the call names,
    /// or the caller's own (`here`) on the local host.
    pub session_default: bool,
    /// Takes a pane that the call may leave out: the caller's own (`here`), when the call is
    /// on its session on the local host. A file tool only reads through the pane.
    pub block_default: bool,
    /// Returns Rex's response, with camelCase copies of its ID fields.
    pub passthrough: bool,
    validate: fn(&Map<String, Value>) -> Result<(), ToolError>,
}

/// What a `sessionId` the call may leave out defaults to.
pub const SESSION_DEFAULT_NOTE: &str = "Optional: defaults to the session of the block this call names, or else to your own session (`here`) on the local host.";

/// Operations whose session must always be named, because it is the thing they act on.
const SESSION_NAMED: &[&str] = &["sessions_destroy"];

/// The operations whose pane only says which machine and directory a path is on.
const BLOCK_DEFAULTS: &[&str] = &["terminals_readFile", "terminals_listDir"];

const BLOCK_DEFAULT_NOTE: &str =
    "Leave it out to use your own pane (`here.blockId`) when you're in this session.";

/// Makes `blockId` optional for the operations in [`BLOCK_DEFAULTS`].
fn relax_block(name: &str, schema: &mut Value) -> bool {
    if !BLOCK_DEFAULTS.contains(&name) {
        return false;
    }
    if let Some(required) = schema["required"].as_array_mut() {
        required.retain(|key| key != "blockId");
        if required.is_empty() {
            schema.as_object_mut().map(|o| o.remove("required"));
        }
    }
    let property = &mut schema["properties"]["blockId"];
    let described = property["description"].as_str().unwrap_or_default();
    property["description"] = json!(
        format!("{described} {BLOCK_DEFAULT_NOTE}")
            .trim()
            .to_owned()
    );
    true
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
        let passthrough = std::any::TypeId::of::<T::Output>()
            == std::any::TypeId::of::<schema::RexResponse>()
            // The escape hatch returns exactly what Rex sent.
            && T::NAME != "api_call";
        // A tool that returns Rex's response advertises Rex's own schema for it.
        if passthrough
            && let Some(method) = result_method(T::NAME, T::KIND)
            && let Some(rex_schema) = rex_output_schema(&method)
        {
            output_schema = rex_schema;
            if T::NAME == "blocks_close" {
                already_closed(&mut output_schema);
            }
        }
        if T::NAME == "api_call" {
            output_schema["description"] =
                json!("Rex's response, unchanged, with snake_case fields such as `block_ids`.");
        }
        // MCP requires an object root; unions of objects are objects too.
        if T::STRUCTURED && output_schema.get("type").is_none() {
            output_schema["type"] = json!("object");
        }
        let mut input_schema = schema::input_schema::<T::Input>();
        let session_default = relax_session(T::NAME, &mut input_schema);
        let block_default = relax_block(T::NAME, &mut input_schema);
        OperationSpec {
            name: T::NAME,
            namespace: T::NAME.split('_').next().unwrap_or(T::NAME),
            description: T::DESCRIPTION,
            scope: T::SCOPE,
            is_mutation: T::MUTATION,
            destructive: T::DESTRUCTIVE,
            kind: T::KIND,
            input_schema,
            output_schema,
            errors,
            specific_errors: T::ERRORS.to_vec(),
            rex_api: T::REX_API,
            structured: T::STRUCTURED,
            session_default,
            block_default,
            passthrough,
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
                | "terminals_restart"
                | "agents_start"
                | "agents_act"
                | "terminals_sendKeys"
                | "layers_create"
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

/// The Rex method whose response a tool returns unchanged, if it returns one method's response.
fn result_method(name: &str, kind: OperationKind) -> Option<String> {
    match kind {
        OperationKind::ControlMethod(method) => Some(method.to_owned()),
        OperationKind::BlockMethod(method) => Some(format!("{TERMINAL_METHODS}.{method}")),
        OperationKind::Composed => match name {
            "blocks_splitBeside" => Some("session.new_split".to_owned()),
            "windows_create" => Some("session.new_window".to_owned()),
            "sessions_create" => Some("session.create".to_owned()),
            "layers_create" => Some("session.new_layer".to_owned()),
            "hosts_put" => Some("hosts.put".to_owned()),
            "blocks_move" => Some("session.move_block".to_owned()),
            _ => None,
        },
    }
}

/// The namespace of the terminal block's methods.
const TERMINAL_METHODS: &str = "com.superlogical.terminal";

/// A snapshot of the output schemas Rex's `help.all` reports, refreshed with
/// `scripts/update-rex-schemas.sh`.
static REX_OUTPUT_SCHEMAS: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../schemas/rex-output-schemas.json"))
        .expect("the Rex output schema snapshot is valid JSON")
});

/// Makes a required `sessionId` optional where the dispatcher can find it, and says how.
/// Returns whether it did.
fn relax_session(name: &str, schema: &mut Value) -> bool {
    if SESSION_NAMED.contains(&name) {
        return false;
    }
    let Some(required) = schema["required"].as_array_mut() else {
        return false;
    };
    let before = required.len();
    required.retain(|key| key != "sessionId");
    if required.len() == before {
        return false;
    }
    if required.is_empty() {
        schema.as_object_mut().map(|o| o.remove("required"));
    }
    let property = &mut schema["properties"]["sessionId"];
    let described = property["description"].as_str().unwrap_or_default();
    property["description"] = json!(
        format!("{described} {SESSION_DEFAULT_NOTE}")
            .trim()
            .to_owned()
    );
    true
}

/// `blocks_close` answers for a pane its grant started on a program after the pane closed on
/// exit, with `{ block_id, already_closed: true }` and no `revision`, as Rex didn't close it.
fn already_closed(schema: &mut Value) {
    schema["properties"]["already_closed"] = json!({
        "type": "boolean",
        "const": true,
        "description": "Present when the pane had already closed itself as its program exited; \
                        `revision` is then left out.",
    });
    if let Some(required) = schema["required"].as_array_mut() {
        required.retain(|key| key != "revision");
    }
    let described = schema["description"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    schema["description"] = json!(format!(
        "{described} Or, for a pane you started on a program that closed itself when the \
         program exited, `{{ block_id, already_closed: true }}`."
    ));
}

/// Rex's output schema for `method`, opened up for fields newer Rex versions add.
fn rex_output_schema(method: &str) -> Option<Value> {
    let snapshot = &*REX_OUTPUT_SCHEMAS;
    let mut schema = snapshot["methods"].get(method)?.clone();
    allow_new_fields(&mut schema);
    let defs = match schema.as_object_mut() {
        Some(obj) => obj
            .remove("$defs")
            .or_else(|| obj.remove("definitions"))
            .unwrap_or(Value::Null),
        None => Value::Null,
    };
    schema.as_object_mut()?.remove("$schema");
    inline_refs(&mut schema, &defs, &mut Vec::new());
    let version = snapshot["rex_version"].as_str().unwrap_or("unknown");
    schema["description"] = json!(format!(
        "Rex's `{method}` response with snake_case fields, plus a camelCase copy of each ID field (`sessionId` for `session_id`, `blockIds` for `block_ids`) at the top level and in the objects of top-level lists (as of Rex {version}; newer versions may add fields)."
    ));
    Some(schema)
}

/// Replaces each local `$ref` with the definition it names, since some MCP clients can't follow
/// references. A definition that contains itself, such as a layout tree, is written out once
/// and then described in words.
fn inline_refs(value: &mut Value, defs: &Value, open: &mut Vec<String>) {
    match value {
        Value::Object(obj) => {
            if let Some(name) = obj
                .get("$ref")
                .and_then(Value::as_str)
                .and_then(|r| r.rsplit('/').next())
                .map(str::to_owned)
            {
                obj.remove("$ref");
                if open.contains(&name) {
                    obj.insert(
                        "description".into(),
                        json!(format!("Another {name}, with the same fields.")),
                    );
                    return;
                }
                if let Some(Value::Object(def)) = defs.get(&name) {
                    for (key, field) in def {
                        obj.entry(key.clone()).or_insert_with(|| field.clone());
                    }
                }
                open.push(name);
                obj.values_mut().for_each(|v| inline_refs(v, defs, open));
                open.pop();
                return;
            }
            obj.values_mut().for_each(|v| inline_refs(v, defs, open));
        }
        Value::Array(items) => items.iter_mut().for_each(|v| inline_refs(v, defs, open)),
        _ => {}
    }
}

/// Removes `additionalProperties: false` at every depth: Rex closes its schemas, but a newer Rex
/// may add fields, and rex-mcp passes them through.
fn allow_new_fields(value: &mut Value) {
    match value {
        Value::Object(obj) => {
            if obj.get("additionalProperties") == Some(&Value::Bool(false)) {
                obj.remove("additionalProperties");
            }
            obj.values_mut().for_each(allow_new_fields);
        }
        Value::Array(items) => items.iter_mut().for_each(allow_new_fields),
        _ => {}
    }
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
    let ns = namespace
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(crate::aliases::namespace);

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
            "server": { "name": "rex-mcp", "version": env!("CARGO_PKG_VERSION") },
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
    // `rex.blocks.close` and `blocks.close` are how a script writes `rex_blocks_close`.
    let dotted = name
        .strip_prefix("tools.")
        .or_else(|| name.strip_prefix("rex."))
        .unwrap_or(name)
        .replace('.', "_");
    let bare = dotted.strip_prefix("rex_").unwrap_or(&dotted);
    let aliased = crate::aliases::resolve(bare, |n| ops.iter().any(|o| o.name == n));
    let bare = aliased.as_deref().unwrap_or(bare);
    let Some(op) = ops.iter().find(|o| o.name == bare) else {
        let near = crate::suggest::similar_tool(
            bare,
            ops.iter()
                .filter(|o| principal.policy.has_scope(o.scope))
                .map(|o| o.name),
        );
        let near: Vec<String> = near.iter().map(|n| format!("rex_{n}")).collect();
        let near: Vec<&str> = near.iter().map(String::as_str).collect();
        return json!({
            "error": unknown_name("tool", name, &near)
        });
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
        OperationKind::Composed => {
            if let Some(method) = result_method(op.name, op.kind) {
                desc["rexMethod"] = json!(method);
            }
        }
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
