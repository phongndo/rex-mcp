use std::borrow::Cow;
use std::sync::Arc;
use std::time::Duration;

use rex_auth::VerifiedCredential;
use rex_client::{AmbientContext, RexRuntimePool};
use rex_codemode::{CodeModeEngine, CodeModeLimits, DjsCodeModeEngine};
use rex_policy::{PolicyEngine, Principal};
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, Implementation,
    JsonObject, ListToolsResult, MetaObject, PaginatedRequestParams, ProgressNotificationParam,
    ServerCapabilities, ServerConfig, Tool, ToolAnnotations,
};
use rmcp::service::RequestContext;
use rmcp::{ErrorData as McpError, RoleServer, ServerHandler};
use serde_json::{Value, json};

use crate::catalog::{OperationSpec, build_catalog};
use crate::dispatch::RexDispatcher;
use crate::error::{ErrorCode, ToolError, error_schema};
use crate::schema;
use crate::tools::{
    CallArgs, DescribeArgs, EXECUTE_ERRORS, ExecuteArgs, ExecuteResult, MAX_CALLS, SearchArgs,
};
use crate::webhooks::WebhookBroker;

/// `_meta` key on a tool listing: the codes the tool can fail with.
pub const META_ERRORS: &str = "rex-mcp/errors";
/// `_meta` key on a tool listing: the result schema, when it is not advertised as `outputSchema`.
pub const META_RESULT_SCHEMA: &str = "rex-mcp/resultSchema";
/// `_meta` key on a failed call result: the tagged error object.
pub const META_ERROR: &str = "rex-mcp/error";

const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExposureMode {
    /// Exposes `rex_search`, `rex_describe`, and `rex_execute` (embedded `djs` JS/TS sandbox).
    CodeMode,
    /// Exposes `rex_search` plus every policy-permitted `rex_*` operation as native MCP tools.
    Tools,
}

#[derive(Clone)]
pub struct RexMcpHandler {
    mode: ExposureMode,
    pool: Arc<RexRuntimePool>,
    catalog: Arc<Vec<OperationSpec>>,
    policy: PolicyEngine,
    default_principal: Principal,
    ambient: AmbientContext,
    codemode: Arc<dyn CodeModeEngine>,
    webhooks: WebhookBroker,
    files: crate::files::FileTransfers,
    forwards: crate::tunnels::Forwards,
    launched: crate::launched::Launched,
    approvals: Option<rex_auth::AuthStore>,
}

impl RexMcpHandler {
    pub fn new(
        mode: ExposureMode,
        pool: Arc<RexRuntimePool>,
        policy: PolicyEngine,
        default_principal: Principal,
        ambient: AmbientContext,
    ) -> Self {
        Self {
            mode,
            pool,
            catalog: Arc::new(build_catalog()),
            policy,
            default_principal,
            ambient,
            codemode: Arc::new(DjsCodeModeEngine::new()),
            webhooks: WebhookBroker::default(),
            files: crate::files::FileTransfers::default(),
            forwards: crate::tunnels::Forwards::default(),
            launched: crate::launched::Launched::default(),
            approvals: None,
        }
    }

    pub fn with_webhooks(mut self, webhooks: WebhookBroker) -> Self {
        self.webhooks = webhooks;
        self
    }

    /// Lets grants whose policy has `approvals` turn denials into requests stored in `store`.
    pub fn with_approvals(mut self, store: rex_auth::AuthStore) -> Self {
        self.approvals = Some(store);
        self
    }

    pub fn webhooks(&self) -> &WebhookBroker {
        &self.webhooks
    }

    fn principal_from_context(&self, ctx: &RequestContext<RoleServer>) -> Principal {
        ctx.extensions
            .get::<axum::http::request::Parts>()
            .and_then(|parts| parts.extensions.get::<Principal>())
            .cloned()
            .unwrap_or_else(|| self.default_principal.clone())
    }

    fn dispatcher_for(&self, principal: Principal) -> RexDispatcher {
        RexDispatcher::with_file_transfers(
            self.pool.clone(),
            self.catalog.clone(),
            self.policy.clone(),
            principal,
            self.ambient.clone(),
            self.webhooks.clone(),
            self.files.clone(),
        )
        .with_forwards(self.forwards.clone())
        .with_launched(self.launched.clone())
        .with_approvals(self.approvals.clone())
    }

    fn tools_for_principal(&self, principal: &Principal) -> Vec<Tool> {
        let mut tools = vec![rex_search_tool()];
        match self.mode {
            ExposureMode::CodeMode => {
                tools.push(rex_describe_tool());
                tools.push(rex_call_tool(&self.catalog, principal));
                tools.push(rex_execute_tool(&self.catalog, principal));
            }
            ExposureMode::Tools => {
                for op in self.catalog.iter() {
                    if !principal.policy.has_scope(op.scope) {
                        continue;
                    }
                    let mut tool = Tool::new(
                        Cow::Owned(op.tool_name()),
                        Cow::Borrowed(op.description),
                        json_object(op.input_schema.clone()),
                    );
                    let ann = ToolAnnotations::new()
                        .read_only(op.read_only())
                        .destructive(op.destructive)
                        .open_world(op.open_world());
                    tool.annotations = Some(ann);
                    // Strict clients reject a result without conforming structuredContent, so
                    // only tools whose results always carry it advertise outputSchema.
                    let result_schema = if op.structured {
                        tool.output_schema = Some(json_object(op.output_schema.clone()));
                        None
                    } else {
                        Some(op.output_schema.clone())
                    };
                    tool.meta = Some(tool_meta(&op.errors, result_schema));
                    tools.push(tool);
                }
            }
        }
        tools
    }
}

impl ServerHandler for RexMcpHandler {
    fn get_info(&self) -> ServerConfig {
        let mut cfg = ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_instructions(crate::catalog::instructions(
                self.mode == ExposureMode::CodeMode,
            ));
        cfg.server_info = Implementation::new("rex-mcp", env!("CARGO_PKG_VERSION"));
        cfg
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        let principal = self.principal_from_context(&context);
        let tools = self.tools_for_principal(&principal);
        Ok(ListToolsResult::with_all_items(tools))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let principal = self.principal_from_context(&context);
        let credential = context
            .extensions
            .get::<axum::http::request::Parts>()
            .and_then(|parts| parts.extensions.get::<VerifiedCredential>())
            .cloned();
        let dispatcher = self.dispatcher_for(principal).with_credential(credential);
        let args = Value::Object(request.arguments.unwrap_or_default());
        let name = request.name.as_ref();
        let _heartbeat = start_progress_heartbeat(&context, name);

        let structured = self.mode == ExposureMode::Tools
            && self
                .catalog
                .iter()
                .any(|op| op.structured && op.tool_name() == name);
        let span = crate::trace::Span::start("mcp", name, &args);
        let result = self.run_tool(name, args, &dispatcher).await;
        let call_result = match &result {
            Ok(val) => bounded_result(val.clone(), structured),
            Err(error) => error_result(error),
        };
        if let Some(mut span) = span {
            // What the client receives: the text content, plus structuredContent when present.
            let text: usize = call_result
                .content
                .iter()
                .filter_map(|c| c.as_text().map(|t| t.text.len()))
                .sum();
            let structured_bytes = call_result
                .structured_content
                .as_ref()
                .map_or(0, |v| serde_json::to_vec(v).map_or(0, |v| v.len()));
            span.set("textBytes", json!(text));
            span.set("structuredBytes", json!(structured_bytes));
            if name == "rex_execute"
                && let Ok(val) = &result
            {
                span.set("toolCalls", val["toolCalls"].clone());
            }
            match &result {
                Ok(_) => span.finish(Ok(text + structured_bytes)),
                Err(error) => span.finish(Err(error)),
            }
        }
        Ok(call_result.into())
    }
}

impl RexMcpHandler {
    async fn run_tool(
        &self,
        name: &str,
        args: Value,
        dispatcher: &RexDispatcher,
    ) -> Result<Value, ToolError> {
        let invalid = |e: serde_json::Error| ToolError::invalid_input(format!("{name}: {e}"));
        match name {
            "rex_search" => {
                let mut found = dispatcher.run_search(args).await?;
                if let Some(text) = found.get_mut("instructions") {
                    *text = json!(crate::catalog::instructions(
                        self.mode == ExposureMode::CodeMode
                    ));
                }
                Ok(found)
            }
            "rex_describe" if self.mode == ExposureMode::CodeMode => {
                let args: DescribeArgs = serde_json::from_value(args).map_err(invalid)?;
                let mut names = args
                    .names
                    .or(args.name.map(|n| vec![n]))
                    .unwrap_or_default();
                if names.is_empty() && args.code.is_some() {
                    return Err(ToolError::invalid_input(
                        "rex_describe describes tools and runs nothing: to run a script, call rex_execute({ code })",
                    ));
                }
                // A search sent here describes what it finds.
                if names.is_empty() && (args.query.is_some() || args.namespace.is_some()) {
                    let found = dispatcher
                        .run_search(json!({ "query": args.query, "namespace": args.namespace }))
                        .await?;
                    names = found["tools"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|t| t["name"].as_str().map(str::to_owned))
                        .collect();
                }
                if names.is_empty() {
                    return Err(ToolError::invalid_input(
                        "rex_describe: pass `name` or `names`, such as { names: [\"rex_terminals_run\"] }; rex_search lists the tools",
                    ));
                }
                let descriptions: Vec<Value> = names
                    .iter()
                    .map(|n| dispatcher.run_describe_compact(n))
                    .collect();
                Ok(json!({
                    "tools": descriptions,
                    "sharedErrors": crate::catalog::shared_error_docs(),
                }))
            }
            "rex_execute" if self.mode == ExposureMode::CodeMode => {
                let args: ExecuteArgs = serde_json::from_value(args).map_err(invalid)?;
                let mut limits = CodeModeLimits::default();
                if let Some(ms) = args.timeout_ms {
                    limits.timeout = ms.duration();
                }
                let here = dispatcher.resolve_here().await;
                let out = self
                    .codemode
                    .execute(&args.code, here, limits, Arc::new(dispatcher.clone()))
                    .await?;
                serde_json::to_value(ExecuteResult {
                    value: out.value,
                    console: out.console,
                    wall_time_ms: out.wall_time_ms,
                    tool_calls: out.tool_calls,
                })
                .map_err(|e| ToolError::internal(e.to_string()))
            }
            "rex_call" if self.mode == ExposureMode::CodeMode => {
                let args: CallArgs = serde_json::from_value(args).map_err(invalid)?;
                run_calls(args, dispatcher).await
            }
            other if self.mode == ExposureMode::Tools => dispatcher.dispatch(other, args).await,
            _ => Err(ToolError::invalid_input(
                "tool is unavailable in this exposure mode",
            )),
        }
    }
}

fn tool_meta(errors: &[ErrorCode], result_schema: Option<Value>) -> MetaObject {
    let mut meta = JsonObject::new();
    meta.insert(
        META_ERRORS.into(),
        json!(errors.iter().map(|c| c.as_str()).collect::<Vec<_>>()),
    );
    if let Some(schema) = result_schema {
        meta.insert(META_RESULT_SCHEMA.into(), schema);
    }
    MetaObject(meta)
}

/// A failed call: the `Code: message` text, plus the tagged error object in `_meta` so clients
/// can branch on the code without parsing text. `structuredContent` is left out because strict
/// clients validate it against the tool's success `outputSchema`.
fn error_result(error: &ToolError) -> CallToolResult {
    let mut message = error.to_string();
    if message.len() > MAX_DUPLICATED_RESULT_BYTES {
        let mut end = MAX_DUPLICATED_RESULT_BYTES;
        while !message.is_char_boundary(end) {
            end -= 1;
        }
        message.truncate(end);
        message.push_str("… [truncated]");
    }
    let mut result = CallToolResult::error(vec![ContentBlock::text(message.clone())]);
    let mut tagged = error.to_json();
    // Details can echo caller input (a mark ID, a URL); keep the code, drop what does not fit.
    if serde_json::to_vec(&tagged).map_or(true, |v| v.len() > MAX_DUPLICATED_RESULT_BYTES) {
        tagged = json!({
            "_tag": error.code.as_str(),
            "code": error.code.as_str(),
            "message": message,
            "detailsTruncated": true,
        });
    }
    let mut meta = JsonObject::new();
    meta.insert(META_ERROR.into(), tagged);
    result.meta = Some(MetaObject(meta));
    result
}

// rmcp's standard stdio and SSE clients accept 16 MiB per response.
// Reserve space for the MCP envelopes, SSE fields, and JSON-RPC IDs.
const MAX_RESULT_BYTES: usize = 15 * 1024 * 1024;
// Keep both MCP representations for small results. Larger payloads travel once as text.
const MAX_DUPLICATED_RESULT_BYTES: usize = 64 * 1024;

/// Encodes a successful result. `structured` results always carry `structuredContent` (their
/// tool advertises an `outputSchema`); others carry it only while small.
fn bounded_result(val: Value, structured: bool) -> CallToolResult {
    struct Buffer(Vec<u8>);
    impl std::io::Write for Buffer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if bytes.len() > MAX_RESULT_BYTES - self.0.len() {
                return Err(std::io::Error::other("MCP result too large"));
            }
            self.0.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let too_large = || {
        error_result(&ToolError::new(
            ErrorCode::RexTransferTooLarge,
            "result exceeds the MCP message budget. For files, use readFile with chunkBytes and base64; in Code Mode return smaller results.",
        ))
    };
    let mut output = Buffer(Vec::new());
    if serde_json::to_writer(&mut output, &val).is_err() {
        return too_large();
    }
    let text = String::from_utf8(output.0).expect("serde_json emits UTF-8");
    // The text content is an embedded JSON string; quotes and backslashes are escaped again.
    // A structured result also travels a second time, unescaped, as structuredContent.
    let escaped_len = || text.len() + text.bytes().filter(|b| matches!(b, b'"' | b'\\')).count();
    if structured {
        if escaped_len() + text.len() > MAX_RESULT_BYTES {
            return too_large();
        }
    } else if text.len() > MAX_RESULT_BYTES / 2 && escaped_len() > MAX_RESULT_BYTES {
        return too_large();
    }
    let include_structured =
        val.is_object() && (structured || text.len() <= MAX_DUPLICATED_RESULT_BYTES);
    let mut result = CallToolResult::success(vec![ContentBlock::text(text)]);
    if include_structured {
        result.structured_content = Some(val);
    }
    result
}

fn is_long_running_tool(name: &str) -> bool {
    matches!(
        name.strip_prefix("rex_").unwrap_or(name),
        "execute"
            | "terminals_readFile"
            | "terminals_pasteFiles"
            | "terminals_waitForOutput"
            | "terminals_waitForQuiet"
            | "terminals_waitForExit"
            | "terminals_run"
            | "events_waitFor"
            | "agents_start"
            | "agents_waitFor"
            | "agents_act"
    )
}

struct HeartbeatGuard(Option<tokio::task::JoinHandle<()>>);

impl Drop for HeartbeatGuard {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

fn start_progress_heartbeat(
    context: &RequestContext<RoleServer>,
    tool_name: &str,
) -> HeartbeatGuard {
    if !is_long_running_tool(tool_name) {
        return HeartbeatGuard(None);
    }
    let Some(token) = context.meta.get_progress_token() else {
        return HeartbeatGuard(None);
    };
    let peer = context.peer.clone();
    let ct = context.ct.child_token();
    let op = tool_name.to_owned();
    let handle = tokio::spawn(async move {
        let mut interval = tokio::time::interval(HEARTBEAT_INTERVAL);
        // Skip immediate tick so quick calls do not emit spurious progress notifications.
        interval.tick().await;
        let mut step = 0.0_f64;
        loop {
            tokio::select! {
                _ = ct.cancelled() => break,
                _ = interval.tick() => {
                    step += 1.0;
                    let params = ProgressNotificationParam::new(token.clone(), step)
                        .with_message(format!("still running {op}"));
                    if peer.notify_progress(params).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
    HeartbeatGuard(Some(handle))
}

fn json_object(value: Value) -> Arc<JsonObject> {
    Arc::new(value.as_object().cloned().unwrap_or_else(JsonObject::new))
}

fn rex_search_tool() -> Tool {
    let mut tool = Tool::new(
        "rex_search",
        "Find Rex tools allowed by your grant. Call with {} first for usage instructions, `here` (current session/block), and namespaces.",
        json_object(schema::input_schema::<SearchArgs>()),
    );
    tool.meta = Some(tool_meta(
        &[ErrorCode::RexInvalidInput, ErrorCode::PolicyDenied],
        None,
    ));
    tool.annotations = Some(
        ToolAnnotations::new()
            .read_only(true)
            .destructive(false)
            .open_world(false),
    );
    tool
}

fn rex_describe_tool() -> Tool {
    let mut tool = Tool::new(
        "rex_describe",
        "Return input and output schemas, error codes, and scope metadata for one or more rex_* tools. Each tool's `errors` lists its own codes; the codes it shares with other tools are in the response's top-level `sharedErrors`, under the group names its `sharedErrors` lists.",
        json_object(schema::input_schema::<DescribeArgs>()),
    );
    tool.meta = Some(tool_meta(&[ErrorCode::RexInvalidInput], None));
    tool.annotations = Some(
        ToolAnnotations::new()
            .read_only(true)
            .destructive(false)
            .open_world(false),
    );
    tool
}

/// The meta tools, which `rex_call` doesn't run: they are called directly.
const META_TOOLS: [&str; 4] = ["rex_search", "rex_describe", "rex_call", "rex_execute"];

/// `rex_call`: one operation, whose result or error is the call's own, or several independent
/// ones at once, each with its own result. Every one goes through `dispatch`, as a Tools-mode
/// call does, so grants, approvals and the trace treat them alike.
async fn run_calls(args: CallArgs, dispatcher: &RexDispatcher) -> Result<Value, ToolError> {
    let usage = "pass `name` and `args` for one call, such as { name: \"rex_terminals_run\", \
                 args: { script: \"ls\", timeoutMs: 10000 } }, or `calls`, a list of { name, args }, \
                 for several independent calls at once";
    let meta = |name: &str| {
        let bare = name.trim();
        META_TOOLS.contains(&bare).then(|| {
            ToolError::invalid_input(format!(
                "rex_call: {bare} is a tool of its own: call it directly"
            ))
        })
    };
    match (args.name, args.calls) {
        (Some(name), None) => {
            if let Some(error) = meta(&name) {
                return Err(error);
            }
            dispatcher
                .dispatch(&name, Value::Object(args.args.unwrap_or_default()))
                .await
        }
        (None, Some(calls)) if args.args.is_none() => {
            if calls.is_empty() || calls.len() > MAX_CALLS {
                return Err(ToolError::invalid_input(format!(
                    "rex_call: `calls` takes 1 to {MAX_CALLS} calls, not {}; for more, or for \
                     calls that depend on each other, use rex_execute",
                    calls.len()
                )));
            }
            let runs = calls.iter().map(|call| async move {
                match meta(&call.name) {
                    Some(error) => Err(error),
                    None => {
                        dispatcher
                            .dispatch(&call.name, Value::Object(call.args.clone()))
                            .await
                    }
                }
            });
            let done = futures_util::future::join_all(runs).await;
            let results: Vec<Value> = calls
                .iter()
                .zip(done)
                .map(|(call, result)| match result {
                    Ok(value) => json!({ "name": call.name, "ok": true, "value": value }),
                    Err(error) => {
                        json!({ "name": call.name, "ok": false, "error": error.to_json() })
                    }
                })
                .collect();
            Ok(json!({ "results": results }))
        }
        _ => Err(ToolError::invalid_input(format!("rex_call: {usage}"))),
    }
}

/// What a tool that can run any permitted operation may do: the sum of their effects.
fn permitted_annotations(catalog: &[OperationSpec], principal: &Principal) -> ToolAnnotations {
    let mut permitted = catalog
        .iter()
        .filter(|op| principal.policy.has_scope(op.scope));
    ToolAnnotations::new()
        .read_only(permitted.clone().all(OperationSpec::read_only))
        .destructive(permitted.clone().any(|op| op.destructive))
        .open_world(permitted.any(OperationSpec::open_world))
}

fn rex_call_tool(catalog: &[OperationSpec], principal: &Principal) -> Tool {
    let mut tool = Tool::new(
        "rex_call",
        "Run one rex_* tool without a script: rex_call({ name: \"rex_terminals_run\", args: { script: \"ls\", timeoutMs: 10000 } }) returns that tool's result, or fails with its error code. For several independent calls at once, pass { calls: [{ name, args }, ...] } (up to 16): you get { results: [{ name, ok, value | error }] } in the same order. When a step needs another's result, or a wait in between, use rex_execute.",
        json_object(schema::input_schema::<CallArgs>()),
    );
    let mut meta = tool_meta(ErrorCode::ALL, None);
    meta.0.insert(
        "rex-mcp/toolErrorSchema".into(),
        error_schema(ErrorCode::ALL),
    );
    tool.meta = Some(meta);
    tool.annotations = Some(permitted_annotations(catalog, principal));
    tool
}

fn rex_execute_tool(catalog: &[OperationSpec], principal: &Principal) -> Tool {
    let mut tool = Tool::new(
        "rex_execute",
        "Run a sandboxed JavaScript/TypeScript script (djs engine) with async `tools.rex_*` (also `rex.<namespace>.<op>`, such as `rex.terminals.run`), `rex_search`, `describeTool`, `here`, `sleep(ms)`, `setTimeout`, and `console.log`. Combine split, writeLine, waitForOutput, and readTail in one turn. A failed tool call throws a RexToolError: branch on `e.code` (see describeTool(name).errors). If the script fails, the error lists the calls it made, with the IDs they returned, so you can clean up or carry on.",
        json_object(schema::input_schema::<ExecuteArgs>()),
    );
    let mut result_schema = schema::output_schema::<ExecuteResult>();
    result_schema["description"] = json!("The script's result.");
    let mut meta = tool_meta(EXECUTE_ERRORS, Some(result_schema));
    meta.0.insert(
        "rex-mcp/toolErrorSchema".into(),
        error_schema(ErrorCode::ALL),
    );
    tool.meta = Some(meta);
    tool.annotations = Some(permitted_annotations(catalog, principal));
    tool
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn execute_advertises_the_effects_of_a_read_scoped_webhook() {
        let principal = Principal::local_stdio(rex_policy::Preset::ReadOnly);
        let tool = rex_execute_tool(&build_catalog(), &principal);
        let annotations = tool.annotations.unwrap();
        assert_eq!(annotations.read_only_hint, Some(false));
        assert_eq!(annotations.open_world_hint, Some(true));
        assert_eq!(annotations.destructive_hint, Some(true));
    }

    #[test]
    fn budgets_the_json_representation_seen_by_an_mcp_client() {
        let small = bounded_result(json!({"content":"normal"}), false);
        assert_eq!(small.structured_content.unwrap()["content"], "normal");
        let page = bounded_result(json!({"content": "a".repeat(128 * 1024)}), false);
        assert!(page.structured_content.is_none());
        assert!(!page.is_error.unwrap_or(false));
        let typed = bounded_result(json!({"content": "a".repeat(128 * 1024)}), true);
        assert!(typed.structured_content.is_some());
        // Escaped text plus the structured copy must fit, not just the text.
        let quoted = bounded_result(json!({"line": "\"".repeat(6 * 1024 * 1024)}), true);
        assert_eq!(quoted.is_error, Some(true));
        let large = bounded_result(json!({"content": "a".repeat(8 * 1024 * 1024)}), false);
        assert!(large.structured_content.is_none());
        assert!(!large.is_error.unwrap_or(false));
        assert!(serde_json::to_vec(&large).unwrap().len() < 16 << 20);
        let expensive_escaping =
            bounded_result(json!({"content": "\0".repeat(3 * 1024 * 1024)}), false);
        assert_eq!(expensive_escaping.is_error, Some(true));
        assert_eq!(
            expensive_escaping.meta.unwrap().0[META_ERROR]["code"],
            "RexTransferTooLarge"
        );
        let huge = ToolError::new(ErrorCode::RexUnknownMark, "mark unknown")
            .with("markId", "m".repeat(1 << 20));
        let result = error_result(&huge);
        let meta = &result.meta.as_ref().unwrap().0[META_ERROR];
        assert_eq!(meta["code"], "RexUnknownMark");
        assert_eq!(meta["detailsTruncated"], true);
        assert!(serde_json::to_vec(&result).unwrap().len() < 2 * MAX_DUPLICATED_RESULT_BYTES);
    }
}
