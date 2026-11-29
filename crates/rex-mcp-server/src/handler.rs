use std::borrow::Cow;
use std::sync::Arc;
use std::time::Duration;

use rex_auth::VerifiedCredential;
use rex_client::{AmbientContext, RexRuntimePool};
use rex_codemode::{CodeModeEngine, CodeModeLimits, DjsCodeModeEngine};
use rex_policy::{PolicyEngine, Principal};
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, Implementation,
    JsonObject, ListToolsResult, PaginatedRequestParams, ProgressNotificationParam,
    ServerCapabilities, ServerConfig, Tool, ToolAnnotations,
};
use rmcp::service::RequestContext;
use rmcp::{ErrorData as McpError, RoleServer, ServerHandler};
use serde_json::{Value, json};

use crate::catalog::{OperationSpec, REX_INSTRUCTIONS, build_catalog};
use crate::dispatch::RexDispatcher;
use crate::webhooks::WebhookBroker;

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
        .with_approvals(self.approvals.clone())
    }

    fn tools_for_principal(&self, principal: &Principal) -> Vec<Tool> {
        let mut tools = vec![rex_search_tool()];
        match self.mode {
            ExposureMode::CodeMode => {
                tools.push(rex_describe_tool());
                tools.push(rex_execute_tool(&self.catalog, principal));
            }
            ExposureMode::Tools => {
                for op in self.catalog.iter() {
                    if !principal.policy.has_scope(op.scope) {
                        continue;
                    }
                    let schema = op
                        .input_schema
                        .as_object()
                        .cloned()
                        .unwrap_or_else(JsonObject::new);
                    let mut tool = Tool::new(
                        Cow::Owned(op.tool_name()),
                        Cow::Borrowed(op.description),
                        Arc::new(schema),
                    );
                    let ann = ToolAnnotations::new()
                        .read_only(op.read_only())
                        .destructive(op.destructive)
                        .open_world(op.open_world());
                    tool.annotations = Some(ann);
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
            .with_instructions(REX_INSTRUCTIONS);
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

        let result: Result<Value, String> = match name {
            "rex_search" => Ok(dispatcher.run_search(args).await),
            "rex_describe" if self.mode == ExposureMode::CodeMode => {
                let names: Vec<String> = args
                    .get("names")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect()
                    })
                    .or_else(|| {
                        args.get("name")
                            .and_then(Value::as_str)
                            .map(|s| vec![s.to_owned()])
                    })
                    .unwrap_or_default();
                let descriptions: Vec<Value> =
                    names.iter().map(|n| dispatcher.run_describe(n)).collect();
                Ok(json!({ "tools": descriptions }))
            }
            "rex_execute" if self.mode == ExposureMode::CodeMode => {
                let code = args
                    .get("code")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "RexInvalidInput: missing required string `code`".to_owned());
                match code {
                    Err(e) => Err(e),
                    Ok(code) => {
                        let mut limits = CodeModeLimits::default();
                        if let Some(ms) = args.get("timeoutMs").and_then(Value::as_u64) {
                            limits.timeout = Duration::from_millis(ms.min(600_000));
                        }
                        let here = dispatcher.resolve_here().await;
                        self.codemode
                            .execute(code, here, limits, Arc::new(dispatcher))
                            .await
                            .map(|out| {
                                let mut result = json!({
                                    "console": out.console,
                                    "wallTimeMs": out.wall_time_ms,
                                    "toolCalls": out.tool_calls,
                                });
                                result["value"] = out.value;
                                result
                            })
                            .map_err(|e| e.to_string())
                    }
                }
            }
            other if self.mode == ExposureMode::Tools => dispatcher.dispatch(other, args).await,
            _ => Err("RexInvalidInput: tool is unavailable in this exposure mode".into()),
        };

        let call_result = match result {
            Ok(val) => bounded_result(val),
            Err(mut message) => {
                if message.len() > MAX_DUPLICATED_RESULT_BYTES {
                    let mut end = MAX_DUPLICATED_RESULT_BYTES;
                    while !message.is_char_boundary(end) {
                        end -= 1;
                    }
                    message.truncate(end);
                    message.push_str("… [truncated]");
                }
                CallToolResult::error(vec![ContentBlock::text(message)])
            }
        };
        Ok(call_result.into())
    }
}

// rmcp's standard stdio and SSE clients accept 16 MiB per response.
// Reserve space for the MCP envelopes, SSE fields, and JSON-RPC IDs.
const MAX_RESULT_BYTES: usize = 15 * 1024 * 1024;
// Keep both MCP representations for small results. Larger payloads travel once as text.
const MAX_DUPLICATED_RESULT_BYTES: usize = 64 * 1024;

fn bounded_result(val: Value) -> CallToolResult {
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
        CallToolResult::error(vec![ContentBlock::text(
            "RexTransferTooLarge: result exceeds the MCP message budget. For files, use readFile with chunkBytes and base64; in Code Mode return smaller results.",
        )])
    };
    let mut output = Buffer(Vec::new());
    if serde_json::to_writer(&mut output, &val).is_err() {
        return too_large();
    }
    let text = String::from_utf8(output.0).expect("serde_json emits UTF-8");
    // The text content is an embedded JSON string; quotes and backslashes are escaped again.
    if text.len() > MAX_RESULT_BYTES / 2
        && text.len() + text.bytes().filter(|b| matches!(b, b'"' | b'\\')).count()
            > MAX_RESULT_BYTES
    {
        return too_large();
    }
    let include_structured = val.is_object() && text.len() <= MAX_DUPLICATED_RESULT_BYTES;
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
            | "events_waitFor"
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
        json_object(json!({
            "type": "object",
            "properties": {
                "query": { "type": "string", "description": "Keywords matching tool names or descriptions." },
                "namespace": { "type": "string", "description": "Namespace such as terminals, blocks, sessions, windows, server, hosts." },
                "limit": { "type": "integer", "minimum": 1, "description": "Max results (default 8)." }
            }
        })),
    );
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
        "Return full parameter schemas and scope metadata for one or more rex_* tools.",
        json_object(json!({
            "type": "object",
            "properties": {
                "names": { "type": "array", "items": { "type": "string" } },
                "name": { "type": "string" }
            }
        })),
    );
    tool.annotations = Some(
        ToolAnnotations::new()
            .read_only(true)
            .destructive(false)
            .open_world(false),
    );
    tool
}

fn rex_execute_tool(catalog: &[OperationSpec], principal: &Principal) -> Tool {
    let mut tool = Tool::new(
        "rex_execute",
        "Run a sandboxed JavaScript/TypeScript script (djs engine) with async `tools.rex_*`, `rex_search`, `describeTool`, `here`, and `console.log`. Combine split, writeLine, waitForOutput, and readTail in one turn.",
        json_object(json!({
            "type": "object",
            "properties": {
                "code": { "type": "string", "description": "Async JS/TS function body; use top-level await and return." },
                "timeoutMs": { "type": "integer", "minimum": 100, "maximum": 600000, "description": "Wall-clock deadline in ms (default 120000)." }
            },
            "required": ["code"]
        })),
    );
    let mut permitted = catalog
        .iter()
        .filter(|op| principal.policy.has_scope(op.scope));
    tool.annotations = Some(
        ToolAnnotations::new()
            .read_only(permitted.clone().all(OperationSpec::read_only))
            .destructive(permitted.clone().any(|op| op.destructive))
            .open_world(permitted.any(OperationSpec::open_world)),
    );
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
        let small = bounded_result(json!({"content":"normal"}));
        assert_eq!(small.structured_content.unwrap()["content"], "normal");
        let page = bounded_result(json!({"content": "a".repeat(128 * 1024)}));
        assert!(page.structured_content.is_none());
        assert!(!page.is_error.unwrap_or(false));
        let large = bounded_result(json!({"content": "a".repeat(8 * 1024 * 1024)}));
        assert!(large.structured_content.is_none());
        assert!(!large.is_error.unwrap_or(false));
        assert!(serde_json::to_vec(&large).unwrap().len() < 16 << 20);
        let expensive_escaping = bounded_result(json!({"content": "\0".repeat(3 * 1024 * 1024)}));
        assert_eq!(expensive_escaping.is_error, Some(true));
    }
}
