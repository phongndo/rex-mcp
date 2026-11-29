use std::borrow::Cow;
use std::sync::Arc;
use std::time::Duration;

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
        }
    }

    pub fn with_webhooks(mut self, webhooks: WebhookBroker) -> Self {
        self.webhooks = webhooks;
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
        RexDispatcher::new(
            self.pool.clone(),
            self.catalog.clone(),
            self.policy.clone(),
            principal,
            self.ambient.clone(),
            self.webhooks.clone(),
        )
    }

    fn tools_for_principal(&self, principal: &Principal) -> Vec<Tool> {
        let mut tools = vec![rex_search_tool()];
        match self.mode {
            ExposureMode::CodeMode => {
                tools.push(rex_describe_tool());
                tools.push(rex_execute_tool());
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
                        .read_only(!op.is_mutation)
                        .destructive(op.destructive)
                        .open_world(false);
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
        let dispatcher = self.dispatcher_for(principal);
        let args = Value::Object(request.arguments.unwrap_or_default());
        let name = request.name.as_ref();
        let _heartbeat = start_progress_heartbeat(&context, name);

        let result: Result<Value, String> = match name {
            "rex_search" => Ok(dispatcher.run_search(args).await),
            "rex_describe" => {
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
            "rex_execute" => {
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
                                json!({
                                    "value": out.value,
                                    "console": out.console,
                                    "wallTimeMs": out.wall_time_ms,
                                    "toolCalls": out.tool_calls,
                                })
                            })
                            .map_err(|e| e.to_string())
                    }
                }
            }
            other => dispatcher.dispatch(other, args).await,
        };

        let call_result = match result {
            Ok(val) => {
                let text = serde_json::to_string(&val).unwrap_or_else(|_| "null".to_owned());
                let mut res = CallToolResult::success(vec![ContentBlock::text(text)]);
                if val.is_object() {
                    res.structured_content = Some(val);
                }
                res
            }
            Err(err_msg) => CallToolResult::error(vec![ContentBlock::text(err_msg)]),
        };
        Ok(call_result.into())
    }
}

fn is_long_running_tool(name: &str) -> bool {
    matches!(
        name,
        "rex_execute"
            | "rex_terminals_waitForOutput"
            | "rex_terminals_waitForQuiet"
            | "rex_terminals_waitForExit"
            | "rex_events_waitFor"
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

fn rex_execute_tool() -> Tool {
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
    tool.annotations = Some(
        ToolAnnotations::new()
            .read_only(false)
            .destructive(false)
            .open_world(false),
    );
    tool
}
