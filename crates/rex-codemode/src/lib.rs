//! Embedded JavaScript and TypeScript Code Mode runtime, built on the `djs` engine.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use djs_embed::{CallId, Data, HostFn, Image, Limits, Source, Step, Throw, Value};
use futures_util::StreamExt;
use futures_util::stream::FuturesUnordered;
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use thiserror::Error;

const FN_CALL: u32 = 1;
const FN_SEARCH: u32 = 2;
const FN_DESCRIBE: u32 = 3;
const FN_LOG: u32 = 4;

const MAX_CONSOLE_LINES: usize = 2_000;
const MAX_CONSOLE_BYTES: usize = 256 * 1024;

const REX_SHIM_JS: &str = r#"
// A failed Rex tool call. Switch on `code` (also `_tag`); `message` is "<code>: <text>";
// other own properties are details for that code, such as `exitCode` or `approvalId`.
class RexToolError extends Error {
  constructor(error) {
    super("");
    __rex_fill(this, error);
  }
}
RexToolError.prototype.name = "RexToolError";
function __rex_fill(target, error) {
  target.message = String(error.message);
  for (const key of Object.keys(error)) {
    if (key !== "message") target[key] = error[key];
  }
  return target;
}
// The error is created when the call starts, so its stack names the script line that made it.
function __rex_invoke(pending, site) {
  return pending.then((reply) => {
    if (reply.ok) return reply.value;
    throw __rex_fill(site, reply.error);
  });
}
const tools = new Proxy(Object.create(null), {
  get(_target, prop) {
    if (typeof prop !== "string") return undefined;
    return (args) => {
      const site = new RexToolError({ message: "" });
      return __rex_invoke(__rex_call(prop, args === undefined ? {} : args), site);
    };
  }
});
function rex_search(args) {
  const site = new RexToolError({ message: "" });
  return __rex_invoke(__rex_search(args === undefined ? {} : args), site);
}
function describeTool(name) {
  return __rex_describe(String(name));
}
const console = Object.freeze({
  log: (...args) => __rex_log("log", args),
  info: (...args) => __rex_log("info", args),
  warn: (...args) => __rex_log("warn", args),
  error: (...args) => __rex_log("error", args),
  debug: (...args) => __rex_log("debug", args),
});
"#;

/// A failed host call, thrown into the script as a `RexToolError`.
#[derive(Clone, Debug, PartialEq)]
pub struct ToolFailure {
    /// Readable text; becomes the error's `message` unless `error` carries one.
    pub message: String,
    /// The tagged error object (`{ _tag, code, message, ...details }`); its fields become the
    /// thrown error's own properties.
    pub error: JsonValue,
}

impl From<String> for ToolFailure {
    fn from(message: String) -> Self {
        Self {
            error: serde_json::json!({ "message": message }),
            message,
        }
    }
}

/// Host-side dispatcher invoked by sandboxed Code Mode scripts.
pub trait ToolDispatcher: Send + Sync {
    fn call(
        &self,
        name: String,
        args: JsonValue,
    ) -> Pin<Box<dyn Future<Output = Result<JsonValue, ToolFailure>> + Send + '_>>;

    fn search(
        &self,
        args: JsonValue,
    ) -> Pin<Box<dyn Future<Output = Result<JsonValue, ToolFailure>> + Send + '_>>;

    fn describe(&self, name: &str) -> JsonValue;
}

/// Resource budgets enforced by the Code Mode sandbox.
#[derive(Clone, Copy, Debug)]
pub struct CodeModeLimits {
    pub memory_bytes: usize,
    pub fuel: u64,
    pub slice: u64,
    pub timeout: Duration,
}

impl Default for CodeModeLimits {
    fn default() -> Self {
        Self {
            memory_bytes: 64 << 20,
            fuel: 500_000_000,
            slice: 500_000,
            timeout: Duration::from_secs(120),
        }
    }
}

/// Structured output returned from executing a Code Mode script.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CodeModeOutput {
    pub value: JsonValue,
    pub console: Vec<String>,
    pub wall_time_ms: u64,
    pub tool_calls: usize,
}

#[derive(Debug, Error)]
pub enum CodeModeError {
    #[error("SyntaxError: {0}")]
    Syntax(String),
    #[error("ScriptError: {0}")]
    Runtime(String),
    #[error("OutOfMemory: script exceeded memory budget")]
    OutOfMemory,
    #[error("OutOfFuel: script exceeded CPU instruction budget")]
    OutOfFuel,
    #[error("Timeout: script exceeded wall-clock deadline of {0}ms")]
    Timeout(u64),
    #[error("EngineError: {0}")]
    Engine(String),
}

/// Abstract sandbox engine boundary so `rex-mcp-server` stays decoupled from `djs-embed`'s crate API.
pub trait CodeModeEngine: Send + Sync {
    fn execute<'a>(
        &'a self,
        code: &'a str,
        here: JsonValue,
        limits: CodeModeLimits,
        dispatcher: Arc<dyn ToolDispatcher>,
    ) -> Pin<Box<dyn Future<Output = Result<CodeModeOutput, CodeModeError>> + Send + 'a>>;
}

/// Pure-Rust `djs-embed` Code Mode engine supporting JS and TypeScript scripts with async host calls.
#[derive(Clone, Default)]
pub struct DjsCodeModeEngine;

impl DjsCodeModeEngine {
    pub fn new() -> Self {
        Self
    }
}

impl CodeModeEngine for DjsCodeModeEngine {
    fn execute<'a>(
        &'a self,
        code: &'a str,
        here: JsonValue,
        limits: CodeModeLimits,
        dispatcher: Arc<dyn ToolDispatcher>,
    ) -> Pin<Box<dyn Future<Output = Result<CodeModeOutput, CodeModeError>> + Send + 'a>> {
        Box::pin(async move { run_djs(code, here, limits, dispatcher).await })
    }
}

async fn run_djs(
    code: &str,
    here: JsonValue,
    limits: CodeModeLimits,
    dispatcher: Arc<dyn ToolDispatcher>,
) -> Result<CodeModeOutput, CodeModeError> {
    let started = Instant::now();
    let deadline = started + limits.timeout;
    let wrapped = format!("export async function __rex_main__() {{\n{code}\n}}");

    let image = Image::builder()
        .host_fn(HostFn::asynchronous(FN_CALL, "__rex_call"))
        .host_fn(HostFn::asynchronous(FN_SEARCH, "__rex_search"))
        .host_fn(HostFn::sync(FN_DESCRIBE, "__rex_describe"))
        .host_fn(HostFn::sync(FN_LOG, "__rex_log"))
        .global("here", json_to_data(&here))
        .source(Source::script("rex-shim.js", REX_SHIM_JS))
        .source(Source::typescript_module("script.ts", wrapped))
        .build()
        .map_err(map_djs_error)?;

    let djs_limits = Limits {
        memory: limits.memory_bytes,
        fuel: limits.fuel,
        slice: limits.slice,
        deadline: Some(limits.timeout),
    };
    let mut vm = image.instantiate(djs_limits).map_err(map_djs_error)?;
    vm.start_export("script.ts", "__rex_main__", &[])
        .map_err(map_djs_error)?;

    let mut console_lines: Vec<String> = Vec::new();
    let mut console_bytes: usize = 0;
    let mut tool_calls: usize = 0;

    type PendingFut =
        Pin<Box<dyn Future<Output = (CallId, Result<JsonValue, ToolFailure>)> + Send>>;
    let mut in_flight: FuturesUnordered<PendingFut> = FuturesUnordered::new();

    loop {
        // The VM never reads a system clock: refresh `Date.now()` before every resume so time
        // passes inside the script, such as across an awaited tool call.
        vm.set_now(epoch_ms()).map_err(map_djs_error)?;
        match vm.step().map_err(map_djs_error)? {
            Step::Done => {
                let data = vm
                    .result()
                    .and_then(|v| v.to_data())
                    .map_err(map_djs_error)?;
                return Ok(CodeModeOutput {
                    value: data_to_json(&data),
                    console: console_lines,
                    wall_time_ms: started.elapsed().as_millis() as u64,
                    tool_calls,
                });
            }
            Step::Yield => {
                if Instant::now() >= deadline {
                    return Err(CodeModeError::Timeout(limits.timeout.as_millis() as u64));
                }
                tokio::task::yield_now().await;
            }
            Step::HostCall(id) => {
                let call = vm.host_call(id).map_err(map_djs_error)?;
                match call.fn_id() {
                    FN_DESCRIBE => {
                        let name = call
                            .arg(0)
                            .as_str()
                            .map(|s| s.into_owned())
                            .unwrap_or_default();
                        let desc = dispatcher.describe(&name);
                        let data = json_to_data(&desc);
                        call.reply(Ok(Value::Data(&data))).map_err(map_djs_error)?;
                    }
                    FN_LOG => {
                        let level = call
                            .arg(0)
                            .as_str()
                            .map(|s| s.into_owned())
                            .unwrap_or_else(|| "log".to_owned());
                        let args_data = call.arg(1).to_data().unwrap_or(Data::Array(Vec::new()));
                        let formatted = format_console_line(&level, &args_data);
                        if console_lines.len() < MAX_CONSOLE_LINES
                            && console_bytes + formatted.len() <= MAX_CONSOLE_BYTES
                        {
                            console_bytes += formatted.len();
                            console_lines.push(formatted);
                        }
                        call.reply(Ok(Value::Undefined)).map_err(map_djs_error)?;
                    }
                    other => {
                        call.reply(Err(Throw::error(format!(
                            "unknown sync host fn id {other}"
                        ))))
                        .map_err(map_djs_error)?;
                    }
                }
            }
            Step::Wait(ids) => {
                for id in ids {
                    let call = vm.host_call(id).map_err(map_djs_error)?;
                    let fn_id = call.fn_id();
                    match fn_id {
                        FN_CALL => {
                            let name = call
                                .arg(0)
                                .as_str()
                                .map(|s| s.into_owned())
                                .unwrap_or_default();
                            let args_data = call.arg(1).to_data().unwrap_or(Data::Undefined);
                            let args_json = data_to_json(&args_data);
                            tool_calls += 1;
                            let disp = dispatcher.clone();
                            in_flight.push(Box::pin(async move {
                                let res = disp.call(name, args_json).await;
                                (id, res)
                            }));
                        }
                        FN_SEARCH => {
                            let args_data = call.arg(0).to_data().unwrap_or(Data::Undefined);
                            let args_json = data_to_json(&args_data);
                            tool_calls += 1;
                            let disp = dispatcher.clone();
                            in_flight.push(Box::pin(async move {
                                let res = disp.search(args_json).await;
                                (id, res)
                            }));
                        }
                        other => {
                            vm.resolve(id, Err(Throw::error(format!("unknown async fn {other}"))))
                                .map_err(map_djs_error)?;
                        }
                    }
                }

                let now = Instant::now();
                if now >= deadline {
                    return Err(CodeModeError::Timeout(limits.timeout.as_millis() as u64));
                }
                match tokio::time::timeout(deadline - now, in_flight.next()).await {
                    Err(_) => {
                        return Err(CodeModeError::Timeout(limits.timeout.as_millis() as u64));
                    }
                    Ok(None) => {
                        return Err(CodeModeError::Runtime(
                            "script deadlocked on an unsettled promise".to_owned(),
                        ));
                    }
                    Ok(Some((done_id, outcome))) => {
                        // The shim turns `{ ok: false, error }` into a thrown RexToolError, which
                        // carries the error's code and details; a bare Throw could carry only text.
                        let reply = match outcome {
                            Ok(value) => serde_json::json!({ "ok": true, "value": value }),
                            Err(failure) => {
                                let mut error = match failure.error {
                                    JsonValue::Object(map) => map,
                                    _ => serde_json::Map::new(),
                                };
                                error
                                    .entry("message")
                                    .or_insert(JsonValue::String(failure.message));
                                serde_json::json!({ "ok": false, "error": error })
                            }
                        };
                        let data = json_to_data(&reply);
                        vm.resolve(done_id, Ok(Value::Data(&data)))
                            .map_err(map_djs_error)?;
                    }
                }
            }
        }
    }
}

fn format_console_line(level: &str, args: &Data) -> String {
    let parts: Vec<String> = match args {
        Data::Array(items) => items
            .iter()
            .map(|item| match item {
                Data::String(s) => s.clone(),
                other => serde_json::to_string(&data_to_json(other)).unwrap_or_default(),
            })
            .collect(),
        other => vec![serde_json::to_string(&data_to_json(other)).unwrap_or_default()],
    };
    if level == "log" {
        parts.join(" ")
    } else {
        format!("[{level}] {}", parts.join(" "))
    }
}

pub fn json_to_data(value: &JsonValue) -> Data {
    match value {
        JsonValue::Null => Data::Null,
        JsonValue::Bool(b) => Data::Bool(*b),
        JsonValue::Number(n) => Data::Number(n.as_f64().unwrap_or(0.0)),
        JsonValue::String(s) => Data::String(s.clone()),
        JsonValue::Array(items) => Data::Array(items.iter().map(json_to_data).collect()),
        JsonValue::Object(map) => Data::Object(
            map.iter()
                .map(|(k, v)| (k.clone(), json_to_data(v)))
                .collect(),
        ),
    }
}

pub fn data_to_json(data: &Data) -> JsonValue {
    match data {
        Data::Undefined | Data::Null | Data::Hole => JsonValue::Null,
        Data::Bool(b) => JsonValue::Bool(*b),
        Data::Number(n) => {
            // Preserve JS safe integers as JSON integers so downstream schemas and `as_u64`/`as_i64` work cleanly.
            if n.is_finite() && n.fract() == 0.0 {
                if *n >= 0.0 && *n <= 9_007_199_254_740_991.0 {
                    return JsonValue::Number(serde_json::Number::from(*n as u64));
                }
                if *n >= -9_007_199_254_740_991.0 && *n < 0.0 {
                    return JsonValue::Number(serde_json::Number::from(*n as i64));
                }
            }
            serde_json::Number::from_f64(*n)
                .map(JsonValue::Number)
                .unwrap_or(JsonValue::Null)
        }
        Data::String(s) => JsonValue::String(s.clone()),
        Data::Bytes(bytes) => JsonValue::Array(
            bytes
                .iter()
                .map(|b| JsonValue::Number((*b).into()))
                .collect(),
        ),
        Data::Array(items) => JsonValue::Array(items.iter().map(data_to_json).collect()),
        Data::Object(entries) => {
            let mut map = serde_json::Map::with_capacity(entries.len());
            for (k, v) in entries {
                if !matches!(v, Data::Undefined) {
                    map.insert(k.clone(), data_to_json(v));
                }
            }
            JsonValue::Object(map)
        }
    }
}

fn map_djs_error(err: djs_embed::Error) -> CodeModeError {
    match err {
        djs_embed::Error::Syntax { message, .. } => CodeModeError::Syntax(message),
        djs_embed::Error::Exception(ex) => {
            // An uncaught tool failure reads as its own `Code: message`.
            let message = ex
                .message
                .strip_prefix("RexToolError: ")
                .map(str::to_owned)
                .unwrap_or(ex.message);
            if let Some(stack) = ex.stack {
                CodeModeError::Runtime(format!("{message}\n{stack}"))
            } else {
                CodeModeError::Runtime(message)
            }
        }
        djs_embed::Error::OutOfMemory => CodeModeError::OutOfMemory,
        djs_embed::Error::OutOfFuel { .. } => CodeModeError::OutOfFuel,
        djs_embed::Error::Deadline => CodeModeError::Timeout(0),
        other => CodeModeError::Engine(other.to_string()),
    }
}

/// Milliseconds since the Unix epoch, for the script's `Date.now()` and `new Date()`.
fn epoch_ms() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_millis() as f64)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    struct MockDispatcher;

    impl ToolDispatcher for MockDispatcher {
        fn call(
            &self,
            name: String,
            args: JsonValue,
        ) -> Pin<Box<dyn Future<Output = Result<JsonValue, ToolFailure>> + Send + '_>> {
            Box::pin(async move {
                match name.as_str() {
                    "rex_terminals_writeLine" => {
                        Ok(json!({ "markId": "mark-1", "echo": args["text"] }))
                    }
                    "rex_terminals_waitForOutput" => {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        Ok(json!({ "timedOut": false, "match": { "line": "ok", "groups": [] } }))
                    }
                    "rex_sleep" => {
                        tokio::time::sleep(Duration::from_millis(60)).await;
                        Ok(json!({}))
                    }
                    "rex_fail" => Err(ToolFailure {
                        message: "RexSessionNotFound: no such session".to_owned(),
                        error: json!({
                            "_tag": "RexSessionNotFound",
                            "code": "RexSessionNotFound",
                            "message": "RexSessionNotFound: no such session",
                            "sessionId": "session:gone",
                        }),
                    }),
                    other => Err(format!("unknown tool {other}").into()),
                }
            })
        }

        fn search(
            &self,
            args: JsonValue,
        ) -> Pin<Box<dyn Future<Output = Result<JsonValue, ToolFailure>> + Send + '_>> {
            Box::pin(async move {
                Ok(json!({ "query": args["query"], "tools": ["rex_terminals_writeLine"] }))
            })
        }

        fn describe(&self, name: &str) -> JsonValue {
            json!({ "name": name, "description": "mock tool" })
        }
    }

    #[tokio::test]
    async fn executes_typescript_with_concurrent_async_tools() {
        let engine = DjsCodeModeEngine::new();
        let code = r#"
            const meta: { query: string } = await rex_search({ query: "write" });
            const desc = describeTool("rex_terminals_writeLine");
            console.log("here", here.sessionId);
            const [w, wait] = await Promise.all([
                tools.rex_terminals_writeLine({ text: "cargo test" }),
                tools.rex_terminals_waitForOutput({ timeoutMs: 1000 }),
            ]);
            return { meta, desc: desc.name, mark: w.markId, timedOut: wait.timedOut };
        "#;
        let out = engine
            .execute(
                code,
                json!({ "sessionId": "session:1", "blockId": "block:1" }),
                CodeModeLimits::default(),
                Arc::new(MockDispatcher),
            )
            .await
            .unwrap();
        assert_eq!(out.value["mark"], "mark-1");
        assert_eq!(out.value["timedOut"], false);
        assert_eq!(out.value["desc"], "rex_terminals_writeLine");
        assert_eq!(out.console, vec!["here session:1"]);
        assert_eq!(out.tool_calls, 3);
    }

    #[tokio::test]
    async fn propagates_tagged_errors_to_try_catch() {
        let engine = DjsCodeModeEngine::new();
        let code = r#"
            try {
                await tools.rex_fail({});
                return "unexpected";
            } catch (e) {
                return {
                    prefixed: String(e.message).startsWith("RexSessionNotFound:"),
                    code: e.code,
                    tag: e._tag,
                    sessionId: e.sessionId,
                    isError: e instanceof Error,
                    isRexError: e instanceof RexToolError,
                    name: e.name,
                };
            }
        "#;
        let out = engine
            .execute(
                code,
                json!({}),
                CodeModeLimits::default(),
                Arc::new(MockDispatcher),
            )
            .await
            .unwrap();
        assert_eq!(
            out.value,
            json!({
                "prefixed": true,
                "code": "RexSessionNotFound",
                "tag": "RexSessionNotFound",
                "sessionId": "session:gone",
                "isError": true,
                "isRexError": true,
                "name": "RexToolError",
            })
        );
    }

    #[tokio::test]
    async fn date_now_follows_the_wall_clock() {
        let engine = DjsCodeModeEngine::new();
        let code = r#"
            const a = Date.now();
            await tools.rex_sleep({});
            const b = Date.now();
            return { a, elapsed: b - a, year: new Date().getUTCFullYear() };
        "#;
        let out = engine
            .execute(
                code,
                json!({}),
                CodeModeLimits::default(),
                Arc::new(MockDispatcher),
            )
            .await
            .unwrap();
        assert!(out.value["a"].as_f64().unwrap() > 1.6e12, "{}", out.value);
        assert!(
            out.value["elapsed"].as_f64().unwrap() >= 50.0,
            "{}",
            out.value
        );
        assert!(out.value["year"].as_u64().unwrap() >= 2025, "{}", out.value);
    }

    #[tokio::test]
    async fn enforces_fuel_limit_against_infinite_loop() {
        let engine = DjsCodeModeEngine::new();
        let limits = CodeModeLimits {
            fuel: 50_000,
            ..Default::default()
        };
        let err = engine
            .execute(
                "while (true) {}",
                json!({}),
                limits,
                Arc::new(MockDispatcher),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, CodeModeError::OutOfFuel));
    }

    #[test]
    fn converts_js_safe_integers_to_json_integers() {
        assert_eq!(data_to_json(&Data::Number(0.0)).as_u64(), Some(0));
        assert_eq!(data_to_json(&Data::Number(300.0)).as_u64(), Some(300));
        assert_eq!(data_to_json(&Data::Number(-42.0)).as_i64(), Some(-42));
        assert_eq!(data_to_json(&Data::Number(0.5)).as_f64(), Some(0.5));
        assert_eq!(data_to_json(&Data::Number(0.5)).as_u64(), None);
    }
}
