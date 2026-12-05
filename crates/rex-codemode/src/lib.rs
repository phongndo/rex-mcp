//! Embedded JavaScript and TypeScript Code Mode runtime, built on the `djs` engine.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use djs_embed::{CallId, Data, HostFn, Image, Limits, Source, Step, Throw, Value};
use futures_util::future::{AbortHandle, Abortable};
use futures_util::stream::FuturesUnordered;
use futures_util::{FutureExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use thiserror::Error;

const FN_CALL: u32 = 1;
const FN_SEARCH: u32 = 2;
const FN_DESCRIBE: u32 = 3;
const FN_LOG: u32 = 4;
const FN_SLEEP: u32 = 5;
const FN_CANCEL_SLEEP: u32 = 6;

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
    // The server's own search and describe tools work here too, as they do outside scripts.
    if (prop === "rex_search") return rex_search;
    if (prop === "rex_describe") return __rex_describe_tools;
    return (args) => {
      const site = new RexToolError({ message: "" });
      return __rex_invoke(__rex_call(prop, args === undefined ? {} : args), site);
    };
  }
});
// `rex.terminals.run(args)` is `tools.rex_terminals_run(args)`, for scripts written that way.
const rex = new Proxy(Object.create(null), {
  get(_target, namespace) {
    if (typeof namespace !== "string") return undefined;
    return new Proxy(Object.create(null), {
      get(_inner, op) {
        if (typeof op !== "string") return undefined;
        return tools[`rex_${namespace}_${op}`];
      }
    });
  }
});
// Timers run on the host's clock and end with the script's deadline. Each is due `ms` after
// it is set, though the host starts waiting only once the script does; timer 0 is a plain sleep.
function __rex_wait(ms, timer) {
  const delay = Math.max(0, Number(ms) || 0);
  return __rex_sleep(delay, Date.now() + delay, timer).then(() => undefined);
}
function sleep(ms) {
  return __rex_wait(ms, 0);
}
const __rex_timers = new Set();
let __rex_next_timer = 1;
function setTimeout(callback, ms, ...args) {
  const id = __rex_next_timer++;
  __rex_timers.add(id);
  __rex_wait(ms, id).then(() => {
    if (__rex_timers.delete(id)) callback(...args);
  });
  return id;
}
function clearTimeout(id) {
  // The host stops waiting for it, so a cleared timer doesn't keep the script alive.
  if (__rex_timers.delete(id)) __rex_cancel_sleep(id);
}
function rex_search(args) {
  const site = new RexToolError({ message: "" });
  return __rex_invoke(__rex_search(args === undefined ? {} : args), site);
}
function describeTool(name) {
  return __rex_describe(String(name));
}
// `tools.rex_describe({ name })`, `({ names })`, or a search, `({ query })` or `({ namespace })`,
// as the rex_describe tool takes them.
async function __rex_describe_tools(args) {
  const given = typeof args === "string" ? { name: args } : (args ?? {});
  let names = Array.isArray(given.names) ? given.names
    : given.name !== undefined ? [given.name] : [];
  if (names.length === 0 && (given.query !== undefined || given.namespace !== undefined)) {
    const found = await rex_search({ query: given.query, namespace: given.namespace });
    names = (found?.tools ?? []).map((t) => (typeof t === "string" ? t : t?.name))
      .filter((name) => typeof name === "string");
  }
  if (names.length === 0) {
    throw new RexToolError({
      _tag: "RexInvalidInput",
      code: "RexInvalidInput",
      message: "RexInvalidInput: rex_describe: pass `name` or `names`, such as { names: [\"rex_terminals_run\"] }",
    });
  }
  return { tools: names.map((name) => describeTool(name)) };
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

/// A script that failed, with what it had done by then: a caller that loses the IDs of the
/// panes a script opened can't clean them up or carry on from them.
#[derive(Debug, Error)]
#[error("{error}")]
pub struct CodeModeFailure {
    pub error: CodeModeError,
    pub progress: ScriptProgress,
}

impl From<CodeModeError> for CodeModeFailure {
    fn from(error: CodeModeError) -> Self {
        Self {
            error,
            progress: ScriptProgress::default(),
        }
    }
}

/// What a script did: its console output and each tool call it made, oldest first.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScriptProgress {
    pub console: Vec<String>,
    pub calls: Vec<CallRecord>,
    /// Tool calls and searches made, as `CodeModeOutput::tool_calls` counts them.
    pub tool_calls: usize,
}

/// One tool call a script made, and how it ended.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CallRecord {
    pub tool: String,
    #[serde(flatten)]
    pub outcome: CallOutcome,
}

/// How a script's tool call ended.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "camelCase")]
pub enum CallOutcome {
    /// Still running when the script stopped, so it may have taken effect.
    Unfinished,
    /// It returned. `result` keeps its IDs and short fields, or a preview of it.
    Returned { result: JsonValue },
    /// It failed with this error code.
    Failed { code: String },
}

/// Longest preview of a result with no ID or short field to keep.
const PREVIEW_CHARS: usize = 160;

/// A result's IDs (`blockId`, `agent.sessionId`) and short top-level fields (`exitCode`,
/// `timedOut`), which are what a caller needs to clean up or carry on; anything else becomes a
/// short preview.
fn summarize(value: &JsonValue) -> JsonValue {
    fn is_id(key: &str) -> bool {
        key.ends_with("Id") || key.ends_with("Ids")
    }
    fn ids_in(
        prefix: &str,
        object: &serde_json::Map<String, JsonValue>,
        out: &mut serde_json::Map<String, JsonValue>,
    ) {
        for (key, field) in object {
            // Rex's snake_case IDs come with camelCase copies; keep one.
            if key.contains('_') && object.contains_key(&camel(key)) {
                continue;
            }
            if (is_id(key) || key.ends_with("_id") || key.ends_with("_ids"))
                && (field.is_string()
                    || field
                        .as_array()
                        .is_some_and(|a| a.iter().all(JsonValue::is_string)))
            {
                out.insert(format!("{prefix}{key}"), field.clone());
            }
        }
    }
    fn camel(snake: &str) -> String {
        let mut out = String::with_capacity(snake.len());
        let mut upper = false;
        for c in snake.chars() {
            if c == '_' {
                upper = true;
            } else if upper {
                out.extend(c.to_uppercase());
                upper = false;
            } else {
                out.push(c);
            }
        }
        out
    }
    let JsonValue::Object(object) = value else {
        return preview(value);
    };
    let mut kept = serde_json::Map::new();
    ids_in("", object, &mut kept);
    for (key, field) in object {
        match field {
            JsonValue::Bool(_) | JsonValue::Number(_) => {
                kept.insert(key.clone(), field.clone());
            }
            JsonValue::Object(inner) => ids_in(&format!("{key}."), inner, &mut kept),
            _ => {}
        }
    }
    if kept.is_empty() {
        preview(value)
    } else {
        JsonValue::Object(kept)
    }
}

fn preview(value: &JsonValue) -> JsonValue {
    let text = value.to_string();
    if text.chars().count() <= PREVIEW_CHARS {
        return value.clone();
    }
    let cut: String = text.chars().take(PREVIEW_CHARS).collect();
    JsonValue::String(format!("{cut}…"))
}

impl CallRecord {
    fn finish(&mut self, outcome: &Result<JsonValue, ToolFailure>) {
        self.outcome = match outcome {
            Ok(value) => CallOutcome::Returned {
                result: summarize(value),
            },
            Err(failure) => CallOutcome::Failed {
                code: failure
                    .error
                    .get("code")
                    .and_then(JsonValue::as_str)
                    .map_or_else(|| "Error".to_owned(), str::to_owned),
            },
        };
    }
}

/// Abstract sandbox engine boundary so `rex-mcp-server` stays decoupled from `djs-embed`'s crate API.
pub trait CodeModeEngine: Send + Sync {
    fn execute<'a>(
        &'a self,
        code: &'a str,
        here: JsonValue,
        limits: CodeModeLimits,
        dispatcher: Arc<dyn ToolDispatcher>,
    ) -> Pin<Box<dyn Future<Output = Result<CodeModeOutput, CodeModeFailure>> + Send + 'a>>;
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
    ) -> Pin<Box<dyn Future<Output = Result<CodeModeOutput, CodeModeFailure>> + Send + 'a>> {
        Box::pin(async move { run_djs(code, here, limits, dispatcher).await })
    }
}

async fn run_djs(
    code: &str,
    here: JsonValue,
    limits: CodeModeLimits,
    dispatcher: Arc<dyn ToolDispatcher>,
) -> Result<CodeModeOutput, CodeModeFailure> {
    let started = Instant::now();
    let mut progress = ScriptProgress::default();
    // Every way out of the script, a throw from inside the VM included, keeps what it did.
    match drive(code, here, limits, dispatcher, started, &mut progress).await {
        Ok(value) => Ok(CodeModeOutput {
            value,
            console: progress.console,
            wall_time_ms: started.elapsed().as_millis() as u64,
            tool_calls: progress.tool_calls,
        }),
        Err(error) => Err(CodeModeFailure { error, progress }),
    }
}

async fn drive(
    code: &str,
    here: JsonValue,
    limits: CodeModeLimits,
    dispatcher: Arc<dyn ToolDispatcher>,
    started: Instant,
    progress: &mut ScriptProgress,
) -> Result<JsonValue, CodeModeError> {
    let deadline = started + limits.timeout;
    let wrapped = format!("export async function __rex_main__() {{\n{code}\n}}");

    let image = Image::builder()
        .host_fn(HostFn::asynchronous(FN_CALL, "__rex_call"))
        .host_fn(HostFn::asynchronous(FN_SEARCH, "__rex_search"))
        .host_fn(HostFn::sync(FN_DESCRIBE, "__rex_describe"))
        .host_fn(HostFn::sync(FN_LOG, "__rex_log"))
        .host_fn(HostFn::asynchronous(FN_SLEEP, "__rex_sleep"))
        .host_fn(HostFn::sync(FN_CANCEL_SLEEP, "__rex_cancel_sleep"))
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

    let mut console_bytes: usize = 0;

    // Each settles with its call's ID and, for a tool call, its index in `progress.calls`.
    type PendingFut = Pin<
        Box<dyn Future<Output = (CallId, Option<usize>, Result<JsonValue, ToolFailure>)> + Send>,
    >;
    let mut in_flight: FuturesUnordered<PendingFut> = FuturesUnordered::new();
    // Timers the host is waiting on, and those cleared before it started to.
    let mut timers: HashMap<u64, AbortHandle> = HashMap::new();
    let mut cleared: HashSet<u64> = HashSet::new();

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
                return Ok(data_to_json(&data));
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
                        if progress.console.len() < MAX_CONSOLE_LINES
                            && console_bytes + formatted.len() <= MAX_CONSOLE_BYTES
                        {
                            console_bytes += formatted.len();
                            progress.console.push(formatted);
                        }
                        call.reply(Ok(Value::Undefined)).map_err(map_djs_error)?;
                    }
                    FN_CANCEL_SLEEP => {
                        let timer = timer_id(call.arg(0).to_data().ok());
                        match timers.remove(&timer) {
                            Some(handle) => handle.abort(),
                            None => {
                                cleared.insert(timer);
                            }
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
                            progress.tool_calls += 1;
                            let index = progress.calls.len();
                            progress.calls.push(CallRecord {
                                tool: name.clone(),
                                outcome: CallOutcome::Unfinished,
                            });
                            let disp = dispatcher.clone();
                            in_flight.push(Box::pin(async move {
                                let res = disp.call(name, args_json).await;
                                (id, Some(index), res)
                            }));
                        }
                        FN_SLEEP => {
                            let number = |arg: Option<Data>| match arg {
                                Some(Data::Number(n)) if n.is_finite() => Some(n),
                                _ => None,
                            };
                            let ms = number(call.arg(0).to_data().ok()).unwrap_or(0.0);
                            // Count from when the script asked, which may be a while ago if it
                            // kept running before it waited.
                            let left = number(call.arg(1).to_data().ok())
                                .map_or(ms, |due| due - epoch_ms())
                                .clamp(0.0, ms.max(0.0));
                            let timer = timer_id(call.arg(2).to_data().ok());
                            // A pause past the deadline ends in the script's timeout, below.
                            let pause = if timer != 0 && cleared.remove(&timer) {
                                Duration::ZERO
                            } else {
                                Duration::from_secs_f64(left.min(86_400_000.0) / 1000.0)
                            };
                            let (handle, registration) = AbortHandle::new_pair();
                            if timer != 0 {
                                timers.insert(timer, handle);
                            }
                            // A cleared timer settles at once; the shim then skips its callback.
                            let wait = Abortable::new(tokio::time::sleep(pause), registration);
                            in_flight
                                .push(Box::pin(wait.map(move |_| (id, None, Ok(JsonValue::Null)))));
                        }
                        FN_SEARCH => {
                            let args_data = call.arg(0).to_data().unwrap_or(Data::Undefined);
                            let args_json = data_to_json(&args_data);
                            progress.tool_calls += 1;
                            let disp = dispatcher.clone();
                            in_flight.push(Box::pin(async move {
                                let res = disp.search(args_json).await;
                                (id, None, res)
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
                    Ok(Some((done_id, index, outcome))) => {
                        if let Some(record) = index.and_then(|i| progress.calls.get_mut(i)) {
                            record.finish(&outcome);
                        }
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

/// A timer's ID from the shim, or 0 for a plain sleep.
fn timer_id(arg: Option<Data>) -> u64 {
    match arg {
        Some(Data::Number(n)) if n.is_finite() && n >= 1.0 => n as u64,
        _ => 0,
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
                Ok(
                    json!({ "query": args["query"], "tools": [{ "name": "rex_terminals_writeLine" }] }),
                )
            })
        }

        fn describe(&self, name: &str) -> JsonValue {
            json!({ "name": name, "description": "mock tool" })
        }
    }

    async fn run(code: &str, timeout: Duration) -> Result<CodeModeOutput, CodeModeError> {
        run_keeping_progress(code, timeout)
            .await
            .map_err(|failure| failure.error)
    }

    async fn run_keeping_progress(
        code: &str,
        timeout: Duration,
    ) -> Result<CodeModeOutput, CodeModeFailure> {
        let limits = CodeModeLimits {
            timeout,
            ..CodeModeLimits::default()
        };
        DjsCodeModeEngine::new()
            .execute(code, json!({}), limits, Arc::new(MockDispatcher))
            .await
    }

    #[tokio::test]
    async fn a_script_that_throws_keeps_what_its_calls_returned() {
        let failure = run_keeping_progress(
            r#"
            console.log("starting");
            const { markId } = await tools.rex_terminals_writeLine({ text: "make" });
            const pending = tools.rex_sleep({});
            try { await tools.rex_fail({}); } catch (e) {}
            await tools.rex_open({});
            "#,
            Duration::from_secs(10),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(failure.error, CodeModeError::Runtime(_)),
            "{}",
            failure.error
        );
        let progress = failure.progress;
        assert_eq!(progress.console, vec!["starting"]);
        let outcomes: Vec<(&str, &CallOutcome)> = progress
            .calls
            .iter()
            .map(|c| (c.tool.as_str(), &c.outcome))
            .collect();
        assert_eq!(
            outcomes,
            vec![
                (
                    "rex_terminals_writeLine",
                    &CallOutcome::Returned {
                        result: json!({ "markId": "mark-1" })
                    }
                ),
                ("rex_sleep", &CallOutcome::Unfinished),
                (
                    "rex_fail",
                    &CallOutcome::Failed {
                        code: "RexSessionNotFound".into()
                    }
                ),
                (
                    "rex_open",
                    &CallOutcome::Failed {
                        code: "Error".into()
                    }
                ),
            ]
        );
    }

    #[test]
    fn a_summary_keeps_ids_and_short_fields() {
        assert_eq!(
            summarize(&json!({
                "block_ids": ["block:1"], "blockIds": ["block:1"], "window_id": "window:1",
                "agent": { "blockId": "block:2", "msg": "long text" },
                "exitCode": 3, "timedOut": false, "output": "lots of output",
            })),
            json!({
                "blockIds": ["block:1"], "window_id": "window:1", "agent.blockId": "block:2",
                "exitCode": 3, "timedOut": false,
            })
        );
        assert_eq!(summarize(&json!({ "ok": "yes" })), json!({ "ok": "yes" }));
        let long = summarize(&json!({ "text": "x".repeat(500) }));
        assert!(long.as_str().unwrap().ends_with('…'), "{long}");
    }

    #[tokio::test]
    async fn rex_namespaces_call_the_same_tools() {
        let out = run(
            r#"const w = await rex.terminals.writeLine({ text: "ls" }); return w.markId;"#,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert_eq!(out.value, json!("mark-1"));
        assert_eq!(out.tool_calls, 1);
    }

    #[tokio::test]
    async fn timers_pause_on_the_host_clock() {
        let out = run(
            r#"
            const started = Date.now();
            await sleep(120);
            const order: string[] = [];
            const cancelled = setTimeout(() => order.push("cancelled"), 10);
            clearTimeout(cancelled);
            await new Promise((done) => setTimeout((tag: string) => { order.push(tag); done(null); }, 30, "fired"));
            return { slept: Date.now() - started, order };
            "#,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert!(
            out.value["slept"].as_f64().unwrap() >= 140.0,
            "{}",
            out.value
        );
        assert_eq!(out.value["order"], json!(["fired"]));
        assert_eq!(out.tool_calls, 0, "a pause isn't a tool call");
    }

    /// A timer still pending when the script returns doesn't hold up the result.
    #[tokio::test]
    async fn pending_timers_do_not_delay_the_result() {
        let started = Instant::now();
        let out = run(
            r#"
            setTimeout(() => {}, 60_000);
            const cancelled = setTimeout(() => {}, 60_000);
            clearTimeout(cancelled);
            const winner = await Promise.race([sleep(60_000).then(() => "late"), sleep(10).then(() => "soon")]);
            return winner;
            "#,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert_eq!(out.value, json!("soon"));
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
    }

    /// Found in review: a cleared timer's wait went on, so a script stuck on a promise waited
    /// it out before the deadlock was reported.
    #[tokio::test]
    async fn a_cleared_timer_stops_waiting() {
        let started = Instant::now();
        let err = run(
            r#"
            const timer = setTimeout(() => {}, 60_000);
            await sleep(10);
            clearTimeout(timer);
            clearTimeout(setTimeout(() => {}, 60_000));
            await new Promise(() => {});
            "#,
            Duration::from_secs(30),
        )
        .await
        .unwrap_err();
        let message = err.to_string();
        assert!(
            message.contains("never settles") || message.contains("deadlocked"),
            "{message}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
    }

    /// Found in review: a timer's wait began only once the script next waited, so one set
    /// before a stretch of work fired that much late.
    #[tokio::test]
    async fn a_timer_counts_from_when_it_was_set() {
        // The busy loop must not run out of fuel first, however fast the machine.
        let limits = CodeModeLimits {
            timeout: Duration::from_secs(10),
            fuel: u64::MAX / 4,
            ..CodeModeLimits::default()
        };
        let out = DjsCodeModeEngine::new()
            .execute(
                r#"
            const t0 = Date.now();
            const fired = new Promise((done) => setTimeout(() => done(Date.now()), 300));
            while (Date.now() - t0 < 600) {}
            const busy = Date.now() - t0;
            return { busy, late: (await fired) - t0 - busy };
            "#,
                json!({}),
                limits,
                Arc::new(MockDispatcher),
            )
            .await
            .unwrap();
        assert!(
            out.value["busy"].as_f64().unwrap() >= 600.0,
            "{}",
            out.value
        );
        // Already due when the script waits, rather than 300ms after.
        assert!(out.value["late"].as_f64().unwrap() < 150.0, "{}", out.value);
    }

    #[tokio::test]
    async fn a_pause_past_the_deadline_ends_with_the_timeout() {
        let started = Instant::now();
        let err = run("await sleep(60_000); return 1;", Duration::from_millis(200))
            .await
            .unwrap_err();
        assert!(matches!(err, CodeModeError::Timeout(200)), "{err}");
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[tokio::test]
    async fn the_search_and_describe_tools_work_inside_a_script() {
        let out = run(
            r#"
            const found = await tools.rex_search({ query: "write" });
            const described = await tools.rex_describe({ names: ["rex_terminals_writeLine"] });
            const one = await tools.rex_describe({ name: "rex_terminals_run" });
            const searched = await tools.rex_describe({ query: "write" });
            let error;
            try { await tools.rex_describe({}); } catch (e) { error = e.code; }
            return { found: found.query, names: [...described.tools, ...one.tools, ...searched.tools].map((t) => t.name), error };
            "#,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert_eq!(out.value["found"], "write");
        assert_eq!(
            out.value["names"],
            json!([
                "rex_terminals_writeLine",
                "rex_terminals_run",
                "rex_terminals_writeLine"
            ])
        );
        assert_eq!(out.value["error"], "RexInvalidInput");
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
        assert!(matches!(err.error, CodeModeError::OutOfFuel));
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
