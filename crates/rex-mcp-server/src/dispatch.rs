use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use rex_client::{AmbientContext, OutputPattern, RexError, RexPasteFile, RexRuntimePool};
use rex_codemode::ToolDispatcher;
use rex_policy::{ActionRequest, PolicyEngine, Principal};
use serde_json::{Map, Value, json};

use crate::catalog::{OperationKind, OperationSpec, describe_operation, search_operations};
use crate::webhooks::{DEFAULT_WEBHOOK_TTL_SECS, SubscribeRequest, WebhookBroker};

/// Policy-enforced Rex dispatcher shared by `--mode=tools` and `rex-codemode` (`djs-embed`).
#[derive(Clone)]
pub struct RexDispatcher {
    pool: Arc<RexRuntimePool>,
    catalog: Arc<Vec<OperationSpec>>,
    policy: PolicyEngine,
    principal: Principal,
    ambient: AmbientContext,
    webhooks: WebhookBroker,
}

impl RexDispatcher {
    pub fn new(
        pool: Arc<RexRuntimePool>,
        catalog: Arc<Vec<OperationSpec>>,
        policy: PolicyEngine,
        principal: Principal,
        ambient: AmbientContext,
        webhooks: WebhookBroker,
    ) -> Self {
        Self {
            pool,
            catalog,
            policy,
            principal,
            ambient,
            webhooks,
        }
    }

    pub fn principal(&self) -> &Principal {
        &self.principal
    }

    pub fn catalog(&self) -> &[OperationSpec] {
        &self.catalog
    }

    /// Resolves ambient `here: { sessionId, blockId }`, falling back to `target.resolve` when only
    /// `REX_BLOCK` is set (Rex `0.1.0-preview.23`+).
    pub async fn resolve_here(&self) -> Value {
        let block_id = self.ambient.block_id.clone();
        let mut session_id = self.ambient.session_id.clone();
        if session_id.is_none()
            && let Some(ref bid) = block_id
            && let Ok(Some(resolved)) = self.pool.local().session_for_block(bid).await
        {
            session_id = Some(resolved);
        }
        json!({
            "sessionId": session_id,
            "blockId": block_id,
        })
    }

    pub async fn run_search(&self, args: Value) -> Value {
        let query = args.get("query").and_then(Value::as_str);
        let namespace = args.get("namespace").and_then(Value::as_str);
        let limit = args
            .get("limit")
            .and_then(Value::as_u64)
            .map(|n| n as usize);
        let here = if query.is_none() && namespace.is_none() {
            self.resolve_here().await
        } else {
            json!({
                "sessionId": self.ambient.session_id,
                "blockId": self.ambient.block_id,
            })
        };
        search_operations(
            &self.catalog,
            &self.principal,
            query,
            namespace,
            limit,
            here,
        )
    }

    pub fn run_describe(&self, name: &str) -> Value {
        describe_operation(&self.catalog, &self.principal, name)
    }

    /// Authorizes and executes a single Rex operation by name (`rex_<op>` or `<op>`).
    pub async fn dispatch(&self, raw_name: &str, args: Value) -> Result<Value, String> {
        let bare = raw_name.strip_prefix("rex_").unwrap_or(raw_name);
        let op = self
            .catalog
            .iter()
            .find(|o| o.name == bare)
            .ok_or_else(|| format!("RexInvalidInput: unknown operation `{raw_name}`"))?;

        let obj = args.as_object().cloned().unwrap_or_default();
        let host = obj
            .get("host")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("local");
        let timeout = obj
            .get("requestTimeoutMs")
            .and_then(Value::as_u64)
            .map(Duration::from_millis);
        let session_id = obj
            .get("sessionId")
            .or_else(|| obj.get("session_id"))
            .and_then(Value::as_str);
        let block_id = obj
            .get("blockId")
            .or_else(|| obj.get("block_id"))
            .and_then(Value::as_str);
        let session_label = obj.get("label").and_then(Value::as_str);

        self.policy
            .authorize(
                &self.principal,
                &ActionRequest {
                    operation: op.name,
                    required_scope: op.scope,
                    is_mutation: op.is_mutation,
                    host,
                    session_id,
                    session_label,
                    block_id,
                },
            )
            .map_err(|denied| format!("PolicyDenied: {denied}"))?;

        if op.name == "webhooks_list" {
            let subs = self.webhooks.list(&self.principal.id).await;
            return Ok(json!({ "webhooks": subs }));
        }
        if op.name == "webhooks_unsubscribe" {
            let id = req_str(&obj, "id", "id")?;
            let removed = self.webhooks.unsubscribe(&self.principal.id, id).await?;
            return Ok(json!({ "unsubscribed": removed, "id": id }));
        }

        let client = self
            .pool
            .client_for(Some(host))
            .await
            .map_err(|e| e.to_string())?;

        if op.name == "webhooks_subscribe" {
            let url = req_str(&obj, "url", "url")?.to_owned();
            let events: Vec<String> = obj
                .get("events")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let sid = session_id.map(str::to_owned);
            let bid = block_id.map(str::to_owned);
            let secret = obj.get("secret").and_then(Value::as_str).map(str::to_owned);
            let ttl_secs = obj
                .get("ttlSec")
                .or_else(|| obj.get("ttl_sec"))
                .and_then(Value::as_u64)
                .unwrap_or(DEFAULT_WEBHOOK_TTL_SECS);
            let once = obj.get("once").and_then(Value::as_bool).unwrap_or(false);
            let resp = self
                .webhooks
                .subscribe(
                    self.principal.clone(),
                    self.policy.clone(),
                    client,
                    host.to_owned(),
                    SubscribeRequest {
                        url,
                        events,
                        session_id: sid,
                        block_id: bid,
                        secret,
                        ttl_secs,
                        once,
                    },
                )
                .await?;
            return serde_json::to_value(resp).map_err(|e| e.to_string());
        }

        match op.kind {
            OperationKind::ControlMethod(method) => {
                let payload = to_snake_payload(&obj, &["host", "requestTimeoutMs"]);
                let payload_opt = (!payload.is_empty()).then_some(Value::Object(payload));
                client
                    .call(method, payload_opt, timeout)
                    .await
                    .map_err(|e| e.to_string())
            }
            OperationKind::BlockMethod(short_method) => {
                let sid = req_str(&obj, "sessionId", "session_id")?;
                let bid = req_str(&obj, "blockId", "block_id")?;
                let inner = to_snake_payload(
                    &obj,
                    &[
                        "host",
                        "requestTimeoutMs",
                        "sessionId",
                        "session_id",
                        "blockId",
                        "block_id",
                    ],
                );
                let args_opt = (!inner.is_empty()).then_some(Value::Object(inner));
                client
                    .call_block_method(sid, bid, short_method, args_opt, timeout)
                    .await
                    .map_err(|e| e.to_string())
            }
            OperationKind::Composed => {
                self.dispatch_composed(op.name, host, &client, &obj, timeout)
                    .await
            }
        }
    }

    async fn dispatch_composed(
        &self,
        name: &str,
        host: &str,
        client: &rex_client::RexHostClient,
        obj: &Map<String, Value>,
        timeout: Option<Duration>,
    ) -> Result<Value, String> {
        match name {
            "sessions_create" => {
                let mut payload = to_snake_payload(obj, &["host", "requestTimeoutMs", "cwd"]);
                if let Some(cwd) = obj.get("cwd").and_then(Value::as_str)
                    && !payload.contains_key("initial_windows")
                {
                    payload.insert(
                        "initial_windows".to_owned(),
                        json!([{
                            "layout": {
                                "block": {
                                    "flavor": "com.superlogical.terminal.shell",
                                    "options": { "cwd": cwd }
                                }
                            }
                        }]),
                    );
                }
                let res = client
                    .call("session.create", Some(Value::Object(payload)), timeout)
                    .await
                    .map_err(|e| e.to_string())?;
                if let Some(created_id) = res.get("session_id").and_then(Value::as_str) {
                    self.policy
                        .ownership()
                        .record_session(&self.principal.id, host, created_id);
                }
                Ok(res)
            }
            "blocks_splitBeside" => {
                let sid = req_str(obj, "sessionId", "session_id")?;
                let placement = req_str(obj, "placement", "placement")?;
                let (direction, side) = match placement {
                    "right" => ("horizontal", "after"),
                    "left" => ("horizontal", "before"),
                    "below" => ("vertical", "after"),
                    "above" => ("vertical", "before"),
                    other => {
                        return Err(format!(
                            "RexInvalidInput: placement `{other}` must be right|left|above|below"
                        ));
                    }
                };
                let layout = if let Some(explicit) = obj.get("layout") {
                    explicit.clone()
                } else {
                    let mut opts = Map::new();
                    if let Some(cwd) = obj.get("cwd").and_then(Value::as_str) {
                        opts.insert("cwd".to_owned(), Value::String(cwd.to_owned()));
                    }
                    if let Some(cmd) = obj.get("command") {
                        opts.insert("command".to_owned(), cmd.clone());
                    }
                    let mut block = json!({
                        "flavor": "com.superlogical.terminal.shell",
                    });
                    if let Some(label) = obj.get("label").and_then(Value::as_str) {
                        block["label"] = Value::String(label.to_owned());
                    }
                    if !opts.is_empty() {
                        block["options"] = Value::Object(opts);
                    }
                    json!({ "block": block })
                };
                let mut payload = json!({
                    "session_id": sid,
                    "direction": direction,
                    "side": side,
                    "layout": layout,
                });
                if let Some(anchor) = obj
                    .get("anchorId")
                    .or_else(|| obj.get("anchor_id"))
                    .and_then(Value::as_str)
                {
                    payload["anchor_id"] = Value::String(anchor.to_owned());
                }
                if let Some(wid) = obj
                    .get("windowId")
                    .or_else(|| obj.get("window_id"))
                    .and_then(Value::as_str)
                {
                    payload["window_id"] = Value::String(wid.to_owned());
                }
                if let Some(ratio) = obj.get("ratio") {
                    payload["ratio"] = ratio.clone();
                }
                if let Some(focus) = obj.get("focus") {
                    payload["focus"] = focus.clone();
                }
                client
                    .call("session.new_split", Some(payload), timeout)
                    .await
                    .map_err(|e| e.to_string())
            }
            "terminals_mark" => {
                let sid = req_str(obj, "sessionId", "session_id")?;
                let bid = req_str(obj, "blockId", "block_id")?;
                let mark_id = client
                    .mark(sid, bid, timeout)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(json!({ "markId": mark_id }))
            }
            "terminals_writeLine" => {
                let sid = req_str(obj, "sessionId", "session_id")?;
                let bid = req_str(obj, "blockId", "block_id")?;
                let text = req_str(obj, "text", "text")?;
                let mark_id = client
                    .write_line(sid, bid, text, timeout)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(json!({ "markId": mark_id }))
            }
            "terminals_waitForOutput" => {
                let sid = req_str(obj, "sessionId", "session_id")?;
                let bid = req_str(obj, "blockId", "block_id")?;
                let pattern_val = obj
                    .get("match")
                    .ok_or_else(|| "RexInvalidInput: missing `match`".to_owned())?;
                let pattern: OutputPattern = serde_json::from_value(pattern_val.clone())
                    .map_err(|e| format!("RexInvalidInput: invalid `match`: {e}"))?;
                let since = obj.get("since").and_then(Value::as_str);
                let lines = obj.get("lines").and_then(Value::as_u64).map(|n| n as usize);
                let wait_ms = req_u64(obj, "timeoutMs")?;
                match client
                    .wait_for_output(
                        sid,
                        bid,
                        &pattern,
                        since,
                        lines,
                        Duration::from_millis(wait_ms),
                    )
                    .await
                {
                    Ok(Some(found)) => Ok(json!({ "timedOut": false, "match": found })),
                    Ok(None) => Ok(json!({ "timedOut": true })),
                    Err(e) => Err(e.to_string()),
                }
            }
            "terminals_waitForQuiet" => {
                let sid = req_str(obj, "sessionId", "session_id")?;
                let bid = req_str(obj, "blockId", "block_id")?;
                let quiet_ms = req_u64(obj, "quietForMs")?;
                let wait_ms = req_u64(obj, "timeoutMs")?;
                match client
                    .wait_for_quiet(
                        sid,
                        bid,
                        Duration::from_millis(quiet_ms),
                        Duration::from_millis(wait_ms),
                    )
                    .await
                {
                    Ok(true) => Ok(json!({ "timedOut": false, "quiet": true })),
                    Ok(false) => Ok(json!({ "timedOut": true })),
                    Err(e) => Err(e.to_string()),
                }
            }
            "terminals_waitForExit" => {
                let sid = req_str(obj, "sessionId", "session_id")?;
                let bid = req_str(obj, "blockId", "block_id")?;
                let wait_ms = req_u64(obj, "timeoutMs")?;
                match client
                    .wait_for_exit(sid, bid, Duration::from_millis(wait_ms))
                    .await
                {
                    Ok(Some(code)) => Ok(json!({
                        "timedOut": false,
                        "exit": { "exitCode": code, "error": null }
                    })),
                    Ok(None) => Ok(json!({ "timedOut": true })),
                    Err(e) => Err(e.to_string()),
                }
            }
            "terminals_readTail" => {
                let sid = req_str(obj, "sessionId", "session_id")?;
                let bid = req_str(obj, "blockId", "block_id")?;
                let max_bytes = obj
                    .get("maxBytes")
                    .and_then(Value::as_u64)
                    .map(|n| n as usize);
                let text = client
                    .read_tail(sid, bid, max_bytes, timeout)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(json!({
                    "lines": text.line_strings(),
                    "truncated": text.truncated,
                }))
            }
            "terminals_read" => {
                let sid = req_str(obj, "sessionId", "session_id")?;
                let bid = req_str(obj, "blockId", "block_id")?;
                let args = to_snake_payload(
                    obj,
                    &[
                        "host",
                        "requestTimeoutMs",
                        "sessionId",
                        "session_id",
                        "blockId",
                        "block_id",
                    ],
                );
                let args_opt = (!args.is_empty()).then_some(Value::Object(args));
                let content = client
                    .read_full(sid, bid, args_opt, timeout)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(Value::String(content))
            }
            "terminals_readFile" => {
                let sid = req_str(obj, "sessionId", "session_id")?;
                let bid = req_str(obj, "blockId", "block_id")?;
                let path = req_str(obj, "path", "path")?;
                let encoding = obj
                    .get("encoding")
                    .and_then(Value::as_str)
                    .unwrap_or("utf8");
                if encoding != "utf8" && encoding != "base64" {
                    return Err(format!(
                        "RexInvalidInput: encoding `{encoding}` must be \"utf8\" or \"base64\""
                    ));
                }
                let max_bytes = obj
                    .get("maxBytes")
                    .or_else(|| obj.get("max_bytes"))
                    .and_then(Value::as_u64)
                    .map(|n| n.min(64 * 1024 * 1024) as usize);
                let if_none_match = obj
                    .get("ifNoneMatch")
                    .or_else(|| obj.get("if_none_match"))
                    .and_then(Value::as_str);

                let downloaded = client
                    .read_file(sid, bid, path, if_none_match, max_bytes, None, timeout)
                    .await
                    .map_err(|e| e.to_string())?;

                if downloaded.not_modified {
                    return Ok(json!({
                        "info": downloaded.info,
                        "notModified": true,
                    }));
                }

                let bytes_read = downloaded.bytes.len();
                let content = if encoding == "base64" {
                    BASE64_STANDARD.encode(&downloaded.bytes)
                } else {
                    String::from_utf8(downloaded.bytes).map_err(|_| {
                        "RexInvalidInput: file is binary or invalid UTF-8; retry with encoding \"base64\"".to_owned()
                    })?
                };
                Ok(json!({
                    "info": downloaded.info,
                    "notModified": false,
                    "encoding": encoding,
                    "bytesRead": bytes_read,
                    "content": content,
                }))
            }
            "terminals_pasteFiles" => {
                let sid = req_str(obj, "sessionId", "session_id")?;
                let bid = req_str(obj, "blockId", "block_id")?;
                let raw_files = obj
                    .get("files")
                    .and_then(Value::as_array)
                    .filter(|arr| !arr.is_empty())
                    .ok_or_else(|| "RexInvalidInput: missing non-empty `files` array".to_owned())?;

                let mut files = Vec::with_capacity(raw_files.len());
                for (idx, item) in raw_files.iter().enumerate() {
                    let entry = item.as_object().ok_or_else(|| {
                        format!("RexInvalidInput: files[{idx}] must be an object")
                    })?;
                    let name = entry
                        .get("name")
                        .and_then(Value::as_str)
                        .filter(|s| !s.trim().is_empty())
                        .ok_or_else(|| {
                            format!("RexInvalidInput: files[{idx}] missing non-empty `name`")
                        })?
                        .to_owned();
                    let text = entry.get("text").and_then(Value::as_str);
                    let b64 = entry.get("base64").and_then(Value::as_str);
                    let bytes = match (text, b64) {
                        (Some(t), None) => t.as_bytes().to_vec(),
                        (None, Some(b)) => BASE64_STANDARD.decode(b).map_err(|e| {
                            format!("RexInvalidInput: files[{idx}] invalid base64: {e}")
                        })?,
                        _ => {
                            return Err(format!(
                                "RexInvalidInput: files[{idx}] must specify exactly one of `text` or `base64`"
                            ));
                        }
                    };
                    files.push(RexPasteFile { name, bytes });
                }

                let total_bytes = client
                    .paste_files(sid, bid, &files, None, timeout)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(json!({
                    "pasted": files.len(),
                    "totalBytes": total_bytes,
                }))
            }
            "events_waitFor" => {
                let ev_type = obj.get("type").and_then(Value::as_str);
                let sid = obj
                    .get("sessionId")
                    .or_else(|| obj.get("session_id"))
                    .and_then(Value::as_str);
                let bid = obj
                    .get("blockId")
                    .or_else(|| obj.get("block_id"))
                    .and_then(Value::as_str);
                let wait_ms = req_u64(obj, "timeoutMs")?;
                match client
                    .wait_for_event(ev_type, sid, bid, Duration::from_millis(wait_ms))
                    .await
                {
                    Ok(Some(ev)) => Ok(json!({ "timedOut": false, "event": ev })),
                    Ok(None) => Ok(json!({ "timedOut": true })),
                    Err(e) => Err(e.to_string()),
                }
            }
            "targets_sessionForBlock" => {
                let bid = req_str(obj, "blockId", "block_id")?;
                let sid = client
                    .session_for_block(bid)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(json!({ "sessionId": sid }))
            }
            "api_call" => {
                let method = req_str(obj, "method", "method")?;
                let payload = obj.get("payload").cloned();
                client
                    .call(method, payload, timeout)
                    .await
                    .map_err(|e| e.to_string())
            }
            other => {
                Err(RexError::InvalidInput(format!("unhandled operation `{other}`")).to_string())
            }
        }
    }
}

impl ToolDispatcher for RexDispatcher {
    fn call(
        &self,
        name: String,
        args: Value,
    ) -> Pin<Box<dyn Future<Output = Result<Value, String>> + Send + '_>> {
        Box::pin(async move { self.dispatch(&name, args).await })
    }

    fn search(
        &self,
        args: Value,
    ) -> Pin<Box<dyn Future<Output = Result<Value, String>> + Send + '_>> {
        Box::pin(async move { Ok(self.run_search(args).await) })
    }

    fn describe(&self, name: &str) -> Value {
        self.run_describe(name)
    }
}

fn req_str<'a>(obj: &'a Map<String, Value>, camel: &str, snake: &str) -> Result<&'a str, String> {
    obj.get(camel)
        .or_else(|| obj.get(snake))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("RexInvalidInput: missing required string `{camel}`"))
}

fn req_u64(obj: &Map<String, Value>, key: &str) -> Result<u64, String> {
    obj.get(key)
        .and_then(|v| {
            v.as_u64().or_else(|| {
                v.as_f64()
                    .filter(|f| f.is_finite() && *f >= 0.0 && f.fract() == 0.0)
                    .map(|f| f as u64)
            })
        })
        .ok_or_else(|| format!("RexInvalidInput: missing required non-negative integer `{key}`"))
}

fn to_snake_payload(obj: &Map<String, Value>, skip: &[&str]) -> Map<String, Value> {
    let mut out = Map::new();
    for (k, v) in obj {
        if skip.contains(&k.as_str()) {
            continue;
        }
        out.insert(camel_to_snake(k), v.clone());
    }
    out
}

fn camel_to_snake(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 4);
    for (idx, ch) in input.chars().enumerate() {
        if ch.is_ascii_uppercase() {
            if idx > 0 {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}
