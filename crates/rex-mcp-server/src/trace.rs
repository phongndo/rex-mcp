//! Opt-in call trace for measuring how agents use the tools: with `REX_MCP_TRACE` set to a
//! file path, every MCP tool call and every Rex operation (including those a Code Mode script
//! makes) appends one JSON line saying what was called, whether it failed and how much it
//! returned. Nothing is recorded when the variable is unset.
//!
//! An operation's line keeps the arguments that say what it acted on and how (IDs, labels,
//! the command or script a terminal runs, its folder, a wait's pattern), and only the size of
//! the rest: typed text, pasted prompts, file contents, request bodies and raw payloads. Of
//! `env` and `headers` it keeps the names, and of a URL its origin. A secret written into a
//! command or script, rather than passed in `env`, is kept with it. The file is readable by
//! its owner only.

use std::io::Write;
use std::sync::{Mutex, OnceLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value, json};

use crate::error::ToolError;

static SINK: OnceLock<Option<Mutex<std::fs::File>>> = OnceLock::new();

fn sink() -> Option<&'static Mutex<std::fs::File>> {
    SINK.get_or_init(|| {
        let path = std::env::var_os("REX_MCP_TRACE").filter(|p| !p.is_empty())?;
        let mut options = std::fs::OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let file = options.open(path).ok()?;
        // The mode applies only to a file it creates.
        #[cfg(unix)]
        let _ = file.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o600));
        Some(Mutex::new(file))
    })
    .as_ref()
}

pub fn enabled() -> bool {
    sink().is_some()
}

/// A call being timed; `finish` writes its line.
pub struct Span {
    start: Instant,
    fields: Map<String, Value>,
}

impl Span {
    pub fn start(layer: &str, name: &str, args: &Value) -> Option<Self> {
        if !enabled() {
            return None;
        }
        let mut fields = Map::new();
        fields.insert("layer".into(), json!(layer));
        fields.insert("name".into(), json!(name));
        fields.insert(
            "argsBytes".into(),
            json!(serde_json::to_vec(args).map_or(0, |v| v.len())),
        );
        if layer == "op" {
            fields.insert("args".into(), redact(args));
        }
        Some(Self {
            start: Instant::now(),
            fields,
        })
    }

    pub fn set(&mut self, key: &str, value: Value) {
        self.fields.insert(key.into(), value);
    }

    pub fn finish(mut self, outcome: Result<usize, &ToolError>) {
        let ms = self.start.elapsed().as_millis() as u64;
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64);
        self.fields.insert("ts".into(), json!(ts));
        self.fields.insert("ms".into(), json!(ms));
        match outcome {
            Ok(bytes) => {
                self.fields.insert("ok".into(), json!(true));
                self.fields.insert("resultBytes".into(), json!(bytes));
            }
            Err(error) => {
                self.fields.insert("ok".into(), json!(false));
                self.fields
                    .insert("code".into(), json!(error.code.as_str()));
                let message = error.to_string();
                let message: String = message.chars().take(400).collect();
                self.fields.insert("message".into(), json!(message));
                self.fields
                    .insert("resultBytes".into(), json!(error.to_string().len()));
            }
        }
        if let Some(file) = sink()
            && let Ok(mut file) = file.lock()
        {
            let _ = writeln!(file, "{}", Value::Object(self.fields));
        }
    }
}

/// Arguments kept as given (long strings cut): what an operation acted on and how.
const KEPT: &[&str] = &[
    "sessionId",
    "blockId",
    "blockIds",
    "windowId",
    "layerId",
    "anchorId",
    "anchorBlockId",
    "otherBlockId",
    "beforeBlockId",
    "afterBlockId",
    "beforeWindowId",
    "host",
    "label",
    "windowLabel",
    "command",
    "script",
    "cwd",
    "shell",
    "login",
    "interactive",
    "keepOpen",
    "placement",
    "ratio",
    "focus",
    "newWindow",
    "match",
    "pattern",
    "since",
    "lines",
    "timeoutMs",
    "requestTimeoutMs",
    "port",
    "targetHost",
    "method",
    "states",
    "names",
    "name",
    "action",
    "finish",
    "after",
    "maxBytes",
    "chunkBytes",
    "offset",
    "details",
    "events",
    "zoom",
    "size",
    "bounds",
];

/// The arguments for an operation's trace line: see the module docs.
fn redact(args: &Value) -> Value {
    match args {
        Value::Object(fields) => Value::Object(
            fields
                .iter()
                .map(|(key, value)| (key.clone(), redact_field(key, value)))
                .collect(),
        ),
        other => withheld(other),
    }
}

fn redact_field(key: &str, value: &Value) -> Value {
    match (key, value) {
        ("env" | "headers", Value::Object(fields)) => Value::Object(
            fields
                .keys()
                .map(|name| (name.clone(), json!("…")))
                .collect(),
        ),
        // A query string can carry a token.
        ("path", Value::String(path)) => match path.split_once('?') {
            Some((path, _)) => json!(format!("{path}?…")),
            None => clip(value),
        },
        // A webhook URL's path can be its secret, and the authority can carry a password.
        ("url", Value::String(url)) => {
            let (scheme, rest) = url.split_once("://").unwrap_or(("", url));
            let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
            let host = authority.rsplit('@').next().unwrap_or_default();
            json!(format!("{scheme}://{host}/…"))
        }
        _ if KEPT.contains(&key) => clip(value),
        _ => withheld(value),
    }
}

/// A value left out of the trace: its size, or itself if a number, boolean or null.
fn withheld(value: &Value) -> Value {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => value.clone(),
        _ => json!(format!(
            "<{} bytes>",
            serde_json::to_vec(value).map_or(0, |v| v.len())
        )),
    }
}

/// The value, with long strings cut so a trace line stays small.
fn clip(value: &Value) -> Value {
    match value {
        Value::String(s) if s.len() > 300 => {
            json!(format!("{}…", s.chars().take(300).collect::<String>()))
        }
        Value::Array(items) => Value::Array(items.iter().map(clip).collect()),
        Value::Object(fields) => {
            Value::Object(fields.iter().map(|(k, v)| (k.clone(), clip(v))).collect())
        }
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_stay_out_of_an_operations_arguments() {
        let args = json!({
            "sessionId": "session:1",
            "command": ["python3", "-m", "http.server"],
            "env": { "API_TOKEN": "hunter2" },
            "headers": { "Authorization": "Bearer hunter2" },
            "text": "hunter2",
            "secret": "hunter2hunter2hunter2",
            "body": "{\"password\":\"hunter2\"}",
            "payload": { "token": "hunter2" },
            "path": "/api?token=hunter2",
            "url": "https://user:hunter2@hooks.example.com/services/hunter2",
            "port": 8080,
        });
        let traced = redact(&args);
        let line = traced.to_string();
        assert!(!line.contains("hunter2"), "{line}");
        assert_eq!(traced["command"], args["command"]);
        assert_eq!(traced["sessionId"], "session:1");
        assert_eq!(traced["port"], 8080);
        assert_eq!(traced["env"], json!({ "API_TOKEN": "…" }));
        assert_eq!(traced["path"], "/api?…");
        assert_eq!(traced["url"], "https://hooks.example.com/…");
    }
}
