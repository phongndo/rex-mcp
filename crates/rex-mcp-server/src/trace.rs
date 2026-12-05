//! Opt-in call trace for measuring how agents use the tools: with `REX_MCP_TRACE` set to a
//! file path, every MCP tool call and every Rex operation (including those a Code Mode script
//! makes) appends one JSON line saying what was called, whether it failed and how much it
//! returned. Nothing is recorded when the variable is unset.

use std::io::Write;
use std::sync::{Mutex, OnceLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value, json};

use crate::error::ToolError;

static SINK: OnceLock<Option<Mutex<std::fs::File>>> = OnceLock::new();

fn sink() -> Option<&'static Mutex<std::fs::File>> {
    SINK.get_or_init(|| {
        let path = std::env::var_os("REX_MCP_TRACE").filter(|p| !p.is_empty())?;
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .ok()
            .map(Mutex::new)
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
            fields.insert("args".into(), clip(args));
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

/// The arguments, with long strings cut so a trace line stays small.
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
