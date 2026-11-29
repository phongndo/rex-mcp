use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};

use serde::Serialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::{ActionRequest, PolicyDenied, Principal};

#[derive(Clone, Debug, Serialize)]
pub struct AuditEntry {
    pub timestamp: String,
    pub principal_id: String,
    pub principal_label: String,
    pub host: String,
    pub operation: String,
    pub required_scope: String,
    pub session_id: Option<String>,
    pub block_id: Option<String>,
    pub decision: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl AuditEntry {
    pub(crate) fn from_decision(
        principal: &Principal,
        action: &ActionRequest<'_>,
        denied: Option<&PolicyDenied>,
    ) -> Self {
        let timestamp = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned());
        Self {
            timestamp,
            principal_id: principal.id.clone(),
            principal_label: principal.label.clone(),
            host: action.host.to_owned(),
            operation: action.operation.to_owned(),
            required_scope: action.required_scope.as_str().to_owned(),
            session_id: action.session_id.map(str::to_owned),
            block_id: action.block_id.map(str::to_owned),
            decision: if denied.is_some() { "deny" } else { "allow" },
            reason: denied.map(ToString::to_string),
        }
    }
}

/// Append-only JSONL audit sink.
#[derive(Clone, Default)]
pub struct AuditLogger {
    file: Option<Arc<Mutex<File>>>,
}

impl AuditLogger {
    pub fn noop() -> Self {
        Self { file: None }
    }

    pub fn file(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(Self {
            file: Some(Arc::new(Mutex::new(file))),
        })
    }

    pub fn record(&self, entry: AuditEntry) {
        let Some(file) = &self.file else {
            return;
        };
        if let Ok(line) = serde_json::to_string(&entry)
            && let Ok(mut guard) = file.lock()
        {
            let _ = writeln!(guard, "{line}");
        }
    }
}
