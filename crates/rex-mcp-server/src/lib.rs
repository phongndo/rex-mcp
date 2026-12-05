//! Dual-mode (`codemode` / `tools`) and dual-transport (`stdio` / Streamable HTTP) MCP server for Rex.

mod agents;
mod aliases;
pub mod catalog;
pub mod dispatch;
pub mod error;
mod files;
pub mod handler;
pub mod http;
pub mod keys;
mod launched;
pub mod schema;
mod suggest;
pub mod tools;
mod trace;
mod tunnels;
mod webhook_delivery;
pub mod webhooks;

pub use catalog::{
    OperationSpec, REX_INSTRUCTIONS, build_catalog, describe_operation, search_operations,
};
pub use dispatch::RexDispatcher;
pub use error::{ErrorCode, ToolError};
pub use handler::{ExposureMode, RexMcpHandler};
pub use http::{build_http_app, serve_http};
pub use webhooks::{WebhookBroker, WebhookConfig};

use rmcp::ServiceExt;
use rmcp::transport::stdio;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};
use tokio::sync::Semaphore;

/// Serves MCP over stdin/stdout for local CLI and IDE harnesses.
pub async fn serve_stdio(handler: RexMcpHandler) -> anyhow::Result<()> {
    let service = handler.serve(stdio()).await?;
    service.waiting().await?;
    Ok(())
}

// Weak entries let unrelated, completed grants release their quotas without retaining identities.
#[derive(Clone, Default)]
struct PrincipalLimits(Arc<Mutex<HashMap<String, Weak<Semaphore>>>>);

impl PrincipalLimits {
    fn slots(&self, principal: &str, limit: usize) -> Arc<Semaphore> {
        let mut entries = self.0.lock().unwrap();
        if let Some(slots) = entries.get(principal).and_then(Weak::upgrade) {
            return slots;
        }
        entries.retain(|_, slots| slots.strong_count() > 0);
        let slots = Arc::new(Semaphore::new(limit));
        entries.insert(principal.to_owned(), Arc::downgrade(&slots));
        slots
    }
}

#[cfg(test)]
mod tests {
    use rex_policy::{GrantPolicy, Preset, Principal};
    use serde_json::json;

    use super::*;

    #[test]
    fn search_respects_principal_scopes() {
        let catalog = build_catalog();
        let readonly = Principal {
            id: "oauth:dots".into(),
            label: "dots".into(),
            policy: GrantPolicy::from_preset(Preset::ReadOnly),
        };
        let res = search_operations(
            &catalog,
            &readonly,
            Some("writeLine"),
            None,
            None,
            json!({ "sessionId": null, "blockId": null }),
        );
        let tools = res["tools"].as_array().unwrap();
        assert!(
            tools
                .iter()
                .all(|t| t["scope"] == "rex:read" && t["name"] != "rex_terminals_writeLine")
        );

        let full = Principal::local_stdio(Preset::Full);
        let res_full = search_operations(
            &catalog,
            &full,
            Some("writeLine"),
            None,
            None,
            json!({ "sessionId": null, "blockId": null }),
        );
        assert!(res_full["total"].as_u64().unwrap() >= 1);
        assert_eq!(res_full["tools"][0]["name"], "rex_terminals_writeLine");
    }
}
