//! Dual-mode (`codemode` / `tools`) and dual-transport (`stdio` / Streamable HTTP) MCP server for Rex.

pub mod catalog;
pub mod dispatch;
pub mod handler;
pub mod http;
pub mod webhooks;

pub use catalog::{
    OperationSpec, REX_INSTRUCTIONS, build_catalog, describe_operation, search_operations,
};
pub use dispatch::RexDispatcher;
pub use handler::{ExposureMode, RexMcpHandler};
pub use http::{build_http_app, serve_http};
pub use webhooks::{WebhookBroker, WebhookConfig};

use rmcp::ServiceExt;
use rmcp::transport::stdio;

/// Serves MCP over stdin/stdout for local CLI and IDE harnesses.
pub async fn serve_stdio(handler: RexMcpHandler) -> anyhow::Result<()> {
    let service = handler.serve(stdio()).await?;
    service.waiting().await?;
    Ok(())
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
