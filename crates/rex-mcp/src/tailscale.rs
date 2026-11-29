use std::net::SocketAddr;
use std::process::Command;

use anyhow::{Context, Result, bail};
use serde_json::Value;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TailscaleExposure {
    /// Tailnet-private HTTPS via `tailscale serve`.
    Serve,
    /// Public internet HTTPS via `tailscale funnel` (for cloud agents like OpenAI Dots & Meta Muse).
    Funnel,
}

impl TailscaleExposure {
    fn subcommand(self) -> &'static str {
        match self {
            Self::Serve => "serve",
            Self::Funnel => "funnel",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Serve => "Tailscale Serve (tailnet HTTPS)",
            Self::Funnel => "Tailscale Funnel (public HTTPS)",
        }
    }
}

/// Discovers this machine's Tailscale MagicDNS hostname via `tailscale status --json`.
pub fn discover_dns_name() -> Result<String> {
    let out = Command::new("tailscale")
        .args(["status", "--json"])
        .output()
        .context("failed to execute `tailscale status --json` — is Tailscale installed?")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!("`tailscale status --json` failed: {}", stderr.trim());
    }
    let val: Value = serde_json::from_slice(&out.stdout)
        .context("failed to parse JSON from `tailscale status --json`")?;
    let dns = val
        .pointer("/Self/DNSName")
        .and_then(Value::as_str)
        .map(|s| s.trim_end_matches('.'))
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "Tailscale did not report Self.DNSName — enable MagicDNS or pass --public-url"
            )
        })?;
    Ok(dns.to_owned())
}

/// Formats the public HTTPS URL for a MagicDNS name and HTTPS port.
pub fn format_tailscale_url(dns_name: &str, https_port: u16) -> String {
    let clean = dns_name.trim_end_matches('.');
    if https_port == 443 {
        format!("https://{clean}")
    } else {
        format!("https://{clean}:{https_port}")
    }
}

/// RAII guard that enables `tailscale serve` or `tailscale funnel` on startup and turns it off on exit.
pub struct TailscaleGuard {
    exposure: TailscaleExposure,
    https_port: u16,
    stopped: bool,
}

impl TailscaleGuard {
    pub fn start(exposure: TailscaleExposure, bind: SocketAddr, https_port: u16) -> Result<Self> {
        if exposure == TailscaleExposure::Funnel && !matches!(https_port, 443 | 8443 | 10000) {
            bail!(
                "Tailscale Funnel only supports HTTPS ports 443, 8443, or 10000 (got {https_port})"
            );
        }
        let target = format!("http://127.0.0.1:{}", bind.port());
        let port_flag = format!("--https={https_port}");
        let sub = exposure.subcommand();
        let out = Command::new("tailscale")
            .args([sub, "--bg", &port_flag, &target])
            .output()
            .with_context(|| format!("failed to execute `tailscale {sub}`"))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let stdout = String::from_utf8_lossy(&out.stdout);
            bail!(
                "`tailscale {sub} --bg {port_flag} {target}` failed: {} {}",
                stderr.trim(),
                stdout.trim()
            );
        }
        Ok(Self {
            exposure,
            https_port,
            stopped: false,
        })
    }

    pub fn stop(&mut self) {
        if self.stopped {
            return;
        }
        self.stopped = true;
        let sub = self.exposure.subcommand();
        let port_flag = format!("--https={}", self.https_port);
        let _ = Command::new("tailscale")
            .args([sub, &port_flag, "off"])
            .output();
    }
}

impl Drop for TailscaleGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Prints ready-to-use connection snippets for cloud agents and remote clients.
pub fn print_connection_guide(exposure: Option<TailscaleExposure>, public_base_url: &str) {
    let mcp_url = format!("{}/mcp", public_base_url.trim_end_matches('/'));
    if let Some(exp) = exposure {
        eprintln!("Exposure: {}", exp.label());
    }
    eprintln!("Streamable HTTP MCP endpoint: {mcp_url}");
    eprintln!();
    eprintln!("Connect remote / always-on agents:");
    eprintln!("  OAuth 2.1 (OpenAI Dots, Meta Muse, Claude Web, MCP clients):");
    eprintln!(
        "    1. Run `rex-mcp pair --preset sandboxed --label <agent>` to generate a 10m code."
    );
    eprintln!("    2. Add MCP server URL `{mcp_url}` in the client and approve in browser.");
    eprintln!("  Static Scoped Bearer Token (Grok Bot, CI bots, curl):");
    eprintln!(
        "    rex-mcp auth token create --label grok-bot --preset sandboxed --audience {mcp_url}"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_tailscale_urls_for_default_and_custom_ports() {
        assert_eq!(
            format_tailscale_url("devbox.tail1234.ts.net.", 443),
            "https://devbox.tail1234.ts.net"
        );
        assert_eq!(
            format_tailscale_url("devbox.tail1234.ts.net", 8443),
            "https://devbox.tail1234.ts.net:8443"
        );
    }
}
