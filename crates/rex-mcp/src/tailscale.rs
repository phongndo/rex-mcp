use rustix::process::{Pid, Signal, WaitId, WaitIdOptions, kill_process_group, waitid};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::AsFd;
use std::os::unix::process::ExitStatusExt;
use std::process::Stdio;
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::net::unix::pipe;
use tokio::process::{Child, ChildStdin, Command};
use tokio::time::{sleep, timeout};

use anyhow::{Context, Result, bail};
use serde_json::Value;

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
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
pub async fn discover_dns_name() -> Result<String> {
    let val = tailscale_json(&["status", "--json", "--peers=false"]).await?;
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

async fn tailscale_json(args: &[&str]) -> Result<Value> {
    let out = timeout(
        Duration::from_secs(5),
        Command::new("tailscale")
            .args(args)
            .kill_on_drop(true)
            .output(),
    )
    .await
    .context("Tailscale status timed out")?
    .context("could not start the Tailscale CLI")?;
    if !out.status.success() {
        bail!(
            "Tailscale status failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(serde_json::from_slice(&out.stdout)?)
}

fn proxy_target(mut addr: SocketAddr) -> String {
    if addr.ip().is_unspecified() {
        addr.set_ip(match addr.ip() {
            IpAddr::V4(_) => Ipv4Addr::LOCALHOST.into(),
            IpAddr::V6(_) => Ipv6Addr::LOCALHOST.into(),
        });
    }
    format!("http://{addr}")
}

fn route_ready(config: &Value, port: u16, target: &str, exposure: TailscaleExposure) -> bool {
    let Some(sessions) = config["Foreground"].as_object() else {
        return false;
    };
    let suffix = format!(":{port}");
    sessions.values().any(|session| {
        let Some(routes) = session["Web"].as_object() else {
            return false;
        };
        routes.iter().any(|(authority, route)| {
            let public = session["AllowFunnel"][authority].as_bool().unwrap_or(false);
            authority.ends_with(&suffix)
                && route["Handlers"]["/"]["Proxy"].as_str() == Some(target)
                && public == (exposure == TailscaleExposure::Funnel)
        })
    })
}

/// Owns a foreground Tailscale lease. The helper's stdin is a lifeline so a
/// crash or SIGKILL of the HTTP server also releases the route.
pub struct TailscaleGuard {
    worker: Child,
    group: Option<Pid>,
    exits: tokio::signal::unix::Signal,
    lifeline: Option<ChildStdin>,
}

impl TailscaleGuard {
    pub async fn start(
        exposure: TailscaleExposure,
        bind: SocketAddr,
        https_port: u16,
    ) -> Result<Self> {
        if https_port == 0
            || (exposure == TailscaleExposure::Funnel && !matches!(https_port, 443 | 8443 | 10000))
        {
            bail!("invalid HTTPS port {https_port} for {}", exposure.label());
        }
        let target = proxy_target(bind);
        let before = tailscale_json(&["serve", "status", "--json"]).await?;
        let port = https_port.to_string();
        let port_in_use = |config: &Value| {
            config
                .get("TCP")
                .and_then(|ports| ports.get(&port))
                .is_some()
        };
        if port_in_use(&before)
            || before
                .get("Foreground")
                .and_then(Value::as_object)
                .is_some_and(|sessions| sessions.values().any(port_in_use))
        {
            bail!("Tailscale HTTPS port {https_port} already has a listener");
        }
        let exits = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::child())?;
        let mut worker = Command::new(std::env::current_exe()?)
            .arg("tailscale-route")
            .arg(exposure.subcommand())
            .arg(https_port.to_string())
            .arg(&target)
            .process_group(0)
            .stdin(Stdio::piped())
            .spawn()
            .context("starting Tailscale route helper")?;
        let lifeline = worker.stdin.take();
        let group = Pid::from_raw(worker.id().expect("new child has a pid") as i32);
        let mut guard = Self {
            worker,
            lifeline,
            group,
            exits,
        };
        let ready = timeout(Duration::from_secs(60), async {
            let mut delay = Duration::from_millis(100);
            loop {
                tokio::select! {
                    result = guard.wait() => { result?; bail!("Tailscale route exited during startup"); },
                    config = tailscale_json(&["serve", "status", "--json"]) => {
                        if config.is_ok_and(|config| route_ready(&config, https_port, &target, exposure)) { return Ok(()); }
                    }
                }
                sleep(delay).await;
                delay = (delay * 2).min(Duration::from_secs(2));
            }
        }).await.context("Tailscale did not confirm the foreground route").and_then(|result| result);
        if let Err(err) = ready {
            if let Err(cleanup) = guard.stop().await {
                return Err(err.context(format!("route cleanup failed: {cleanup}")));
            }
            return Err(err);
        }
        Ok(guard)
    }

    // Keep the group leader waitable until its descendants have been signalled:
    // reaping it first would allow the numeric process-group ID to be recycled.
    async fn wait_for_exit(&mut self) -> Result<()> {
        if let Some(group) = self.group {
            let options = WaitIdOptions::EXITED | WaitIdOptions::NOWAIT | WaitIdOptions::NOHANG;
            while rustix::io::retry_on_intr(|| waitid(WaitId::Pid(group), options))
                .context("observing Tailscale helper exit")?
                .is_none()
            {
                self.exits
                    .recv()
                    .await
                    .context("child signal stream closed")?;
            }
        }
        Ok(())
    }

    pub async fn wait(&mut self) -> Result<()> {
        self.wait_for_exit().await?;
        let status = self.terminate_and_reap().await?;
        if status.success() || status.signal() == Some(Signal::TERM.as_raw()) {
            return Ok(());
        }
        bail!("Tailscale route exited while serving ({status})")
    }

    async fn terminate_and_reap(&mut self) -> Result<std::process::ExitStatus> {
        if let Some(group) = self.group {
            match kill_process_group(group, Signal::KILL) {
                Ok(()) | Err(rustix::io::Errno::SRCH) => {
                    self.group = None;
                }
                Err(rustix::io::Errno::PERM) => {
                    // Darwin returns EPERM when only the zombie leader remains.
                    // Reap only an exited child, then verify the group has disappeared.
                    if let Some(status) = self.worker.try_wait()? {
                        self.group = None;
                        if rustix::process::test_kill_process_group(group)
                            == Err(rustix::io::Errno::SRCH)
                        {
                            return Ok(status);
                        }
                    }
                    bail!("permission denied terminating Tailscale process group");
                }
                Err(err) => return Err(err.into()),
            }
        }
        Ok(self.worker.wait().await?)
    }

    pub async fn stop(&mut self) -> Result<()> {
        drop(self.lifeline.take());
        let waited = timeout(Duration::from_secs(1), self.wait_for_exit()).await;
        self.terminate_and_reap().await?;
        if let Ok(result) = waited {
            result?;
        }
        Ok(())
    }
}

impl Drop for TailscaleGuard {
    fn drop(&mut self) {
        if let Some(group) = self.group {
            let _ = kill_process_group(group, Signal::KILL);
        }
    }
}

// The foreground Tailscale CLI owns a watch on tailscaled that releases its
// port on disconnect. It does not observe stdin, so this helper ties that
// process to the lifetime of our HTTP listener on both Darwin and Linux.
pub async fn run_route_worker(exposure: TailscaleExposure, port: u16, target: &str) -> Result<()> {
    let mut lifeline = pipe::Receiver::from_owned_fd(io::stdin().as_fd().try_clone_to_owned()?)
        .context("route helper requires a parent pipe")?;
    let mut command = Command::new("tailscale");
    #[cfg(target_os = "linux")]
    {
        let parent = rustix::process::getpid();
        // SAFETY: the post-fork hook only invokes prctl and getppid.
        unsafe {
            command.pre_exec(move || {
                rustix::process::set_parent_process_death_signal(Some(Signal::KILL))?;
                if rustix::process::getppid() != Some(parent) {
                    return Err(io::Error::from_raw_os_error(
                        rustix::io::Errno::SRCH.raw_os_error(),
                    ));
                }
                Ok(())
            });
        }
    }
    let mut child = command
        .arg(exposure.subcommand())
        .arg(format!("--https={port}"))
        .arg(target)
        .stdin(Stdio::null())
        .stdout(Stdio::from(io::stderr().as_fd().try_clone_to_owned()?))
        .kill_on_drop(true)
        .spawn()
        .context("starting foreground Tailscale route")?;
    let mut marker = [0];
    tokio::select! {
        biased;
        _ = rex_mcp_server::http::shutdown_signal() => {
            child.kill().await?;
        }
        status = child.wait() => {
            let status = status?;
            if status.signal() != Some(Signal::TERM.as_raw()) { bail!("Tailscale exited with {status}"); }
        }
        closed = lifeline.read(&mut marker) => {
            closed?;
            child.kill().await?;
        }
    }
    Ok(())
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
    #[test]
    fn proxy_and_exposure_match_the_acquired_socket() {
        assert_eq!(
            proxy_target("[::]:4012".parse().unwrap()),
            "http://[::1]:4012"
        );
        assert_eq!(
            proxy_target("127.0.0.2:42".parse().unwrap()),
            "http://127.0.0.2:42"
        );
        let target = "http://[::1]:4012";
        let config = serde_json::json!({"Foreground": {"test-session": {
            "Web": {"box.ts.net:443": {"Handlers": {"/": {"Proxy": target}}}},
            "AllowFunnel": {"box.ts.net:443": true}
        }}});
        assert!(route_ready(&config, 443, target, TailscaleExposure::Funnel));
        assert!(!route_ready(
            &config,
            8443,
            target,
            TailscaleExposure::Funnel
        ));
        assert!(!route_ready(&config, 443, target, TailscaleExposure::Serve));
    }
}
