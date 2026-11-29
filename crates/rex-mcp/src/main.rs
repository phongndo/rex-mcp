mod install;
mod tailscale;

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use rex_auth::{AuthStore, OAuthConfig, default_auth_store_path};
use rex_client::{AmbientContext, RexConfig, RexRuntimePool};
use rex_mcp_server::http::{serve_http_listener, shutdown_signal};
use rex_mcp_server::{ExposureMode, RexMcpHandler, WebhookBroker, WebhookConfig, serve_stdio};
use rex_policy::{
    AuditLogger, GrantPolicy, HostRule, OwnershipRegistry, PolicyEngine, Preset, Principal,
};
use serde_json::json;
use tracing_subscriber::EnvFilter;

use crate::install::{
    InstallMode, InstallOptions, InstallTarget, apply_plans, plan_installs, resolve_home_dir,
};
use crate::tailscale::{
    TailscaleExposure, TailscaleGuard, discover_dns_name, format_tailscale_url,
    print_connection_guide,
};

#[derive(Parser)]
#[command(
    name = "rex-mcp",
    version,
    about = "Universal MCP server for Rex with embedded djs Code Mode, OAuth 2.1, and scoped permissions"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, ValueEnum)]
enum ModeArg {
    Codemode,
    Tools,
}

impl From<ModeArg> for ExposureMode {
    fn from(value: ModeArg) -> Self {
        match value {
            ModeArg::Codemode => ExposureMode::CodeMode,
            ModeArg::Tools => ExposureMode::Tools,
        }
    }
}

#[derive(Subcommand)]
enum Command {
    /// Run as a local stdio MCP server (for Claude Code, Codex, OpenCode, Pi, agy, fx, Zed, etc.)
    Stdio {
        #[arg(long, value_enum, default_value_t = ModeArg::Codemode)]
        mode: ModeArg,
        /// Permission preset for the local stdio session (readonly, sandboxed, operator, full)
        #[arg(long, default_value = "full")]
        preset: String,
        /// Explicit Rex server address (socket path or URL); defaults to REX_SERVER / local socket
        #[arg(long)]
        server: Option<String>,
        /// Optional append-only JSONL audit log path
        #[arg(long)]
        audit_log: Option<PathBuf>,
    },
    /// Run as an authenticated Streamable HTTP + OAuth 2.1 MCP server (for Grok Bot, Dots, Muse, etc.)
    Serve {
        /// Loopback bind address (never bind 0.0.0.0 without TLS + reverse proxy)
        #[arg(long, default_value = "127.0.0.1:7298")]
        bind: SocketAddr,
        /// Public HTTPS base URL advertised in OAuth 2.1 metadata (auto-detected with --tailscale-serve/funnel)
        #[arg(long)]
        public_url: Option<String>,
        /// Expose privately over your Tailscale tailnet via `tailscale serve` and tear down on exit
        #[arg(long, conflicts_with = "tailscale_funnel")]
        tailscale_serve: bool,
        /// Expose publicly on the internet via `tailscale funnel` (for Dots, Muse, Claude Web) and tear down on exit
        #[arg(long, conflicts_with = "tailscale_serve")]
        tailscale_funnel: bool,
        /// External HTTPS port for Tailscale Serve/Funnel (Funnel allows 443, 8443, or 10000)
        #[arg(long, default_value_t = 443)]
        tailscale_port: u16,
        /// Comma-separated private webhook hosts. Use http://hostname to opt into plaintext.
        #[arg(long, value_delimiter = ',')]
        webhook_allow_hosts: Vec<String>,
        #[arg(long, value_enum, default_value_t = ModeArg::Codemode)]
        mode: ModeArg,
        /// Explicit Rex server address
        #[arg(long)]
        server: Option<String>,
        /// Auth state file path (0600)
        #[arg(long)]
        auth_store: Option<PathBuf>,
        /// Optional append-only JSONL audit log path
        #[arg(long)]
        audit_log: Option<PathBuf>,
    },
    #[command(hide = true)]
    TailscaleRoute {
        #[arg(value_enum)]
        exposure: TailscaleExposure,
        port: u16,
        target: String,
    },
    /// Generate or write MCP config snippets for local harnesses (dry-run by default; pass --write to apply)
    Install {
        /// Harness config to target
        #[arg(long, value_enum)]
        target: InstallTarget,
        /// Tool exposure mode (`auto` picks `tools` for Codex/OpenCode/Pi and `codemode` for all others)
        #[arg(long, value_enum, default_value_t = InstallMode::Auto)]
        mode: InstallMode,
        /// Local stdio permission preset (readonly, sandboxed, operator, full)
        #[arg(long, default_value = "full")]
        preset: String,
        /// Binary path written to harness config (defaults to `rex-mcp` on PATH)
        #[arg(long, default_value = "rex-mcp")]
        bin_path: String,
        /// Atomically write merged config files instead of previewing
        #[arg(long)]
        write: bool,
    },
    /// Generate a 10-minute one-time pairing code for OAuth 2.1 browser consent (T3-style)
    Pair {
        /// Maximum preset the paired client may receive (readonly, sandboxed, operator, full)
        #[arg(long, default_value = "sandboxed")]
        preset: String,
        /// Optional label for this pairing grant
        #[arg(long)]
        label: Option<String>,
        /// Comma-separated allowed Rex host labels, or "*" (defaults to preset's host rule)
        #[arg(long)]
        hosts: Option<String>,
        /// Pairing code lifetime in seconds
        #[arg(long, default_value_t = 600)]
        ttl_secs: u64,
        #[arg(long)]
        auth_store: Option<PathBuf>,
    },
    /// Manage scoped Bearer tokens and OAuth sessions
    Auth {
        #[command(subcommand)]
        action: AuthCommand,
    },
    /// Verify Rex socket connectivity, API revision negotiation, hosts, and ambient context
    Doctor {
        #[arg(long)]
        server: Option<String>,
        #[arg(long)]
        auth_store: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum AuthCommand {
    Token {
        #[command(subcommand)]
        action: TokenCommand,
    },
}

#[derive(Subcommand)]
enum TokenCommand {
    /// Mint a scoped Bearer token (plaintext printed once)
    Create {
        #[arg(long)]
        label: String,
        #[arg(long, default_value = "sandboxed")]
        preset: String,
        /// Comma-separated allowed Rex host labels, or "*"
        #[arg(long)]
        hosts: Option<String>,
        /// Optional RFC 8707 audience URL (e.g. https://box.tailnet.ts.net/mcp)
        #[arg(long)]
        audience: Option<String>,
        /// Token lifetime in days (0 = no expiration)
        #[arg(long, default_value_t = 30)]
        ttl_days: u64,
        #[arg(long)]
        auth_store: Option<PathBuf>,
    },
    /// List issued tokens and OAuth grants
    List {
        #[arg(long)]
        auth_store: Option<PathBuf>,
    },
    /// Revoke a token or OAuth session by ID
    Revoke {
        id: String,
        #[arg(long)]
        auth_store: Option<PathBuf>,
    },
}

fn parse_policy(preset_str: &str, hosts_arg: Option<&str>) -> Result<(Preset, GrantPolicy)> {
    let preset = Preset::from_str(preset_str)?;
    let mut policy = GrantPolicy::from_preset(preset);
    if let Some(raw) = hosts_arg {
        let trimmed = raw.trim();
        if trimmed == "*" {
            policy.hosts = HostRule::All;
        } else {
            let set: BTreeSet<String> = trimmed
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
            policy.hosts = HostRule::AllowList { hosts: set };
        }
    }
    Ok((preset, policy))
}

fn make_rex_config(server: Option<&str>) -> Result<RexConfig> {
    let cfg = match server {
        Some(addr) => RexConfig::with_address(addr)?,
        None => RexConfig::from_env()?,
    };
    Ok(cfg)
}

fn make_audit(path: Option<PathBuf>) -> Result<AuditLogger> {
    match path {
        Some(p) => Ok(AuditLogger::file(p)?),
        None => Ok(AuditLogger::noop()),
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let mut runtime = match cli.command {
        Command::Stdio { .. } | Command::Serve { .. } => {
            tokio::runtime::Builder::new_multi_thread()
        }
        _ => tokio::runtime::Builder::new_current_thread(),
    };
    runtime.enable_all().build()?.block_on(run(cli))
}

async fn run(cli: Cli) -> Result<()> {
    // Always log to stderr so stdout stays strictly clean for stdio MCP frames.
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .init();

    match cli.command {
        Command::Stdio {
            mode,
            preset,
            server,
            audit_log,
        } => {
            let (preset_val, _) = parse_policy(&preset, None)?;
            let cfg = make_rex_config(server.as_deref())?;
            let ambient = cfg.ambient.clone();
            let pool = Arc::new(RexRuntimePool::new(cfg));
            let policy = PolicyEngine::new(OwnershipRegistry::new(), make_audit(audit_log)?);
            let handler = RexMcpHandler::new(
                mode.into(),
                pool,
                policy,
                Principal::local_stdio(preset_val),
                ambient,
            );
            serve_stdio(handler).await?;
        }
        Command::Serve {
            bind,
            public_url,
            tailscale_serve,
            tailscale_funnel,
            tailscale_port,
            webhook_allow_hosts,
            mode,
            server,
            auth_store,
            audit_log,
        } => {
            let exposure = if tailscale_funnel {
                Some(TailscaleExposure::Funnel)
            } else if tailscale_serve {
                Some(TailscaleExposure::Serve)
            } else {
                None
            };

            let listener = tokio::net::TcpListener::bind(bind).await?;
            let bound = listener.local_addr()?;
            let base = match (public_url, exposure) {
                (Some(url), _) => url,
                (None, Some(_)) => {
                    let dns = discover_dns_name().await?;
                    format_tailscale_url(&dns, tailscale_port)
                }
                (None, None) => format!("http://{bound}"),
            };

            let cfg = make_rex_config(server.as_deref())?;
            let pool = Arc::new(RexRuntimePool::new(cfg));
            let store_path = auth_store.unwrap_or_else(default_auth_store_path);
            let store = AuthStore::open(&store_path)?;
            let oauth_cfg = OAuthConfig::from_public_base(&base);
            let policy = PolicyEngine::new(OwnershipRegistry::new(), make_audit(audit_log)?);
            let webhooks = WebhookBroker::new(WebhookConfig {
                allowed_hosts: webhook_allow_hosts,
                ..WebhookConfig::default()
            });
            // Remote HTTP never trusts an unauthenticated default principal; middleware enforces Bearer/OAuth.
            let handler = RexMcpHandler::new(
                mode.into(),
                pool,
                policy,
                Principal {
                    id: "remote:readonly".to_owned(),
                    label: "remote-readonly".to_owned(),
                    policy: GrantPolicy::from_preset(Preset::ReadOnly),
                },
                AmbientContext::default(),
            )
            .with_webhooks(webhooks);

            let mut guard = match exposure {
                Some(exp) => Some(TailscaleGuard::start(exp, bound, tailscale_port).await?),
                None => None,
            };
            print_connection_guide(exposure, &oauth_cfg.public_base_url);
            eprintln!(
                "OAuth 2.1 metadata: {}",
                oauth_cfg.protected_resource_metadata_url()
            );
            eprintln!("Auth store: {}", store_path.display());
            // Keep the address reserved until the foreground route has been released,
            // including while axum drains requests and drops its listener.
            let reservation = listener.into_std()?;
            let listener = tokio::net::TcpListener::from_std(reservation.try_clone()?)?;
            let shutdown = async {
                if let Some(guard) = &mut guard {
                    tokio::select! {
                        biased;
                        result = shutdown_signal() => result,
                        result = guard.wait() => result,
                    }
                } else {
                    shutdown_signal().await
                }
            };
            let served = serve_http_listener(listener, oauth_cfg, store, handler, shutdown).await;
            if let Some(guard) = &mut guard {
                guard.stop().await?;
            }
            drop(reservation);
            served?;
        }
        Command::TailscaleRoute {
            exposure,
            port,
            target,
        } => {
            tailscale::run_route_worker(exposure, port, &target).await?;
        }
        Command::Install {
            target,
            mode,
            preset,
            bin_path,
            write,
        } => {
            let (preset_val, _) = parse_policy(&preset, None)?;
            let home_dir = resolve_home_dir()?;
            let config_dir = std::env::var_os("XDG_CONFIG_HOME")
                .map(PathBuf::from)
                .filter(|dir| dir.is_absolute())
                .unwrap_or_else(|| home_dir.join(".config"));
            let codex_dir = std::env::var_os("CODEX_HOME")
                .map(PathBuf::from)
                .filter(|dir| !dir.as_os_str().is_empty())
                .unwrap_or_else(|| home_dir.join(".codex"));
            let opts = InstallOptions {
                target,
                mode,
                preset: preset_val.as_str().to_owned(),
                bin_path,
                home_dir,
                config_dir,
                codex_dir,
            };
            let plans = plan_installs(&opts)?;
            if plans.is_empty() {
                bail!("no install targets selected");
            }
            if write {
                apply_plans(&plans)?;
                for plan in &plans {
                    println!(
                        "Wrote {} ({} mode) -> {}",
                        plan.harness,
                        plan.resolved_mode,
                        plan.path.display()
                    );
                }
            } else {
                for plan in &plans {
                    println!(
                        "# {} ({} mode) -> {}",
                        plan.harness,
                        plan.resolved_mode,
                        plan.path.display()
                    );
                    println!("{}\n", plan.snippet);
                }
                println!("Dry-run only. Re-run with `--write` to merge into these files.");
            }
        }
        Command::Pair {
            preset,
            label,
            hosts,
            ttl_secs,
            auth_store,
        } => {
            let (preset_val, policy) = parse_policy(&preset, hosts.as_deref())?;
            let store_path = auth_store.unwrap_or_else(default_auth_store_path);
            let store = AuthStore::open(&store_path)?;
            let issued = store.create_pairing_code(
                label,
                preset_val,
                policy,
                Duration::from_secs(ttl_secs),
            )?;
            println!("{}", serde_json::to_string_pretty(&issued)?);
        }
        Command::Auth { action } => match action {
            AuthCommand::Token { action } => match action {
                TokenCommand::Create {
                    label,
                    preset,
                    hosts,
                    audience,
                    ttl_days,
                    auth_store,
                } => {
                    let (_, policy) = parse_policy(&preset, hosts.as_deref())?;
                    let store_path = auth_store.unwrap_or_else(default_auth_store_path);
                    let store = AuthStore::open(&store_path)?;
                    let seconds = ttl_days
                        .checked_mul(86_400)
                        .context("token TTL too large")?;
                    let ttl = (seconds > 0).then(|| Duration::from_secs(seconds));
                    let issued = store.create_bearer_token(label, policy, audience, ttl)?;
                    println!("{}", serde_json::to_string_pretty(&issued)?);
                }
                TokenCommand::List { auth_store } => {
                    let store_path = auth_store.unwrap_or_else(default_auth_store_path);
                    let store = AuthStore::open(&store_path)?;
                    let list = store.list_tokens()?;
                    println!("{}", serde_json::to_string_pretty(&list)?);
                }
                TokenCommand::Revoke { id, auth_store } => {
                    let store_path = auth_store.unwrap_or_else(default_auth_store_path);
                    let store = AuthStore::open(&store_path)?;
                    store.revoke_token(&id)?;
                    println!("{}", json!({ "revoked": id }));
                }
            },
        },
        Command::Doctor { server, auth_store } => {
            let cfg = make_rex_config(server.as_deref())?;
            let endpoint = cfg.endpoint.display();
            let ambient = cfg.ambient.clone();
            let pool = RexRuntimePool::new(cfg);
            let local = pool.local();
            let welcome = local.connect().await?;
            let hosts = local.call("hosts.list", None, None).await.ok();
            let resolved_session = match (&ambient.session_id, &ambient.block_id) {
                (Some(s), _) => Some(s.clone()),
                (None, Some(b)) => local.session_for_block(b).await.ok().flatten(),
                (None, None) => None,
            };
            let store_path = auth_store.unwrap_or_else(default_auth_store_path);
            // Report store problems alongside connectivity instead of aborting the diagnosis.
            let (token_count, store_error) =
                match AuthStore::open(&store_path).and_then(|store| store.list_tokens()) {
                    Ok(tokens) => (Some(tokens.len()), None),
                    Err(e) => (None, Some(e.to_string())),
                };
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "endpoint": endpoint,
                    "apiRevision": welcome.api_revision,
                    "apiServerRevision": welcome.api_server_revision,
                    "clientId": welcome.client_id,
                    "maxMessageBytes": welcome.max_message_bytes,
                    "ambient": {
                        "sessionId": resolved_session,
                        "blockId": ambient.block_id,
                    },
                    "hosts": hosts.and_then(|h| h.get("hosts").cloned()),
                    "authStore": {
                        "path": store_path.display().to_string(),
                        "tokens": token_count,
                        "error": store_error,
                    }
                }))?
            );
        }
    }

    Ok(())
}
