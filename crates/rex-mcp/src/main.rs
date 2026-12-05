mod install;
mod prefer;
mod rex_skill;
mod setup;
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
    InstallEnv, InstallMode, InstallOptions, InstallTarget, apply_plans, plan_installs,
    resolve_bin_path,
};
use crate::tailscale::{
    TailscaleExposure, TailscaleGuard, discover_dns_name, format_tailscale_url,
    print_connection_guide,
};

const SETUP_AFTER_HELP: &str = "\
Examples:
  rex-mcp setup                      Configure every agent found, after asking
  rex-mcp setup --target claude,codex --yes
  rex-mcp setup --dry-run            Show the config each agent would get
  rex-mcp setup --prefer-mcp=false   Keep Rex's own agent skill and hook, and remember that
  rex-mcp setup --prefer-mcp         Replace them with rex-mcp's again
  rex-mcp setup --session-naming     Have rex-mcp's hook ask agents to name their session
  rex-mcp setup --remove             Remove rex-mcp from every agent";

#[derive(Parser)]
#[command(
    name = "rex-mcp",
    version,
    about = "MCP server for the Rex terminal multiplexer"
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
    /// Add rex-mcp to the AI agents on this machine
    #[command(after_help = SETUP_AFTER_HELP)]
    Setup {
        /// Agents to configure, comma-separated [default: every agent found]
        #[arg(long = "target", short, value_enum, value_delimiter = ',')]
        targets: Vec<InstallTarget>,
        /// Apply the changes without asking
        #[arg(long, short)]
        yes: bool,
        /// Show the changes without applying them
        #[arg(long, conflicts_with = "yes")]
        dry_run: bool,
        /// Remove rex-mcp from the agents instead
        #[arg(long)]
        remove: bool,
        /// Tool mode; `auto` picks the right one for each agent
        #[arg(long, value_enum, default_value_t = InstallMode::Auto)]
        mode: InstallMode,
        /// Permission preset: readonly, sandboxed, operator or full
        #[arg(long, default_value = "full")]
        preset: String,
        /// Command agents run to start rex-mcp [default: the rex-mcp on PATH]
        #[arg(long)]
        bin_path: Option<String>,
        /// Replace Rex's own `rex` skill and SessionStart hook, which steer agents to the rex
        /// CLI, with rex-mcp's, and have `rex skill remove` take any other copies of Rex's.
        /// `--prefer-mcp=false` removes rex-mcp's and gives back Rex's where they replaced
        /// it. Setup remembers either choice [default: the choice made last, or true]
        #[arg(
            long,
            value_name = "BOOL",
            num_args = 0..=1,
            require_equals = true,
            default_missing_value = "true",
            conflicts_with = "remove"
        )]
        prefer_mcp: Option<bool>,
        /// Whether rex-mcp's hook asks agents to name their Rex session after their work
        /// [default: keep the choice Rex's or rex-mcp's hook made]
        #[arg(
            long,
            value_name = "BOOL",
            num_args = 0..=1,
            require_equals = true,
            default_missing_value = "true",
            conflicts_with = "remove"
        )]
        session_naming: Option<bool>,
    },
    /// Print what an agent hook tells the agent
    #[command(hide = true)]
    Hook {
        #[command(subcommand)]
        event: HookEvent,
    },
    /// Run an MCP server over stdio for a local agent
    Stdio {
        /// codemode exposes rex_search, rex_describe, rex_call and rex_execute; tools exposes every operation
        #[arg(long, value_enum, default_value_t = ModeArg::Codemode)]
        mode: ModeArg,
        /// Permission preset: readonly, sandboxed, operator or full
        #[arg(long, default_value = "full")]
        preset: String,
        /// Rex hosts the agent may use, comma-separated (include "local"), or "*" [default: the preset's]
        #[arg(long)]
        hosts: Option<String>,
        /// Rex server address (socket path or URL) [default: $REX_SERVER or the local socket]
        #[arg(long)]
        server: Option<String>,
        /// Append every permission decision to this JSON Lines file
        #[arg(long)]
        audit_log: Option<PathBuf>,
        /// Ask for approval instead of denying calls outside the preset
        #[arg(long)]
        approvals: bool,
        /// Auth store path [default: ~/.local/state/rex-mcp/auth.json]
        #[arg(long)]
        auth_store: Option<PathBuf>,
    },
    /// Run an authenticated MCP server over HTTP for remote agents
    Serve {
        /// Address to listen on; keep it on loopback and put TLS in front
        #[arg(long, default_value = "127.0.0.1:7298")]
        bind: SocketAddr,
        /// Public HTTPS URL clients use to reach the server (set automatically with Tailscale)
        #[arg(long)]
        public_url: Option<String>,
        /// Publish on your tailnet with Tailscale Serve while the server runs
        #[arg(long, conflicts_with = "tailscale_funnel")]
        tailscale_serve: bool,
        /// Publish on the public internet with Tailscale Funnel while the server runs
        #[arg(long, conflicts_with = "tailscale_serve")]
        tailscale_funnel: bool,
        /// HTTPS port for Tailscale (Funnel allows 443, 8443 or 10000)
        #[arg(long, default_value_t = 443)]
        tailscale_port: u16,
        /// Private hosts webhooks may reach, comma-separated; prefix with http:// to allow plain HTTP
        #[arg(long, value_delimiter = ',')]
        webhook_allow_hosts: Vec<String>,
        /// codemode exposes rex_search, rex_describe, rex_call and rex_execute; tools exposes every operation
        #[arg(long, value_enum, default_value_t = ModeArg::Codemode)]
        mode: ModeArg,
        /// Rex server address (socket path or URL) [default: $REX_SERVER or the local socket]
        #[arg(long)]
        server: Option<String>,
        /// Auth store path [default: ~/.local/state/rex-mcp/auth.json]
        #[arg(long)]
        auth_store: Option<PathBuf>,
        /// Append every permission decision to this JSON Lines file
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
    /// Older form of `setup` for one agent (previews unless --write)
    #[command(hide = true)]
    Install {
        /// Agent to configure
        #[arg(long, value_enum)]
        target: InstallTarget,
        /// Tool mode; `auto` picks the right one for each agent
        #[arg(long, value_enum, default_value_t = InstallMode::Auto)]
        mode: InstallMode,
        /// Permission preset: readonly, sandboxed, operator or full
        #[arg(long, default_value = "full")]
        preset: String,
        /// Command the agent runs to start rex-mcp [default: the rex-mcp on PATH]
        #[arg(long)]
        bin_path: Option<String>,
        /// Write the configuration instead of printing it
        #[arg(long)]
        write: bool,
    },
    /// Create a one-time code that lets a remote agent connect
    Pair {
        /// Most access the client can be granted: readonly, sandboxed, operator or full
        #[arg(long, default_value = "sandboxed")]
        preset: String,
        /// Name shown for the client in `auth token list`
        #[arg(long)]
        label: Option<String>,
        /// Rex hosts the client may use, comma-separated, or "*" [default: the preset's]
        #[arg(long)]
        hosts: Option<String>,
        /// Seconds until the code expires
        #[arg(long, default_value_t = 600)]
        ttl_secs: u64,
        /// Ask for approval instead of denying calls outside the grant
        #[arg(long)]
        approvals: bool,
        /// Auth store path [default: ~/.local/state/rex-mcp/auth.json]
        #[arg(long)]
        auth_store: Option<PathBuf>,
    },
    /// Manage bearer tokens and OAuth grants
    Auth {
        #[command(subcommand)]
        action: AuthCommand,
    },
    /// Serve over Tailscale and print the URL and a pairing code for a remote agent
    Connect {
        /// Publish on the public internet with Tailscale Funnel, not just your tailnet
        #[arg(long)]
        funnel: bool,
        /// Address to listen on
        #[arg(long, default_value = "127.0.0.1:7298")]
        bind: SocketAddr,
        /// HTTPS port for Tailscale (Funnel allows 443, 8443 or 10000)
        #[arg(long, default_value_t = 443)]
        tailscale_port: u16,
        /// Most access the client can be granted: readonly, sandboxed, operator or full
        #[arg(long, default_value = "sandboxed")]
        preset: String,
        /// Name shown for the client in `auth token list`
        #[arg(long)]
        label: Option<String>,
        /// Rex hosts the client may use, comma-separated, or "*" [default: the preset's]
        #[arg(long)]
        hosts: Option<String>,
        /// Deny calls outside the grant instead of asking for approval
        #[arg(long)]
        no_approvals: bool,
        /// Don't draw a QR code of the MCP URL
        #[arg(long)]
        no_qr: bool,
        /// Private hosts webhooks may reach, comma-separated; prefix with http:// to allow plain HTTP
        #[arg(long, value_delimiter = ',')]
        webhook_allow_hosts: Vec<String>,
        /// codemode exposes rex_search, rex_describe, rex_call and rex_execute; tools exposes every operation
        #[arg(long, value_enum, default_value_t = ModeArg::Codemode)]
        mode: ModeArg,
        /// Rex server address (socket path or URL) [default: $REX_SERVER or the local socket]
        #[arg(long)]
        server: Option<String>,
        /// Auth store path [default: ~/.local/state/rex-mcp/auth.json]
        #[arg(long)]
        auth_store: Option<PathBuf>,
        /// Append every permission decision to this JSON Lines file
        #[arg(long)]
        audit_log: Option<PathBuf>,
    },
    /// Review calls that clients asked you to approve
    Approvals {
        #[command(subcommand)]
        action: ApprovalsCommand,
    },
    /// Check the connection to Rex and the auth store
    Doctor {
        /// Rex server address (socket path or URL) [default: $REX_SERVER or the local socket]
        #[arg(long)]
        server: Option<String>,
        /// Auth store path [default: ~/.local/state/rex-mcp/auth.json]
        #[arg(long)]
        auth_store: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum HookEvent {
    /// The context a SessionStart hook gives the agent: where it is and how to reach Rex
    SessionStart {
        /// The agent running the hook, such as claude or codex
        #[arg(long)]
        agent: String,
        /// Tell the agent to name its Rex session after the task
        #[arg(long, value_name = "BOOL", default_value_t = false, action = clap::ArgAction::Set)]
        feature_session_naming: bool,
        /// Set by `setup` when this hook took the place of Rex's; it changes nothing here
        #[arg(long, hide = true)]
        replaces_rex: bool,
    },
}

#[derive(Subcommand)]
enum ApprovalsCommand {
    /// List pending approval requests
    List {
        /// Also show requests decided in the last day
        #[arg(long)]
        all: bool,
        /// Auth store path [default: ~/.local/state/rex-mcp/auth.json]
        #[arg(long)]
        auth_store: Option<PathBuf>,
    },
    /// Approve a request; the agent's call runs once
    Approve {
        /// Request ID from `approvals list`
        id: String,
        /// Also let the client use that session until the server restarts
        #[arg(long)]
        remember: bool,
        /// Auth store path [default: ~/.local/state/rex-mcp/auth.json]
        #[arg(long)]
        auth_store: Option<PathBuf>,
    },
    /// Deny a request
    Deny {
        /// Request ID from `approvals list`
        id: String,
        /// Auth store path [default: ~/.local/state/rex-mcp/auth.json]
        #[arg(long)]
        auth_store: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum AuthCommand {
    /// Create, list and revoke credentials
    Token {
        #[command(subcommand)]
        action: TokenCommand,
    },
}

#[derive(Subcommand)]
enum TokenCommand {
    /// Create a bearer token (printed once)
    Create {
        /// Name shown for the token in `auth token list`
        #[arg(long)]
        label: String,
        /// Permission preset: readonly, sandboxed, operator or full
        #[arg(long, default_value = "sandboxed")]
        preset: String,
        /// Rex hosts the token may use, comma-separated, or "*" [default: the preset's]
        #[arg(long)]
        hosts: Option<String>,
        /// Only accept the token at this MCP URL
        #[arg(long)]
        audience: Option<String>,
        /// Days until the token expires; 0 never expires
        #[arg(long, default_value_t = 30)]
        ttl_days: u64,
        /// Ask for approval instead of denying calls outside the grant
        #[arg(long)]
        approvals: bool,
        /// Auth store path [default: ~/.local/state/rex-mcp/auth.json]
        #[arg(long)]
        auth_store: Option<PathBuf>,
    },
    /// List bearer tokens and OAuth grants
    List {
        /// Auth store path [default: ~/.local/state/rex-mcp/auth.json]
        #[arg(long)]
        auth_store: Option<PathBuf>,
    },
    /// Revoke a token or OAuth grant
    Revoke {
        /// Token or grant ID from `auth token list`
        id: String,
        /// Auth store path [default: ~/.local/state/rex-mcp/auth.json]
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

struct ServeOptions {
    bind: SocketAddr,
    public_url: Option<String>,
    exposure: Option<TailscaleExposure>,
    tailscale_port: u16,
    webhook_allow_hosts: Vec<String>,
    mode: ModeArg,
    server: Option<String>,
    auth_store: Option<PathBuf>,
    audit_log: Option<PathBuf>,
}

/// Pairing issued by `rex-mcp connect` once the server is reachable.
struct ConnectPairing {
    preset: Preset,
    policy: GrantPolicy,
    label: Option<String>,
    qr: bool,
}

async fn run_serve(opts: ServeOptions, pairing: Option<ConnectPairing>) -> Result<()> {
    let exposure = opts.exposure;
    let listener = tokio::net::TcpListener::bind(opts.bind).await?;
    let bound = listener.local_addr()?;
    let base = match (opts.public_url, exposure) {
        (Some(url), _) => url,
        (None, Some(_)) => {
            let dns = discover_dns_name().await?;
            format_tailscale_url(&dns, opts.tailscale_port)
        }
        (None, None) => format!("http://{bound}"),
    };

    let cfg = make_rex_config(opts.server.as_deref())?;
    let pool = Arc::new(RexRuntimePool::new(cfg));
    let store_path = opts.auth_store.unwrap_or_else(default_auth_store_path);
    let store = AuthStore::open(&store_path)?;
    let oauth_cfg = OAuthConfig::from_public_base(&base);
    let policy = PolicyEngine::new(OwnershipRegistry::new(), make_audit(opts.audit_log)?);
    let webhooks = WebhookBroker::new(WebhookConfig {
        allowed_hosts: opts.webhook_allow_hosts,
        ..WebhookConfig::default()
    });
    // Remote HTTP never trusts an unauthenticated default principal; middleware enforces Bearer/OAuth.
    let handler = RexMcpHandler::new(
        opts.mode.into(),
        pool,
        policy,
        Principal {
            id: "remote:readonly".to_owned(),
            label: "remote-readonly".to_owned(),
            policy: GrantPolicy::from_preset(Preset::ReadOnly),
        },
        AmbientContext::default(),
    )
    .with_webhooks(webhooks)
    .with_approvals(store.clone());

    let mut guard = match exposure {
        Some(exp) => Some(TailscaleGuard::start(exp, bound, opts.tailscale_port).await?),
        None => None,
    };
    match pairing {
        Some(pairing) => {
            print_connect_guide(&store, exposure, &oauth_cfg.public_base_url, pairing)?
        }
        None => print_connection_guide(exposure, &oauth_cfg.public_base_url),
    }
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
    Ok(())
}

fn print_connect_guide(
    store: &AuthStore,
    exposure: Option<TailscaleExposure>,
    public_base_url: &str,
    pairing: ConnectPairing,
) -> Result<()> {
    let mcp_url = format!("{}/mcp", public_base_url.trim_end_matches('/'));
    let approvals = pairing.policy.approvals;
    let issued = store.create_pairing_code(
        pairing.label,
        pairing.preset,
        pairing.policy,
        Duration::from_secs(600),
    )?;
    eprintln!();
    match exposure {
        Some(TailscaleExposure::Funnel) => eprintln!(
            "Rex MCP is on the PUBLIC internet via Tailscale Funnel. Only paired clients get in, but anyone can reach the login page."
        ),
        _ => eprintln!("Rex MCP is reachable from devices on your tailnet."),
    }
    eprintln!();
    eprintln!("  MCP URL:       {mcp_url}");
    eprintln!(
        "  Pairing code:  {}   (single use, expires in 10 minutes, at most `{}`)",
        issued.code, issued.max_preset
    );
    if pairing.qr {
        // The QR code carries only the URL; the pairing code never leaves this terminal.
        match qr_art(&mcp_url) {
            Some(art) => {
                eprintln!();
                eprintln!("{art}");
            }
            None => eprintln!("  (the URL is too long for a QR code)"),
        }
    }
    eprintln!();
    eprintln!("  1. In your agent, add a custom MCP connector with the URL above.");
    eprintln!("  2. When the consent page opens, enter the pairing code.");
    if approvals {
        eprintln!(
            "  3. Calls outside the grant wait for you: `rex-mcp approvals list`, then `rex-mcp approvals approve <id>`."
        );
    }
    eprintln!("  Need another code later? Run `rex-mcp pair` while this keeps running.");
    eprintln!();
    Ok(())
}

/// Renders `text` as a terminal QR code (two rows per line).
fn qr_art(text: &str) -> Option<String> {
    let code = qrcode::QrCode::new(text.as_bytes()).ok()?;
    Some(
        code.render::<qrcode::render::unicode::Dense1x2>()
            .quiet_zone(true)
            .build(),
    )
}

/// Escapes control and bidirectional-formatting characters so agent-supplied text cannot
/// rewrite the terminal or disguise itself when printed. Valid JSON stays valid JSON.
fn terminal_safe(text: &str) -> String {
    text.chars()
        .map(|c| {
            let bidi = matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
            if (c.is_control() && c != '\n') || bidi {
                format!("\\u{:04x}", c as u32)
            } else {
                c.to_string()
            }
        })
        .collect()
}

fn run_approvals(action: ApprovalsCommand) -> Result<()> {
    let open =
        |path: Option<PathBuf>| AuthStore::open(path.unwrap_or_else(default_auth_store_path));
    let print = |value: serde_json::Value| -> Result<()> {
        println!("{}", terminal_safe(&serde_json::to_string_pretty(&value)?));
        Ok(())
    };
    match action {
        ApprovalsCommand::List { all, auth_store } => {
            let list = open(auth_store)?.list_approvals(all)?;
            if list.is_empty() && !all {
                eprintln!("No pending approvals.");
            }
            print(serde_json::to_value(list)?)
        }
        ApprovalsCommand::Approve {
            id,
            remember,
            auth_store,
        } => {
            let record = open(auth_store)?.decide_approval(&id, true, remember)?;
            print(serde_json::to_value(record)?)
        }
        ApprovalsCommand::Deny { id, auth_store } => {
            let record = open(auth_store)?.decide_approval(&id, false, false)?;
            print(serde_json::to_value(record)?)
        }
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
            hosts,
            server,
            audit_log,
            approvals,
            auth_store,
        } => {
            let (preset_val, grant) = parse_policy(&preset, hosts.as_deref())?;
            let cfg = make_rex_config(server.as_deref())?;
            let ambient = cfg.ambient.clone();
            let pool = Arc::new(RexRuntimePool::new(cfg));
            let policy = PolicyEngine::new(OwnershipRegistry::new(), make_audit(audit_log)?);
            let mut principal = Principal::local_stdio(preset_val);
            principal.policy.hosts = grant.hosts;
            principal.policy.approvals = approvals;
            let mut handler = RexMcpHandler::new(mode.into(), pool, policy, principal, ambient);
            if approvals {
                let store = AuthStore::open(auth_store.unwrap_or_else(default_auth_store_path))?;
                handler = handler.with_approvals(store);
            }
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
            run_serve(
                ServeOptions {
                    bind,
                    public_url,
                    exposure,
                    tailscale_port,
                    webhook_allow_hosts,
                    mode,
                    server,
                    auth_store,
                    audit_log,
                },
                None,
            )
            .await?;
        }
        Command::Connect {
            funnel,
            bind,
            tailscale_port,
            preset,
            label,
            hosts,
            no_approvals,
            no_qr,
            webhook_allow_hosts,
            mode,
            server,
            auth_store,
            audit_log,
        } => {
            let (preset_val, mut policy) = parse_policy(&preset, hosts.as_deref())?;
            policy.approvals = !no_approvals;
            let exposure = if funnel {
                TailscaleExposure::Funnel
            } else {
                TailscaleExposure::Serve
            };
            run_serve(
                ServeOptions {
                    bind,
                    public_url: None,
                    exposure: Some(exposure),
                    tailscale_port,
                    webhook_allow_hosts,
                    mode,
                    server,
                    auth_store,
                    audit_log,
                },
                Some(ConnectPairing {
                    preset: preset_val,
                    policy,
                    label,
                    qr: !no_qr,
                }),
            )
            .await?;
        }
        Command::Approvals { action } => run_approvals(action)?,
        Command::TailscaleRoute {
            exposure,
            port,
            target,
        } => {
            tailscale::run_route_worker(exposure, port, &target).await?;
        }
        Command::Setup {
            targets,
            yes,
            dry_run,
            remove,
            mode,
            preset,
            bin_path,
            prefer_mcp,
            session_naming,
        } => {
            let (preset_val, _) = parse_policy(&preset, None)?;
            setup::run(setup::SetupArgs {
                targets,
                yes,
                dry_run,
                remove,
                mode,
                preset: preset_val.as_str().to_owned(),
                bin_path,
                prefer_mcp,
                session_naming,
            })?;
        }
        Command::Hook {
            event:
                HookEvent::SessionStart {
                    agent,
                    feature_session_naming,
                    ..
                },
        } => {
            // The agent starts its hooks in the project, where its project settings live.
            let rex_hooks = match (install::InstallEnv::from_process(), std::env::current_dir()) {
                (Ok(env), Ok(cwd)) => prefer::rex_hooks_also_running(&agent, &cwd, &env),
                _ => Vec::new(),
            };
            print!(
                "{}",
                prefer::session_start_context(
                    &AmbientContext::from_env(),
                    feature_session_naming,
                    &rex_hooks,
                )
            );
        }
        Command::Install {
            target,
            mode,
            preset,
            bin_path,
            write,
        } => {
            let (preset_val, _) = parse_policy(&preset, None)?;
            let env = InstallEnv::from_process()?;
            let bin_path = bin_path.unwrap_or_else(|| resolve_bin_path(&env).0);
            let opts = InstallOptions {
                target,
                mode,
                preset: preset_val.as_str().to_owned(),
                bin_path,
                env,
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
            approvals,
            auth_store,
        } => {
            let (preset_val, mut policy) = parse_policy(&preset, hosts.as_deref())?;
            policy.approvals = approvals;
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
                    approvals,
                    auth_store,
                } => {
                    let (_, mut policy) = parse_policy(&preset, hosts.as_deref())?;
                    policy.approvals = approvals;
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
            let integration = InstallEnv::from_process()
                .map(|env| prefer::status(&env, &resolve_bin_path(&env).0))
                .ok();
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
                    },
                    // Per agent, whose SessionStart hook and `rex` skill are installed:
                    // rex, rex-mcp, both (run `rex-mcp setup` again), other or none.
                    "agentIntegration": integration,
                }))?
            );
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn draws_a_qr_code_for_the_mcp_url() {
        let art = qr_art("https://devbox.tail1234.ts.net/mcp").unwrap();
        assert!(art.lines().count() > 10);
        assert!(art.contains('█') || art.contains('▀'));
    }

    /// A hook command the CLI rejected would fail silently behind `|| true`.
    #[test]
    fn setup_writes_hook_commands_the_cli_accepts() {
        for (naming, replaces_rex) in [(false, false), (true, true)] {
            let command = prefer::hook_command("codex", "rex-mcp", naming, replaces_rex);
            let inner = command
                .strip_prefix("/bin/sh -c '")
                .and_then(|rest| rest.strip_suffix(" 2>/dev/null || true'"))
                .unwrap();
            let cli = Cli::try_parse_from(inner.split(' ')).unwrap();
            let Command::Hook {
                event:
                    HookEvent::SessionStart {
                        feature_session_naming,
                        ..
                    },
            } = cli.command
            else {
                panic!("not the hook command");
            };
            assert_eq!(feature_session_naming, naming);
        }
    }

    #[test]
    fn printed_approvals_cannot_smuggle_terminal_controls() {
        let value = json!({ "text": "ok\u{1b}[2J\u{9b}31m\u{202e}gnp.exe" });
        let printed = terminal_safe(&serde_json::to_string_pretty(&value).unwrap());
        assert!(!printed.chars().any(|c| c.is_control() && c != '\n'));
        assert!(!printed.contains('\u{202e}'));
        assert!(printed.contains("\\u202e") && printed.contains("\\u009b"));
        // The output is still JSON with the same content.
        let parsed: serde_json::Value = serde_json::from_str(&printed).unwrap();
        assert_eq!(parsed, value);
    }
}
