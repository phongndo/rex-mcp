use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::ValueEnum;
use jsonc_parser::ParseOptions;
use jsonc_parser::cst::{CstInputValue, CstObject, CstObjectProp, CstRootNode};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// An agent whose MCP configuration rex-mcp can edit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, ValueEnum)]
pub enum InstallTarget {
    Claude,
    ClaudeDesktop,
    Codex,
    Cursor,
    Copilot,
    Gemini,
    Agy,
    Opencode,
    Pi,
    Fx,
    Zed,
    Amp,
    Muse,
    All,
}

pub const SINGLE_TARGETS: [InstallTarget; 13] = [
    InstallTarget::Claude,
    InstallTarget::ClaudeDesktop,
    InstallTarget::Codex,
    InstallTarget::Cursor,
    InstallTarget::Copilot,
    InstallTarget::Gemini,
    InstallTarget::Agy,
    InstallTarget::Opencode,
    InstallTarget::Pi,
    InstallTarget::Fx,
    InstallTarget::Zed,
    InstallTarget::Amp,
    InstallTarget::Muse,
];

impl InstallTarget {
    /// The agent's name as people know it.
    pub fn display_name(self) -> &'static str {
        match self {
            Self::Claude => "Claude Code",
            Self::ClaudeDesktop => "Claude Desktop",
            Self::Codex => "Codex",
            Self::Cursor => "Cursor",
            Self::Copilot => "GitHub Copilot",
            Self::Gemini => "Gemini CLI",
            Self::Agy => "Antigravity",
            Self::Opencode => "OpenCode",
            Self::Pi => "Pi",
            Self::Fx => "fx",
            Self::Zed => "Zed",
            Self::Amp => "Amp",
            Self::Muse => "Muse Code",
            Self::All => "all agents",
        }
    }

    /// The `--target` value.
    pub fn id(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::ClaudeDesktop => "claude-desktop",
            Self::Codex => "codex",
            Self::Cursor => "cursor",
            Self::Copilot => "copilot",
            Self::Gemini => "gemini",
            Self::Agy => "agy",
            Self::Opencode => "opencode",
            Self::Pi => "pi",
            Self::Fx => "fx",
            Self::Zed => "zed",
            Self::Amp => "amp",
            Self::Muse => "muse",
            Self::All => "all",
        }
    }

    /// Apps usually opened from the Dock or a launcher, which never see a Rex pane's environment.
    pub fn is_gui(self) -> bool {
        matches!(self, Self::ClaudeDesktop | Self::Cursor | Self::Zed)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum InstallMode {
    /// Picks `tools` for agents that run their own Code Mode and `codemode` for the rest.
    Auto,
    Codemode,
    Tools,
}

/// The variables Codex passes through to rex-mcp, which it otherwise starts without them.
const CODEX_ENV_VARS: [&str; 4] = ["REX_BLOCK", "REX_SESSION", "REX_SERVER", "XDG_RUNTIME_DIR"];

/// Where each agent keeps its configuration, resolved from the environment once.
#[derive(Clone, Debug)]
pub struct InstallEnv {
    pub home: PathBuf,
    /// `$XDG_CONFIG_HOME`, or `~/.config`.
    pub config_dir: PathBuf,
    pub macos: bool,
    pub claude_dir: Option<PathBuf>,
    pub codex_dir: PathBuf,
    pub copilot_dir: PathBuf,
    pub pi_dir: PathBuf,
    /// Directories searched for agent executables.
    pub path: Vec<PathBuf>,
}

impl InstallEnv {
    pub fn from_process() -> Result<Self> {
        let home = resolve_home_dir()?;
        let var = |name: &str| {
            std::env::var_os(name)
                .map(PathBuf::from)
                .filter(|dir| dir.is_absolute())
        };
        let mut env = Self::for_home(&home);
        if let Some(dir) = var("XDG_CONFIG_HOME") {
            env.config_dir = dir;
        }
        env.claude_dir = var("CLAUDE_CONFIG_DIR");
        if let Some(dir) = var("CODEX_HOME") {
            env.codex_dir = dir;
        }
        if let Some(dir) = var("COPILOT_HOME") {
            env.copilot_dir = dir;
        }
        if let Some(dir) = var("PI_CODING_AGENT_DIR") {
            env.pi_dir = dir;
        }
        env.path = std::env::var_os("PATH")
            .map(|path| std::env::split_paths(&path).collect())
            .unwrap_or_default();
        Ok(env)
    }

    /// Defaults for a home directory, ignoring the process environment.
    pub fn for_home(home: &Path) -> Self {
        Self {
            home: home.to_path_buf(),
            config_dir: home.join(".config"),
            macos: cfg!(target_os = "macos"),
            claude_dir: None,
            codex_dir: home.join(".codex"),
            copilot_dir: home.join(".copilot"),
            pi_dir: home.join(".pi/agent"),
            path: Vec::new(),
        }
    }

    pub(crate) fn on_path(&self, program: &str) -> bool {
        self.path.iter().any(|dir| {
            fs::metadata(dir.join(program))
                .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
        })
    }

    /// Whether the agent appears to be installed, from its executable or its config directory.
    pub fn detects(&self, target: InstallTarget) -> bool {
        let exists = |path: PathBuf| path.exists();
        match target {
            InstallTarget::Claude => {
                self.on_path("claude")
                    || exists(self.claude_json())
                    || exists(self.home.join(".claude"))
            }
            InstallTarget::ClaudeDesktop => {
                exists(self.claude_desktop_config().with_file_name(""))
                    || (self.macos && exists(PathBuf::from("/Applications/Claude.app")))
            }
            InstallTarget::Codex => self.on_path("codex") || exists(self.codex_dir.clone()),
            InstallTarget::Cursor => {
                self.on_path("cursor")
                    || self.on_path("cursor-agent")
                    || exists(self.home.join(".cursor"))
                    || (self.macos && exists(PathBuf::from("/Applications/Cursor.app")))
            }
            InstallTarget::Copilot => self.on_path("copilot") || exists(self.copilot_dir.clone()),
            InstallTarget::Gemini => {
                self.on_path("gemini") || exists(self.home.join(".gemini/settings.json"))
            }
            InstallTarget::Agy => {
                self.on_path("agy")
                    || exists(self.home.join(".gemini/config"))
                    || exists(self.home.join(".gemini/antigravity"))
            }
            InstallTarget::Opencode => {
                self.on_path("opencode") || exists(self.config_dir.join("opencode"))
            }
            // `pi` and `fx` are common names for unrelated programs, so only their
            // config directories count.
            InstallTarget::Pi => exists(self.pi_dir.clone()),
            InstallTarget::Fx => exists(self.home.join(".fx")),
            // On Linux, `zed` is also the ZFS event daemon and `amp` a text editor, so only
            // macOS trusts those executables.
            InstallTarget::Zed => {
                (self.macos && self.on_path("zed"))
                    || exists(self.zed_settings().with_file_name(""))
                    || (self.macos && exists(PathBuf::from("/Applications/Zed.app")))
            }
            InstallTarget::Amp => {
                (self.macos && self.on_path("amp")) || exists(self.config_dir.join("amp"))
            }
            InstallTarget::Muse => self.on_path("muse") || exists(self.config_dir.join("muse")),
            InstallTarget::All => false,
        }
    }

    /// Claude Code's own directory, which holds `settings.json` and `skills`.
    pub(crate) fn claude_config_dir(&self) -> PathBuf {
        self.claude_dir
            .clone()
            .unwrap_or_else(|| self.home.join(".claude"))
    }

    fn claude_json(&self) -> PathBuf {
        match &self.claude_dir {
            Some(dir) => dir.join(".claude.json"),
            None => self.home.join(".claude.json"),
        }
    }

    fn claude_desktop_config(&self) -> PathBuf {
        if self.macos {
            self.home
                .join("Library/Application Support/Claude/claude_desktop_config.json")
        } else {
            self.config_dir.join("Claude/claude_desktop_config.json")
        }
    }

    fn zed_settings(&self) -> PathBuf {
        // Zed ignores XDG_CONFIG_HOME on macOS.
        if self.macos {
            self.home.join(".config/zed/settings.json")
        } else {
            self.config_dir.join("zed/settings.json")
        }
    }

    /// Picks `<dir>/<name>.json`, or the `.jsonc` file when that is the one that exists.
    fn json_or_jsonc(dir: &Path, name: &str, prefer_jsonc: bool) -> Result<PathBuf> {
        let json = dir.join(format!("{name}.json"));
        let jsonc = dir.join(format!("{name}.jsonc"));
        Ok(match (json.try_exists()?, jsonc.try_exists()?) {
            (true, false) => json,
            (false, true) => jsonc,
            _ if prefer_jsonc => jsonc,
            _ => json,
        })
    }

    /// Whether Codex runs MCP tools from its own Code Mode: its `code_mode` feature is on, or
    /// its models run in Code Mode only (`tool_mode` in Codex's model list), as every model
    /// Codex lists does today. The model is the active profile's, or else the configured one,
    /// or else any it lists. Without a list that names one, today's models are assumed, unless
    /// the feature is turned off.
    fn codex_code_mode(&self) -> bool {
        let config = fs::read_to_string(self.codex_dir.join("config.toml"))
            .ok()
            .and_then(|text| text.parse::<toml_edit::DocumentMut>().ok());
        let feature = config
            .as_ref()
            .and_then(|doc| doc.get("features"))
            .and_then(|f| f.get("code_mode"));
        if let Some(feature) = feature
            && (feature.as_bool() == Some(true)
                || feature.get("enabled").and_then(|e| e.as_bool()) == Some(true))
        {
            return true;
        }
        // Without a model list that names a model, a feature turned off says Codex predates
        // Code Mode only.
        let assumed = feature.is_none_or(|f| {
            f.as_bool() != Some(false) && f.get("enabled").and_then(|e| e.as_bool()) != Some(false)
        });
        let Ok(text) = fs::read_to_string(self.codex_dir.join("models_cache.json")) else {
            return assumed;
        };
        let Ok(cache) = serde_json::from_str::<serde_json::Value>(&text) else {
            return assumed;
        };
        let models = cache
            .get("models")
            .and_then(|m| m.as_array())
            .cloned()
            .unwrap_or_default();
        let code_mode_only = |m: &serde_json::Value| {
            m.get("tool_mode").and_then(|t| t.as_str()) == Some("code_mode_only")
        };
        let configured = config.as_ref().and_then(|doc| {
            let profile = doc
                .get("profile")
                .and_then(|p| p.as_str())
                .and_then(|name| doc.get("profiles")?.get(name)?.get("model")?.as_str());
            profile.or_else(|| doc.get("model")?.as_str())
        });
        if let Some(model) = configured.and_then(|slug| models.iter().find(|m| m["slug"] == slug)) {
            return code_mode_only(model);
        }
        let mut listed = models
            .iter()
            .filter(|m| m["visibility"] == "list")
            .peekable();
        if listed.peek().is_none() {
            return assumed;
        }
        listed.any(code_mode_only)
    }
}

#[derive(Clone, Debug)]
pub struct InstallOptions {
    pub target: InstallTarget,
    pub mode: InstallMode,
    pub preset: String,
    pub bin_path: String,
    pub env: InstallEnv,
}

/// What applying a plan does to the agent's configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    Add,
    Update,
    Remove,
    Unchanged,
}

/// What a plan edits in an agent's configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanKind {
    /// The `rex` MCP server entry.
    Server,
    /// rex-mcp's SessionStart hook.
    Hook,
    /// rex-mcp's `rex` skill.
    Skill,
}

#[derive(Clone, Debug)]
pub struct PlannedInstall {
    pub target: InstallTarget,
    pub kind: PlanKind,
    pub harness: &'static str,
    pub path: PathBuf,
    pub resolved_mode: &'static str,
    pub updated_content: String,
    pub snippet: String,
    pub change: Change,
    /// Delete the file instead of writing `updated_content`, then its directory if empty.
    pub(crate) delete: bool,
    pub(crate) original_digest: Option<[u8; 32]>,
}

pub fn resolve_home_dir() -> Result<PathBuf> {
    if let Some(home) = std::env::var_os("HOME") {
        return Ok(PathBuf::from(home));
    }
    if let Some(profile) = std::env::var_os("USERPROFILE") {
        return Ok(PathBuf::from(profile));
    }
    bail!("could not determine home directory (HOME/USERPROFILE unset)")
}

/// The `rex-mcp` path to write into agent configs, and a warning when it is likely to move.
///
/// Apps opened from the Dock don't search the shell's `PATH`, so configs get an absolute
/// path. The first `rex-mcp` on `PATH` is used without resolving symlinks, so Homebrew and
/// Nix profile links survive upgrades. A versioned install directory is swapped for the
/// package manager's stable link when one exists.
pub fn resolve_bin_path(env: &InstallEnv) -> (String, Option<String>) {
    let on_path = env
        .path
        .iter()
        .map(|dir| dir.join("rex-mcp"))
        .find(|path| is_executable(path));
    let Some(path) = on_path.or_else(|| std::env::current_exe().ok()) else {
        return ("rex-mcp".to_owned(), None);
    };
    let path = stable_link(&path, env).unwrap_or(path);
    let text = path.to_string_lossy().into_owned();
    let unstable = [
        ("/nix/store/", "a Nix store path"),
        ("/target/debug/", "a Cargo build directory"),
        ("/target/release/", "a Cargo build directory"),
        ("/mise/installs/", "a versioned mise install"),
        ("/Cellar/", "a versioned Homebrew install"),
    ];
    let warning = unstable
        .iter()
        .find(|(part, _)| text.contains(part))
        .map(|(_, what)| {
            format!(
                "{text} is {what} and may move when rex-mcp is upgraded. \
                 Put rex-mcp on PATH, or pass --bin-path."
            )
        });
    (text, warning)
}

fn is_executable(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
}

/// The link a package manager keeps pointing at its current version of `path`.
fn stable_link(path: &Path, env: &InstallEnv) -> Option<PathBuf> {
    let text = path.to_str()?;
    let candidates: Vec<PathBuf> = if let Some((prefix, _)) = text.split_once("/mise/installs/") {
        vec![PathBuf::from(format!("{prefix}/mise/shims/rex-mcp"))]
    } else if let Some((prefix, _)) = text.split_once("/Cellar/") {
        vec![PathBuf::from(format!("{prefix}/bin/rex-mcp"))]
    } else if text.starts_with("/nix/store/") {
        let user = std::env::var("USER").unwrap_or_default();
        vec![
            env.home.join(".nix-profile/bin/rex-mcp"),
            env.home.join(".local/state/nix/profile/bin/rex-mcp"),
            PathBuf::from(format!("/etc/profiles/per-user/{user}/bin/rex-mcp")),
            PathBuf::from("/run/current-system/sw/bin/rex-mcp"),
        ]
    } else {
        return None;
    };
    candidates.into_iter().find(|link| is_executable(link))
}

pub fn resolve_mode_for(
    target: InstallTarget,
    requested: InstallMode,
    env: &InstallEnv,
) -> &'static str {
    match requested {
        InstallMode::Codemode => "codemode",
        InstallMode::Tools => "tools",
        InstallMode::Auto => match target {
            // These agents wrap MCP tools in their own Code Mode.
            InstallTarget::Opencode | InstallTarget::Pi => "tools",
            // Codex's Code Mode is experimental and off unless enabled.
            InstallTarget::Codex if env.codex_code_mode() => "tools",
            _ => "codemode",
        },
    }
}

fn build_stdio_args(mode: &str, preset: &str) -> Vec<String> {
    let mut args = vec!["stdio".to_owned()];
    if mode != "codemode" {
        args.push("--mode".to_owned());
        args.push(mode.to_owned());
    }
    if preset != "full" {
        args.push("--preset".to_owned());
        args.push(preset.to_owned());
    }
    args
}

fn expand(target: InstallTarget) -> Vec<InstallTarget> {
    if target == InstallTarget::All {
        SINGLE_TARGETS.to_vec()
    } else {
        vec![target]
    }
}

pub fn plan_installs(opts: &InstallOptions) -> Result<Vec<PlannedInstall>> {
    expand(opts.target)
        .into_iter()
        .map(|target| plan_single(target, opts))
        .collect()
}

/// Plans removing rex-mcp from each target. Targets without an entry are left out.
pub fn plan_removals(opts: &InstallOptions) -> Result<Vec<PlannedInstall>> {
    let mut plans = Vec::new();
    for target in expand(opts.target) {
        if let Some(plan) = plan_remove(target, opts)? {
            plans.push(plan);
        }
    }
    Ok(plans)
}

/// `REX_*` passed through by name for agents that start servers with a cleared environment.
fn env_passthrough(style: fn(&str) -> String) -> Value {
    let mut env = serde_json::Map::new();
    for name in ["REX_BLOCK", "REX_SESSION", "REX_SERVER"] {
        env.insert(name.to_owned(), Value::String(style(name)));
    }
    Value::Object(env)
}

fn shell_default(name: &str) -> String {
    format!("${{{name}:-}}")
}

fn braced(name: &str) -> String {
    format!("${{{name}}}")
}

fn cursor_env(name: &str) -> String {
    format!("${{env:{name}}}")
}

/// Where a target keeps the entry, as a JSON object path below the file's root.
struct JsonTarget {
    harness: &'static str,
    path: PathBuf,
    container: &'static [&'static str],
}

fn json_target(target: InstallTarget, env: &InstallEnv) -> Result<Option<JsonTarget>> {
    let (harness, path, container): (_, _, &'static [&'static str]) = match target {
        InstallTarget::Claude => ("claude", env.claude_json(), &["mcpServers"]),
        InstallTarget::ClaudeDesktop => (
            "claude-desktop",
            env.claude_desktop_config(),
            &["mcpServers"],
        ),
        InstallTarget::Cursor => ("cursor", env.home.join(".cursor/mcp.json"), &["mcpServers"]),
        InstallTarget::Copilot => (
            "copilot",
            env.copilot_dir.join("mcp-config.json"),
            &["mcpServers"],
        ),
        InstallTarget::Gemini => (
            "gemini",
            env.home.join(".gemini/settings.json"),
            &["mcpServers"],
        ),
        InstallTarget::Agy => (
            "agy",
            env.home.join(".gemini/config/mcp_config.json"),
            &["mcpServers"],
        ),
        InstallTarget::Opencode => (
            "opencode",
            InstallEnv::json_or_jsonc(&env.config_dir.join("opencode"), "opencode", true)?,
            &["mcp", "servers"],
        ),
        InstallTarget::Pi => ("pi", env.pi_dir.join("mcp.json"), &["mcpServers"]),
        InstallTarget::Fx => ("fx", env.home.join(".fx/mcp.json"), &["mcpServers"]),
        InstallTarget::Zed => ("zed", env.zed_settings(), &["context_servers"]),
        InstallTarget::Amp => (
            "amp",
            InstallEnv::json_or_jsonc(&env.config_dir.join("amp"), "settings", false)?,
            &["amp.mcpServers"],
        ),
        InstallTarget::Muse => (
            "muse",
            env.config_dir.join("muse/settings.json"),
            &["mcpServers"],
        ),
        InstallTarget::Codex => return Ok(None),
        InstallTarget::All => unreachable!("All is expanded before planning"),
    };
    Ok(Some(JsonTarget {
        harness,
        path,
        container,
    }))
}

fn plan_single(target: InstallTarget, opts: &InstallOptions) -> Result<PlannedInstall> {
    let env = &opts.env;
    let mode = resolve_mode_for(target, opts.mode, env);
    let args = build_stdio_args(mode, &opts.preset);
    let command_array = || {
        let mut cmd = Vec::with_capacity(args.len() + 1);
        cmd.push(opts.bin_path.clone());
        cmd.extend(args.iter().cloned());
        cmd
    };

    let entry = match target {
        InstallTarget::Codex => {
            let mut plan = plan_codex_toml(
                env.codex_dir.join("config.toml"),
                mode,
                &opts.bin_path,
                &args,
            )?;
            plan.target = target;
            return Ok(plan);
        }
        // Claude Code passes its whole environment to servers. Its timeout is in ms.
        InstallTarget::Claude => json!({
            "type": "stdio",
            "command": opts.bin_path,
            "args": args,
            "timeout": 600_000,
        }),
        InstallTarget::ClaudeDesktop => json!({
            "command": opts.bin_path,
            "args": args,
        }),
        InstallTarget::Cursor => json!({
            "type": "stdio",
            "command": opts.bin_path,
            "args": args,
            "env": env_passthrough(cursor_env),
        }),
        // Copilot passes only PATH and a few platform variables. Its timeout is in ms.
        InstallTarget::Copilot => json!({
            "type": "stdio",
            "command": opts.bin_path,
            "args": args,
            "tools": ["*"],
            "timeout": 600_000,
            "env": env_passthrough(shell_default),
        }),
        // Gemini CLI passes its environment, minus secrets. Its timeout is in ms.
        InstallTarget::Gemini => json!({
            "command": opts.bin_path,
            "args": args,
            "timeout": 600_000,
        }),
        InstallTarget::Agy => json!({
            "command": opts.bin_path,
            "args": args,
            "timeoutSeconds": 600,
        }),
        InstallTarget::Opencode => json!({
            "type": "local",
            "command": command_array(),
            // OpenCode's own Code Mode wraps rex's tools; avoid nesting it around rex_execute.
            "codemode": mode == "tools",
            "timeout": { "execution": 600_000 },
        }),
        InstallTarget::Pi => json!({
            "command": opts.bin_path,
            "args": args,
            "exposure": if mode == "tools" { "codemode" } else { "direct" },
            "timeout": 600,
        }),
        // fx passes only a few variables and ends a call after 10 minutes, or after
        // operation_timeout_ms when that is longer.
        InstallTarget::Fx => json!({
            "type": "stdio",
            "command": command_array(),
            "shared": false,
            "operation_timeout_ms": 660_000,
            "env": env_passthrough(shell_default),
        }),
        // Zed's timeout is in seconds and capped at 600.
        InstallTarget::Zed => json!({
            "command": opts.bin_path,
            "args": args,
            "env": {},
            "timeout": 600,
        }),
        InstallTarget::Amp => json!({
            "command": opts.bin_path,
            "args": args,
            "env": env_passthrough(braced),
        }),
        // Muse clears the environment and defaults to a 300-second tool timeout.
        InstallTarget::Muse => json!({
            "command": opts.bin_path,
            "args": args,
            "env": env_passthrough(shell_default),
            "tool_timeout_sec": 600,
        }),
        InstallTarget::All => unreachable!("All is expanded before planning"),
    };
    let spec = json_target(target, env)?.expect("JSON targets have a JSON config");
    let mut plan = plan_json_merge(spec.harness, spec.path, mode, spec.container, "rex", entry)?;
    plan.target = target;
    Ok(plan)
}

fn plan_remove(target: InstallTarget, opts: &InstallOptions) -> Result<Option<PlannedInstall>> {
    let env = &opts.env;
    let mode = resolve_mode_for(target, opts.mode, env);
    let (harness, path) = match json_target(target, env)? {
        Some(spec) => (spec.harness, spec.path),
        None => ("codex", env.codex_dir.join("config.toml")),
    };
    let Some(original) = read_config(&path)? else {
        return Ok(None);
    };
    let updated = if target == InstallTarget::Codex {
        remove_codex_toml(&original).with_context(|| format!("editing {}", path.display()))?
    } else {
        let spec = json_target(target, env)?.expect("JSON targets have a JSON config");
        remove_json(&original, spec.harness, spec.container, "rex")
            .with_context(|| format!("editing {}", path.display()))?
    };
    let Some(updated_content) = updated else {
        return Ok(None);
    };
    Ok(Some(PlannedInstall {
        target,
        kind: PlanKind::Server,
        harness,
        path,
        resolved_mode: mode,
        updated_content,
        snippet: String::new(),
        change: Change::Remove,
        delete: false,
        original_digest: content_digest(Some(&original)),
    }))
}

pub fn apply_plans(plans: &[PlannedInstall]) -> Result<()> {
    // A directory lock survives replacing the file and leaves no lockfile. Acquire
    // directories in a consistent order so overlapping installs cannot deadlock.
    let mut destinations = HashSet::new();
    let mut directories = BTreeSet::new();
    let mut paths = Vec::with_capacity(plans.len());
    for plan in plans {
        let path = resolve_write_path(&plan.path)?;
        validate_destination(plan, &path)?;
        directories.insert(resolve_write_path(
            plan.path.parent().context("missing config directory")?,
        )?);
        if !destinations.insert(path.clone()) {
            bail!(
                "multiple harnesses would write the same config {}",
                path.display()
            );
        }
        directories.insert(
            path.parent()
                .context("missing config directory")?
                .to_owned(),
        );
        paths.push(path);
    }
    let mut locks = Vec::with_capacity(directories.len());
    for dir in directories {
        fs::create_dir_all(&dir)?;
        let lock = fs::File::open(&dir)?;
        rustix::io::retry_on_intr(|| {
            rustix::fs::flock(&lock, rustix::fs::FlockOperation::LockExclusive)
        })
        .with_context(|| format!("locking {}", dir.display()))?;
        locks.push(lock);
    }

    // Stage every replacement before changing any live config and detect edits
    // made between planning and staging.
    let mut replacements = Vec::new();
    for (plan, path) in plans.iter().zip(paths) {
        if resolve_write_path(&plan.path)? != path {
            bail!("config destination changed during install");
        }
        let current = validate_destination(plan, &path)?;
        if plan.delete {
            if current.is_some() {
                replacements.push((None, path, plan));
            }
            continue;
        }
        if current.as_deref() == Some(&plan.updated_content) {
            continue;
        }
        let dir = path.parent().context("missing config directory")?;
        let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
        let mode = match (fs::metadata(&path), plan.kind) {
            // A server entry can carry a token, so its file is kept to the user.
            (Ok(metadata), PlanKind::Server) => Some(metadata.permissions().mode() & 0o600),
            // rex-mcp writes nothing secret into a hook or a skill, so they keep their mode.
            (Ok(metadata), _) => Some(metadata.permissions().mode() & 0o777),
            (Err(_), PlanKind::Skill) => Some(0o644),
            (Err(_), _) => None,
        };
        if let Some(mode) = mode {
            tmp.as_file()
                .set_permissions(fs::Permissions::from_mode(mode))?;
        }
        tmp.write_all(plan.updated_content.as_bytes())?;
        tmp.as_file().sync_all()?;
        replacements.push((Some(tmp), path, plan));
    }
    for (tmp, path, plan) in replacements {
        if resolve_write_path(&plan.path)? != path {
            bail!("config destination changed during install");
        }
        let existing = validate_destination(plan, &path)?.is_some();
        let dir = path.parent().context("missing config directory")?;
        match tmp {
            Some(tmp) => {
                if existing {
                    tmp.persist(&path)
                } else {
                    tmp.persist_noclobber(&path)
                }
                .with_context(|| format!("replacing {}", path.display()))?;
            }
            None => {
                fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
                // A skill has a directory of its own, which goes too once it is empty.
                if plan.kind == PlanKind::Skill && fs::remove_dir(dir).is_ok() {
                    continue;
                }
            }
        }
        fs::File::open(dir)?
            .sync_all()
            .with_context(|| format!("syncing {}", dir.display()))?;
    }
    Ok(())
}

pub(crate) fn content_digest(text: Option<&str>) -> Option<[u8; 32]> {
    text.map(|value| Sha256::digest(value.as_bytes()).into())
}

pub(crate) fn read_config(path: &Path) -> Result<Option<String>> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err).with_context(|| format!("reading {}", path.display())),
    }
}

fn resolve_write_path(path: &Path) -> Result<PathBuf> {
    // Resolve every existing link, including links whose destination has a missing suffix.
    fn resolve(path: &Path, remaining: usize) -> Result<PathBuf> {
        if remaining == 0 {
            bail!("too many symlinks in config path");
        }
        match fs::canonicalize(path) {
            Ok(path) => return Ok(path),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        let parent = resolve(path.parent().context("missing parent")?, remaining)?;
        let candidate = parent.join(path.file_name().context("missing filename")?);
        match fs::read_link(&candidate) {
            Ok(target) => resolve(&parent.join(target), remaining - 1),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(candidate),
            Err(e) => Err(e.into()),
        }
    }
    resolve(&std::path::absolute(path)?, 40)
}

fn validate_destination(plan: &PlannedInstall, path: &Path) -> Result<Option<String>> {
    match fs::metadata(path) {
        Ok(m) if !m.is_file() || m.permissions().mode() & 0o200 == 0 => {
            bail!("{} is not a writable config file", path.display());
        }
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    let current = read_config(path)?;
    if content_digest(current.as_deref()) != plan.original_digest {
        bail!(
            "{} changed during install; retry to merge the latest config",
            path.display()
        );
    }
    Ok(current)
}

pub(crate) fn cst_input(value: &Value) -> CstInputValue {
    match value {
        Value::Null => CstInputValue::Null,
        Value::Bool(value) => (*value).into(),
        Value::Number(value) => CstInputValue::Number(value.to_string()),
        Value::String(value) => value.clone().into(),
        Value::Array(items) => CstInputValue::Array(items.iter().map(cst_input).collect()),
        Value::Object(fields) => CstInputValue::Object(
            fields
                .iter()
                .map(|(key, value)| (key.clone(), cst_input(value)))
                .collect(),
        ),
    }
}

// JSON consumers use the last occurrence of a property. Edit that occurrence in the
// concrete syntax tree so comments, earlier duplicates, and unrelated fields survive.
pub(crate) fn property(object: &CstObject, name: &str) -> Option<CstObjectProp> {
    object
        .properties()
        .into_iter()
        .rev()
        .find(|p| p.decoded_name().as_deref() == Some(name))
}

fn child_object(object: &CstObject, name: &str) -> Result<CstObject> {
    property(object, name)
        .unwrap_or_else(|| object.append(name, CstInputValue::Object(Vec::new())))
        .value()
        .and_then(|v| v.as_object())
        .with_context(|| format!("expected an object at `{name}`"))
}

fn merge_fields(object: &CstObject, fields: &serde_json::Map<String, Value>) -> Result<()> {
    for (key, value) in fields {
        // Command-line options control command, arguments and exposure. Other
        // generated values are defaults, including tool allowlists and timeouts.
        if property(object, key).is_some()
            && !value.is_object()
            && !matches!(
                key.as_str(),
                "command" | "args" | "type" | "codemode" | "exposure" | "shared"
            )
        {
            continue;
        }
        if let Some(nested) = value.as_object() {
            if let Some(prop) = property(object, key) {
                match prop.value().and_then(|v| v.to_serde_value()) {
                    Some(Value::Null) => prop.set_value(cst_input(value)),
                    Some(Value::Number(_)) if key == "timeout" => continue,
                    _ => {}
                }
            }
            let child = child_object(object, key)?;
            merge_fields(&child, nested)?;
        } else if let Some(existing) = property(object, key) {
            let old_value = existing.value().and_then(|node| node.to_serde_value());
            if old_value.as_ref() != Some(value) {
                existing.set_value(cst_input(value));
            }
        } else {
            object.append(key, cst_input(value));
        }
    }
    Ok(())
}

pub(crate) const JSON_OPTIONS: ParseOptions = ParseOptions {
    allow_comments: true,
    allow_trailing_commas: true,
    allow_loose_object_property_names: false,
    allow_missing_commas: false,
    allow_single_quoted_strings: false,
    allow_hexadecimal_numbers: false,
    allow_unary_plus_numbers: false,
    allow_bare_decimal_point_numbers: false,
    allow_non_finite_numbers: false,
    allow_extended_string_escapes: false,
};

/// Walks to the object that holds the server entries. Legacy layouts are followed when the
/// file already uses them. Missing objects are created only when `create` is set.
fn container_object(
    mut object: CstObject,
    harness: &str,
    container_path: &[&str],
    server_key: &str,
    create: bool,
) -> Result<Option<(CstObject, Vec<String>)>> {
    let mut selected = Vec::new();
    let legacy_key = match harness {
        "muse" => Some("mcp_servers"),
        "fx" => Some("mcp"),
        _ => None,
    };
    for &key in container_path {
        // OpenCode's deprecated layout keeps servers directly under `mcp`.
        if harness == "opencode"
            && key == "servers"
            && object.get("servers").is_none()
            && (object.get(server_key).is_some()
                || object.properties().iter().any(|p| {
                    p.value()
                        .and_then(|v| v.as_object())
                        .is_some_and(|v| v.get("type").is_some())
                }))
        {
            break;
        }
        let mut field = key;
        if let Some(legacy) = legacy_key
            && key == "mcpServers"
            && object.get(legacy).is_some()
        {
            if object.get(key).is_some() {
                bail!("ambiguous config contains both {key} and {legacy}");
            }
            field = legacy;
        }
        selected.push(field.to_owned());
        object = if create {
            child_object(&object, field)?
        } else {
            match property(&object, field)
                .and_then(|p| p.value())
                .and_then(|v| v.as_object())
            {
                Some(child) => child,
                None => return Ok(None),
            }
        };
    }
    Ok(Some((object, selected)))
}

fn render_json(
    raw: &str,
    harness: &str,
    container_path: &[&str],
    server_key: &str,
    entry: &Value,
) -> Result<(String, Vec<String>, bool)> {
    let root = CstRootNode::parse(raw, &JSON_OPTIONS)?;
    let object = root
        .object_value_or_create()
        .context("expected a JSON object")?;
    if harness == "muse" {
        match property(&object, "schema_version") {
            Some(prop) if prop.value().and_then(|n| n.to_serde_value()) != Some(json!(1)) => {
                bail!("unsupported Muse schema_version");
            }
            None => {
                object.append("schema_version", 1.into());
            }
            _ => {}
        }
    }
    let (object, selected) = container_object(object, harness, container_path, server_key, true)?
        .context("missing server container")?;
    let mut entry = entry.clone();
    if harness == "opencode" && !selected.iter().any(|key| key == "servers") {
        // The deprecated `mcp.<name>` entry rejects `codemode` and takes a timeout in ms.
        if let Some(fields) = entry.as_object_mut() {
            fields.remove("codemode");
            fields.insert("timeout".to_owned(), json!(600_000));
        }
    }
    let existed = property(&object, server_key).is_some();
    let rex = child_object(&object, server_key)?;
    for key in ["url", "serverUrl", "httpUrl"] {
        if rex.get(key).is_some() {
            bail!(
                "existing `{server_key}` defines a remote server; choose another name for it first"
            );
        }
    }
    merge_fields(&rex, entry.as_object().context("expected server fields")?)?;
    let mut text = root.to_string();
    if !text.ends_with('\n') {
        text.push('\n');
    }
    Ok((text, selected, existed))
}

/// Removes the server entry, returning `None` when there is none.
fn remove_json(
    raw: &str,
    harness: &str,
    container_path: &[&str],
    server_key: &str,
) -> Result<Option<String>> {
    let root = CstRootNode::parse(raw, &JSON_OPTIONS)?;
    let Some(object) = root.object_value() else {
        return Ok(None);
    };
    let Some((object, _)) = container_object(object, harness, container_path, server_key, false)?
    else {
        return Ok(None);
    };
    let mut removed = false;
    // Remove every occurrence, since JSON readers use the last one.
    while let Some(prop) = property(&object, server_key) {
        prop.remove();
        removed = true;
    }
    if !removed {
        return Ok(None);
    }
    let mut text = root.to_string();
    if !text.ends_with('\n') {
        text.push('\n');
    }
    Ok(Some(text))
}

fn plan_json_merge(
    harness: &'static str,
    path: PathBuf,
    mode: &'static str,
    container_path: &[&str],
    server_key: &str,
    entry: Value,
) -> Result<PlannedInstall> {
    let original = read_config(&path)?;
    let (updated_content, selected, existed) = render_json(
        original.as_deref().unwrap_or(""),
        harness,
        container_path,
        server_key,
        &entry,
    )
    .with_context(|| format!("merging {}", path.display()))?;
    // Render previews independently so unrelated credentials never reach stdout.
    let keys: Vec<_> = selected.iter().map(String::as_str).collect();
    let snippet = render_json("", harness, &keys, server_key, &entry)?.0;
    let change = if original.as_deref() == Some(updated_content.as_str()) {
        Change::Unchanged
    } else if existed {
        Change::Update
    } else {
        Change::Add
    };
    Ok(PlannedInstall {
        target: InstallTarget::All,
        kind: PlanKind::Server,
        harness,
        path,
        resolved_mode: mode,
        updated_content,
        snippet,
        change,
        delete: false,
        original_digest: content_digest(original.as_deref()),
    })
}

fn plan_codex_toml(
    path: PathBuf,
    mode: &'static str,
    bin_path: &str,
    args: &[String],
) -> Result<PlannedInstall> {
    let original = read_config(&path)?;
    let existing = original.as_deref().unwrap_or("");
    let mut doc: toml_edit::DocumentMut = existing
        .parse()
        .with_context(|| format!("failed parsing TOML in {}", path.display()))?;

    if !doc.contains_key("mcp_servers") {
        let mut servers = toml_edit::Table::new();
        servers.set_implicit(true);
        doc["mcp_servers"] = toml_edit::Item::Table(servers);
    }
    let servers_table = doc["mcp_servers"]
        .as_table_like_mut()
        .ok_or_else(|| anyhow::anyhow!("[mcp_servers] in {} is not a table", path.display()))?;

    let mut rex = toml_edit::Table::new();
    rex["command"] = toml_edit::value(bin_path);

    let mut args_arr = toml_edit::Array::new();
    for a in args {
        args_arr.push(a.as_str());
    }
    rex["args"] = toml_edit::value(args_arr);

    // Codex strips ambient stdio environment variables down to a small allowlist unless listed
    // here. Rex's pane variables say where the agent is; on Linux, XDG_RUNTIME_DIR says where
    // Rex's socket is.
    let mut env_vars = toml_edit::Array::new();
    for name in CODEX_ENV_VARS {
        env_vars.push(name);
    }
    rex["env_vars"] = toml_edit::value(env_vars);
    rex["tool_timeout_sec"] = toml_edit::value(600_i64);

    let existed = servers_table.get("rex").is_some();
    if let Some(item) = servers_table.get_mut("rex") {
        let table = item
            .as_table_like_mut()
            .context("[mcp_servers.rex] must be a table")?;
        if table.get("url").is_some() {
            bail!("existing [mcp_servers.rex] defines a remote server");
        }
        for key in ["command", "args"] {
            table.insert(key, rex[key].clone());
        }
        match table.get_mut("env_vars") {
            None => {
                table.insert("env_vars", rex["env_vars"].clone());
            }
            Some(item) => {
                let vars = item
                    .as_array_mut()
                    .context("[mcp_servers.rex].env_vars must be an array")?;
                for name in CODEX_ENV_VARS {
                    if !vars.iter().any(|value| value.as_str() == Some(name)) {
                        vars.push(name);
                    }
                }
            }
        }
        if table.get("tool_timeout_sec").is_none() {
            table.insert("tool_timeout_sec", rex["tool_timeout_sec"].clone());
        }
    } else {
        servers_table.insert("rex", toml_edit::Item::Table(rex.clone()));
    }

    let mut updated_content = doc.to_string();
    if !updated_content.ends_with('\n') {
        updated_content.push('\n');
    }

    let mut preview_doc = toml_edit::DocumentMut::new();
    let mut preview_servers = toml_edit::Table::new();
    preview_servers.set_implicit(true);
    preview_servers.insert("rex", toml_edit::Item::Table(rex));
    preview_doc["mcp_servers"] = toml_edit::Item::Table(preview_servers);

    let change = if original.as_deref() == Some(updated_content.as_str()) {
        Change::Unchanged
    } else if existed {
        Change::Update
    } else {
        Change::Add
    };
    Ok(PlannedInstall {
        target: InstallTarget::Codex,
        kind: PlanKind::Server,
        harness: "codex",
        path,
        resolved_mode: mode,
        updated_content,
        snippet: preview_doc.to_string().trim_end().to_owned(),
        change,
        delete: false,
        original_digest: content_digest(original.as_deref()),
    })
}

/// Removes `[mcp_servers.rex]`, returning `None` when there is none.
fn remove_codex_toml(raw: &str) -> Result<Option<String>> {
    let mut doc: toml_edit::DocumentMut = raw.parse().context("failed parsing TOML")?;
    let Some(servers) = doc
        .get_mut("mcp_servers")
        .and_then(|item| item.as_table_like_mut())
    else {
        return Ok(None);
    };
    if servers.remove("rex").is_none() {
        return Ok(None);
    }
    let mut text = doc.to_string();
    if !text.ends_with('\n') {
        text.push('\n');
    }
    Ok(Some(text))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inline_codex_table_and_dangling_symlink_survive_install() {
        let dir = tempfile::tempdir().unwrap();
        let alias = dir.path().join("config.toml");
        let real = dir.path().join("nested/settings.toml");
        std::os::unix::fs::symlink("nested/settings.toml", &alias).unwrap();
        let plan = || plan_codex_toml(alias.clone(), "tools", "rex-mcp", &[]).unwrap();
        apply_plans(&[plan()]).unwrap();
        assert!(alias.is_symlink());
        fs::write(&real, "mcp_servers = {}").unwrap();
        apply_plans(&[plan()]).unwrap();
        let doc: toml_edit::DocumentMut = fs::read_to_string(real).unwrap().parse().unwrap();
        assert_eq!(
            doc["mcp_servers"]["rex"]["command"].as_str(),
            Some("rex-mcp")
        );
    }

    #[test]
    fn auto_mode_picks_tools_for_native_codemode_harnesses() {
        let dir = tempfile::tempdir().unwrap();
        let env = InstallEnv::for_home(dir.path());
        let mode = |target| resolve_mode_for(target, InstallMode::Auto, &env);
        assert_eq!(mode(InstallTarget::Opencode), "tools");
        assert_eq!(mode(InstallTarget::Pi), "tools");
        assert_eq!(mode(InstallTarget::Claude), "codemode");
        assert_eq!(mode(InstallTarget::Agy), "codemode");
        assert_eq!(mode(InstallTarget::Fx), "codemode");
        // Codex's models run in Code Mode only, unless its model list says otherwise.
        assert_eq!(mode(InstallTarget::Codex), "tools");
        fs::create_dir_all(&env.codex_dir).unwrap();
        fs::write(
            env.codex_dir.join("models_cache.json"),
            r#"{"models":[{"slug":"old","visibility":"list","tool_mode":"direct"},
                          {"slug":"new","visibility":"list","tool_mode":"code_mode_only"}]}"#,
        )
        .unwrap();
        assert_eq!(mode(InstallTarget::Codex), "tools");
        fs::write(env.codex_dir.join("config.toml"), "model = \"old\"\n").unwrap();
        assert_eq!(mode(InstallTarget::Codex), "codemode");
        // The active profile's model wins over the top-level one.
        fs::write(
            env.codex_dir.join("config.toml"),
            "model = \"old\"\nprofile = \"fresh\"\n[profiles.fresh]\nmodel = \"new\"\n",
        )
        .unwrap();
        assert_eq!(mode(InstallTarget::Codex), "tools");
        // A list that names no model is no evidence against today's models.
        fs::write(env.codex_dir.join("config.toml"), "").unwrap();
        fs::write(env.codex_dir.join("models_cache.json"), r#"{"models":[]}"#).unwrap();
        assert_eq!(mode(InstallTarget::Codex), "tools");
        fs::write(
            env.codex_dir.join("models_cache.json"),
            r#"{"models":[{"slug":"old","visibility":"list","tool_mode":"direct"},
                          {"slug":"new","visibility":"list","tool_mode":"code_mode_only"}]}"#,
        )
        .unwrap();
        fs::write(
            env.codex_dir.join("config.toml"),
            "model = \"old\"\n[features.code_mode]\nenabled = true\n",
        )
        .unwrap();
        assert_eq!(mode(InstallTarget::Codex), "tools");
        fs::write(
            env.codex_dir.join("config.toml"),
            "[features]\ncode_mode = true\n",
        )
        .unwrap();
        assert_eq!(mode(InstallTarget::Codex), "tools");
        // Without a model list, a feature turned off is believed; with one, the list decides.
        fs::write(
            env.codex_dir.join("config.toml"),
            "[features]\ncode_mode = false\n",
        )
        .unwrap();
        assert_eq!(mode(InstallTarget::Codex), "tools");
        fs::write(env.codex_dir.join("models_cache.json"), r#"{"models":[]}"#).unwrap();
        assert_eq!(mode(InstallTarget::Codex), "codemode");
        fs::remove_file(env.codex_dir.join("models_cache.json")).unwrap();
        assert_eq!(mode(InstallTarget::Codex), "codemode");
    }

    #[test]
    fn json_merge_preserves_existing_servers_and_handles_jsonc_comments() {
        let dir = tempfile::tempdir().unwrap();
        let opencode_path = dir.path().join(".config/opencode/opencode.jsonc");
        fs::create_dir_all(opencode_path.parent().unwrap()).unwrap();
        fs::write(
            &opencode_path,
            r#"{
  // existing comment with URL https://example.com/ok
  "theme": "dark",
  "mcp": {
    "servers": {
      "existing": { "type": "remote", "url": "https://example.com/mcp" },
      "rex": { "disabled": true, "codemode": false, },
    }
  }
}
"#,
        )
        .unwrap();

        let opts = InstallOptions {
            target: InstallTarget::Opencode,
            mode: InstallMode::Auto,
            preset: "full".to_owned(),
            bin_path: "/usr/local/bin/rex-mcp".to_owned(),
            env: InstallEnv::for_home(dir.path()),
        };
        let plans = plan_installs(&opts).unwrap();
        assert_eq!(plans.len(), 1);
        apply_plans(&plans).unwrap();

        let merged: Value = CstRootNode::parse(
            &fs::read_to_string(&opencode_path).unwrap(),
            &ParseOptions::default(),
        )
        .unwrap()
        .to_serde_value()
        .unwrap();
        let raw = fs::read_to_string(&opencode_path).unwrap();
        assert!(raw.contains("// existing comment with URL"));
        assert!(
            raw.contains(r#""existing": { "type": "remote", "url": "https://example.com/mcp" },"#)
        );
        assert_eq!(merged["mcp"]["servers"]["rex"]["disabled"], true);
        assert_eq!(merged["theme"], "dark");
        assert_eq!(
            merged["mcp"]["servers"]["existing"]["url"],
            "https://example.com/mcp"
        );
        assert_eq!(merged["mcp"]["servers"]["rex"]["codemode"], true);
        assert_eq!(
            merged["mcp"]["servers"]["rex"]["command"],
            json!(["/usr/local/bin/rex-mcp", "stdio", "--mode", "tools"])
        );
    }

    #[test]
    fn codex_toml_merge_preserves_existing_config_and_adds_env_vars() {
        let dir = tempfile::tempdir().unwrap();
        let codex_path = dir.path().join(".codex/config.toml");
        fs::create_dir_all(codex_path.parent().unwrap()).unwrap();
        fs::write(
            &codex_path,
            "# user comment\nmodel = \"gpt-5.4\"\n\n[mcp_servers.other]\ncommand = \"other-mcp\"\n",
        )
        .unwrap();

        let opts = InstallOptions {
            target: InstallTarget::Codex,
            mode: InstallMode::Auto,
            preset: "full".to_owned(),
            bin_path: "rex-mcp".to_owned(),
            env: InstallEnv::for_home(dir.path()),
        };
        let plans = plan_installs(&opts).unwrap();
        apply_plans(&plans).unwrap();

        let rendered = fs::read_to_string(&codex_path).unwrap();
        assert!(rendered.contains("# user comment"));
        assert!(rendered.contains("model = \"gpt-5.4\""));
        assert!(rendered.contains("[mcp_servers.other]"));
        assert!(rendered.contains("[mcp_servers.rex]"));
        assert!(rendered.contains("REX_BLOCK"));
        assert!(rendered.contains("REX_SESSION"));
        assert!(rendered.contains("REX_SERVER"));
        assert!(rendered.contains("XDG_RUNTIME_DIR"));
        assert!(rendered.contains("tool_timeout_sec = 600"));
        // Codex runs MCP tools from its own Code Mode, so rex-mcp's isn't nested inside it.
        assert!(rendered.contains("args = [\"stdio\", \"--mode\", \"tools\"]"));
    }

    #[test]
    fn fx_config_sets_unshared_and_env_passthrough() {
        let dir = tempfile::tempdir().unwrap();
        let opts = InstallOptions {
            target: InstallTarget::Fx,
            mode: InstallMode::Auto,
            preset: "sandboxed".to_owned(),
            bin_path: "rex-mcp".to_owned(),
            env: InstallEnv::for_home(dir.path()),
        };
        let plans = plan_installs(&opts).unwrap();
        let parsed: Value = serde_json::from_str(&plans[0].updated_content).unwrap();
        let rex = &parsed["mcpServers"]["rex"];
        assert_eq!(rex["shared"], false);
        assert_eq!(rex["env"]["REX_BLOCK"], "${REX_BLOCK:-}");
        assert_eq!(
            rex["command"],
            json!(["rex-mcp", "stdio", "--preset", "sandboxed"])
        );
    }
    fn options(home: &Path, target: InstallTarget) -> InstallOptions {
        InstallOptions {
            target,
            mode: InstallMode::Auto,
            preset: "full".into(),
            bin_path: "rex-mcp".into(),
            env: InstallEnv::for_home(home),
        }
    }

    #[test]
    fn fresh_and_legacy_muse_configs_are_launchable() {
        let dir = tempfile::tempdir().unwrap();
        let opts = options(dir.path(), InstallTarget::Muse);
        let fresh = plan_installs(&opts).unwrap().pop().unwrap();
        let preview: Value = serde_json::from_str(&fresh.snippet).unwrap();
        assert_eq!(preview["schema_version"], 1);
        assert_eq!(
            preview["mcpServers"]["rex"]["env"]["REX_SERVER"],
            "${REX_SERVER:-}"
        );
        fs::create_dir_all(fresh.path.parent().unwrap()).unwrap();
        fs::write(
            &fresh.path,
            r#"{"schema_version":1,"mcp_servers":{"rex":{"enabled":false}}}"#,
        )
        .unwrap();
        let plan = plan_installs(&opts).unwrap().pop().unwrap();
        let updated: Value = serde_json::from_str(&plan.updated_content).unwrap();
        assert!(updated.get("mcpServers").is_none());
        assert!(
            serde_json::from_str::<Value>(&plan.snippet).unwrap()["mcp_servers"]["rex"].is_object()
        );
        assert_eq!(updated["mcp_servers"]["rex"]["enabled"], false);
    }

    #[test]
    fn installer_edits_the_effective_server_in_legacy_opencode_json() {
        let dir = tempfile::tempdir().unwrap();
        let opts = options(dir.path(), InstallTarget::Opencode);
        let path = opts.env.config_dir.join("opencode/opencode.json");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, r#"{"mcp":{"rex":{"type":"local","command":["first"]}, "rex":{"type":"local","command":["second"],"timeout":42}}}"#).unwrap();
        apply_plans(&plan_installs(&opts).unwrap()).unwrap();
        let raw = fs::read_to_string(path).unwrap();
        let config: Value = serde_json::from_str(&raw).unwrap();
        assert!(raw.contains(r#"["first"]"#));
        assert_eq!(config["mcp"]["rex"]["command"][0], "rex-mcp");
        assert_eq!(config["mcp"]["rex"]["timeout"], 42);
        assert!(config["mcp"]["rex"].get("codemode").is_none());
        assert!(config["mcp"].get("servers").is_none());
    }

    #[test]
    fn stale_plans_cannot_overwrite_concurrent_changes_or_sever_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let opts = options(dir.path(), InstallTarget::Claude);
        let target = dir.path().join("managed-config");
        fs::write(&target, "{}").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.path().join(".claude.json");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let stale = plan_installs(&opts).unwrap();
        fs::write(&target, r#"{"user_edit":true}"#).unwrap();
        assert!(apply_plans(&stale).is_err());
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            r#"{"user_edit":true}"#
        );
        let fresh = plan_installs(&opts).unwrap();
        apply_plans(&fresh).unwrap();
        assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
        assert!(fs::read_to_string(&target).unwrap().contains("user_edit"));
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn reinstall_preserves_codex_restrictions_and_additional_environment() {
        let dir = tempfile::tempdir().unwrap();
        let opts = options(dir.path(), InstallTarget::Codex);
        let path = dir.path().join(".codex/config.toml");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(
            &path,
            r#"[mcp_servers.rex]
enabled = false
disabled_tools = ["rex_paste"]
env_vars = ["EXTRA", "REX_BLOCK"]
tool_timeout_sec = 17
"#,
        )
        .unwrap();
        apply_plans(&plan_installs(&opts).unwrap()).unwrap();
        let result = fs::read_to_string(path)
            .unwrap()
            .parse::<toml_edit::DocumentMut>()
            .unwrap();
        let rex = &result["mcp_servers"]["rex"];
        assert_eq!(rex["enabled"].as_bool(), Some(false));
        assert_eq!(rex["disabled_tools"].as_array().unwrap().len(), 1);
        // The user's extra name stays, and each one Codex must pass is added once.
        let vars: Vec<_> = rex["env_vars"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(
            vars,
            [
                "EXTRA",
                "REX_BLOCK",
                "REX_SESSION",
                "REX_SERVER",
                "XDG_RUNTIME_DIR"
            ]
        );
        assert_eq!(rex["tool_timeout_sec"].as_integer(), Some(17));
    }

    fn entry(target: InstallTarget, home: &Path) -> Value {
        let plan = plan_installs(&options(home, target))
            .unwrap()
            .pop()
            .unwrap();
        let root: Value = CstRootNode::parse(&plan.updated_content, &JSON_OPTIONS)
            .unwrap()
            .to_serde_value()
            .unwrap();
        let key = match target {
            InstallTarget::Zed => "context_servers",
            InstallTarget::Amp => "amp.mcpServers",
            _ => "mcpServers",
        };
        root[key]["rex"].clone()
    }

    #[test]
    fn agents_that_clear_the_environment_get_rex_variables_passed_through() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        assert_eq!(
            entry(InstallTarget::Copilot, home)["env"]["REX_BLOCK"],
            "${REX_BLOCK:-}"
        );
        assert_eq!(entry(InstallTarget::Copilot, home)["type"], "stdio");
        assert_eq!(
            entry(InstallTarget::Cursor, home)["env"]["REX_SESSION"],
            "${env:REX_SESSION}"
        );
        assert_eq!(
            entry(InstallTarget::Amp, home)["env"]["REX_SERVER"],
            "${REX_SERVER}"
        );
        assert_eq!(
            entry(InstallTarget::Muse, home)["env"]["REX_SERVER"],
            "${REX_SERVER:-}"
        );
        // These pass their own environment through.
        for target in [
            InstallTarget::Claude,
            InstallTarget::Gemini,
            InstallTarget::Pi,
        ] {
            assert!(entry(target, home).get("env").is_none(), "{target:?}");
        }
    }

    #[test]
    fn long_calls_fit_each_agents_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        assert_eq!(entry(InstallTarget::Claude, home)["timeout"], 600_000);
        assert_eq!(entry(InstallTarget::Copilot, home)["timeout"], 600_000);
        assert_eq!(entry(InstallTarget::Gemini, home)["timeout"], 600_000);
        assert_eq!(entry(InstallTarget::Agy, home)["timeoutSeconds"], 600);
        assert_eq!(entry(InstallTarget::Zed, home)["timeout"], 600);
        assert_eq!(entry(InstallTarget::Muse, home)["tool_timeout_sec"], 600);
        assert_eq!(
            entry(InstallTarget::Fx, home)["operation_timeout_ms"],
            660_000
        );
    }

    #[test]
    fn config_locations_follow_each_agents_environment_variables() {
        let dir = tempfile::tempdir().unwrap();
        let mut env = InstallEnv::for_home(dir.path());
        env.copilot_dir = dir.path().join("copilot-home");
        env.pi_dir = dir.path().join("pi-home");
        env.claude_dir = Some(dir.path().join("claude-home"));
        env.config_dir = dir.path().join("xdg");
        env.macos = true;
        let path_in = |env: &InstallEnv, target| {
            let opts = InstallOptions {
                env: env.clone(),
                ..options(dir.path(), target)
            };
            plan_installs(&opts).unwrap().pop().unwrap().path
        };
        let path = |target| path_in(&env, target);
        assert_eq!(
            path(InstallTarget::Copilot),
            dir.path().join("copilot-home/mcp-config.json")
        );
        assert_eq!(path(InstallTarget::Pi), dir.path().join("pi-home/mcp.json"));
        assert_eq!(
            path(InstallTarget::Claude),
            dir.path().join("claude-home/.claude.json")
        );
        // Zed ignores XDG_CONFIG_HOME on macOS.
        assert_eq!(
            path(InstallTarget::Zed),
            dir.path().join(".config/zed/settings.json")
        );
        assert_eq!(
            path(InstallTarget::ClaudeDesktop),
            dir.path()
                .join("Library/Application Support/Claude/claude_desktop_config.json")
        );
        env.macos = false;
        assert_eq!(
            path_in(&env, InstallTarget::Zed),
            dir.path().join("xdg/zed/settings.json")
        );
    }

    #[test]
    fn plans_report_what_they_change_and_removal_undoes_them() {
        let dir = tempfile::tempdir().unwrap();
        for target in SINGLE_TARGETS {
            let opts = options(dir.path(), target);
            let first = plan_installs(&opts).unwrap();
            assert_eq!(first[0].change, Change::Add, "{target:?}");
            apply_plans(&first).unwrap();
            let again = plan_installs(&opts).unwrap();
            assert_eq!(again[0].change, Change::Unchanged, "{target:?}");
            let removal = plan_removals(&opts).unwrap();
            assert_eq!(removal.len(), 1, "{target:?}");
            apply_plans(&removal).unwrap();
            assert!(plan_removals(&opts).unwrap().is_empty(), "{target:?}");
            assert_eq!(plan_installs(&opts).unwrap()[0].change, Change::Add);
        }
    }

    #[test]
    fn removal_keeps_other_servers_and_comments() {
        let dir = tempfile::tempdir().unwrap();
        let opts = options(dir.path(), InstallTarget::Cursor);
        let path = dir.path().join(".cursor/mcp.json");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(
            &path,
            "{\n  // mine\n  \"mcpServers\": {\n    \"other\": { \"command\": \"x\" },\n    \"rex\": { \"command\": \"rex-mcp\" }\n  }\n}\n",
        )
        .unwrap();
        apply_plans(&plan_removals(&opts).unwrap()).unwrap();
        let raw = fs::read_to_string(&path).unwrap();
        assert!(raw.contains("// mine"));
        assert!(raw.contains("\"other\""));
        assert!(!raw.contains("\"rex\""));
    }

    #[test]
    fn detection_uses_config_directories_and_executables() {
        let dir = tempfile::tempdir().unwrap();
        let mut env = InstallEnv::for_home(dir.path());
        env.macos = false;
        assert!(SINGLE_TARGETS.iter().all(|&target| !env.detects(target)));
        fs::create_dir_all(dir.path().join(".codex")).unwrap();
        assert!(env.detects(InstallTarget::Codex));
        let bin = dir.path().join("bin");
        fs::create_dir_all(&bin).unwrap();
        fs::write(bin.join("gemini"), "").unwrap();
        env.path = vec![bin.clone()];
        assert!(!env.detects(InstallTarget::Gemini), "not executable");
        fs::set_permissions(bin.join("gemini"), fs::Permissions::from_mode(0o755)).unwrap();
        assert!(env.detects(InstallTarget::Gemini));
        // `pi` and `fx` name unrelated programs too, so only their config counts.
        fs::write(bin.join("fx"), "").unwrap();
        fs::set_permissions(bin.join("fx"), fs::Permissions::from_mode(0o755)).unwrap();
        assert!(!env.detects(InstallTarget::Fx));
    }

    #[test]
    fn versioned_installs_are_replaced_by_the_package_managers_link() {
        let dir = tempfile::tempdir().unwrap();
        let mut env = InstallEnv::for_home(dir.path());
        let executable = |path: &Path| {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, "").unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        };
        let mise = dir
            .path()
            .join("mise/installs/github-phongndo-rex-mcp/0.1.0");
        executable(&mise.join("rex-mcp"));
        env.path = vec![mise];
        // Without a shim the versioned path is kept, with a warning.
        let (path, warning) = resolve_bin_path(&env);
        assert!(path.contains("/0.1.0/") && warning.is_some());
        let shim = dir.path().join("mise/shims/rex-mcp");
        executable(&shim);
        assert_eq!(resolve_bin_path(&env), (shim.display().to_string(), None));

        let cellar = dir.path().join("brew/Cellar/rex-mcp/0.1.0/bin");
        executable(&cellar.join("rex-mcp"));
        executable(&dir.path().join("brew/bin/rex-mcp"));
        env.path = vec![cellar];
        assert_eq!(
            resolve_bin_path(&env),
            (
                dir.path().join("brew/bin/rex-mcp").display().to_string(),
                None
            )
        );
    }
}
