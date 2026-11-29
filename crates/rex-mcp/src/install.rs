use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::ValueEnum;
use serde_json::{Map, Value, json};

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum InstallTarget {
    Claude,
    Codex,
    Opencode,
    Pi,
    Agy,
    Fx,
    Copilot,
    Zed,
    Muse,
    All,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum InstallMode {
    /// Picks `tools` for harnesses with native Code Mode (Codex, OpenCode, Pi) and `codemode` for all others.
    Auto,
    Codemode,
    Tools,
}

#[derive(Clone, Debug)]
pub struct InstallOptions {
    pub target: InstallTarget,
    pub mode: InstallMode,
    pub preset: String,
    pub bin_path: String,
    pub home_dir: PathBuf,
}

#[derive(Clone, Debug)]
pub struct PlannedInstall {
    pub harness: &'static str,
    pub path: PathBuf,
    pub resolved_mode: &'static str,
    pub updated_content: String,
    pub snippet: String,
}

const SINGLE_TARGETS: [InstallTarget; 9] = [
    InstallTarget::Claude,
    InstallTarget::Codex,
    InstallTarget::Opencode,
    InstallTarget::Pi,
    InstallTarget::Agy,
    InstallTarget::Fx,
    InstallTarget::Copilot,
    InstallTarget::Zed,
    InstallTarget::Muse,
];

pub fn resolve_home_dir() -> Result<PathBuf> {
    if let Some(home) = std::env::var_os("HOME") {
        return Ok(PathBuf::from(home));
    }
    if let Some(profile) = std::env::var_os("USERPROFILE") {
        return Ok(PathBuf::from(profile));
    }
    bail!("could not determine home directory (HOME/USERPROFILE unset)")
}

pub fn resolve_mode_for(target: InstallTarget, requested: InstallMode) -> &'static str {
    match requested {
        InstallMode::Codemode => "codemode",
        InstallMode::Tools => "tools",
        InstallMode::Auto => match target {
            // Harnesses with native Code Mode / progressive tool execution benefit from direct tools.
            InstallTarget::Codex | InstallTarget::Opencode | InstallTarget::Pi => "tools",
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

pub fn plan_installs(opts: &InstallOptions) -> Result<Vec<PlannedInstall>> {
    let targets: Vec<InstallTarget> = if opts.target == InstallTarget::All {
        SINGLE_TARGETS.to_vec()
    } else {
        vec![opts.target]
    };

    let mut plans = Vec::with_capacity(targets.len());
    for t in targets {
        plans.push(plan_single(t, opts)?);
    }
    Ok(plans)
}

pub fn apply_plans(plans: &[PlannedInstall]) -> Result<()> {
    for plan in plans {
        atomic_write_text(&plan.path, &plan.updated_content)?;
    }
    Ok(())
}

fn plan_single(target: InstallTarget, opts: &InstallOptions) -> Result<PlannedInstall> {
    let mode = resolve_mode_for(target, opts.mode);
    let args = build_stdio_args(mode, &opts.preset);
    let home = &opts.home_dir;

    match target {
        InstallTarget::Claude => {
            let path = home.join(".claude.json");
            let entry = json!({
                "type": "stdio",
                "command": opts.bin_path,
                "args": args,
                "timeout": 600_000,
            });
            plan_json_merge("claude", path, mode, &["mcpServers"], "rex", entry)
        }
        InstallTarget::Codex => {
            let path = home.join(".codex/config.toml");
            plan_codex_toml(path, mode, &opts.bin_path, &args)
        }
        InstallTarget::Opencode => {
            let path = home.join(".config/opencode/opencode.jsonc");
            let mut cmd = Vec::with_capacity(args.len() + 1);
            cmd.push(opts.bin_path.clone());
            cmd.extend(args);
            let entry = json!({
                "type": "local",
                "command": cmd,
                "codemode": mode == "tools",
                "timeout": { "execution": 600_000 },
            });
            plan_json_merge("opencode", path, mode, &["mcp", "servers"], "rex", entry)
        }
        InstallTarget::Pi => {
            let path = home.join(".pi/agent/mcp.json");
            let entry = json!({
                "command": opts.bin_path,
                "args": args,
                "exposure": if mode == "tools" { "codemode" } else { "direct" },
                "timeout": 600,
            });
            plan_json_merge("pi", path, mode, &["mcpServers"], "rex", entry)
        }
        InstallTarget::Agy => {
            let path = home.join(".gemini/config/mcp_config.json");
            let entry = json!({
                "command": opts.bin_path,
                "args": args,
                "timeoutSeconds": 600,
            });
            plan_json_merge("agy", path, mode, &["mcpServers"], "rex", entry)
        }
        InstallTarget::Fx => {
            let path = home.join(".fx/mcp.json");
            let mut cmd = Vec::with_capacity(args.len() + 1);
            cmd.push(opts.bin_path.clone());
            cmd.extend(args);
            let entry = json!({
                "type": "stdio",
                "command": cmd,
                "shared": false,
                "operation_timeout_ms": 600_000,
                "env": {
                    "REX_BLOCK": "${REX_BLOCK:-}",
                    "REX_SESSION": "${REX_SESSION:-}",
                    "REX_SERVER": "${REX_SERVER:-}",
                },
            });
            plan_json_merge("fx", path, mode, &["mcpServers"], "rex", entry)
        }
        InstallTarget::Copilot => {
            let path = home.join(".copilot/mcp-config.json");
            let entry = json!({
                "type": "local",
                "command": opts.bin_path,
                "args": args,
                "tools": ["*"],
            });
            plan_json_merge("copilot", path, mode, &["mcpServers"], "rex", entry)
        }
        InstallTarget::Zed => {
            let path = home.join(".config/zed/settings.json");
            let entry = json!({
                "command": opts.bin_path,
                "args": args,
                "env": {},
            });
            plan_json_merge("zed", path, mode, &["context_servers"], "rex", entry)
        }
        InstallTarget::Muse => {
            let path = home.join(".config/muse/settings.json");
            let entry = json!({
                "command": opts.bin_path,
                "args": args,
            });
            plan_json_merge("muse", path, mode, &["mcpServers"], "rex", entry)
        }
        InstallTarget::All => unreachable!("All expanded in plan_installs"),
    }
}

fn plan_json_merge(
    harness: &'static str,
    path: PathBuf,
    mode: &'static str,
    container_path: &[&str],
    server_key: &str,
    entry: Value,
) -> Result<PlannedInstall> {
    let mut root: Value = if path.exists() {
        let raw = fs::read_to_string(&path)
            .with_context(|| format!("failed reading {}", path.display()))?;
        let cleaned = strip_jsonc_comments(&raw);
        if cleaned.trim().is_empty() {
            Value::Object(Map::new())
        } else {
            serde_json::from_str(&cleaned)
                .with_context(|| format!("failed parsing JSON in {}", path.display()))?
        }
    } else {
        Value::Object(Map::new())
    };

    if !root.is_object() {
        bail!("existing config {} is not a JSON object", path.display());
    }

    let mut cur = &mut root;
    for key in container_path {
        let obj = cur
            .as_object_mut()
            .ok_or_else(|| anyhow::anyhow!("expected JSON object at `{key}`"))?;
        cur = obj
            .entry((*key).to_owned())
            .or_insert_with(|| Value::Object(Map::new()));
        if !cur.is_object() {
            bail!(
                "existing config {} has non-object value at `{key}`",
                path.display()
            );
        }
    }

    cur.as_object_mut()
        .expect("verified object")
        .insert(server_key.to_owned(), entry.clone());

    let updated_content = format!("{}\n", serde_json::to_string_pretty(&root)?);
    let snippet = serde_json::to_string_pretty(&json!({ server_key: entry }))?;

    Ok(PlannedInstall {
        harness,
        path,
        resolved_mode: mode,
        updated_content,
        snippet,
    })
}

fn plan_codex_toml(
    path: PathBuf,
    mode: &'static str,
    bin_path: &str,
    args: &[String],
) -> Result<PlannedInstall> {
    let existing = if path.exists() {
        fs::read_to_string(&path).with_context(|| format!("failed reading {}", path.display()))?
    } else {
        String::new()
    };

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

    // Codex strips ambient stdio environment variables down to a small allowlist unless listed here.
    let mut env_vars = toml_edit::Array::new();
    env_vars.push("REX_BLOCK");
    env_vars.push("REX_SESSION");
    env_vars.push("REX_SERVER");
    rex["env_vars"] = toml_edit::value(env_vars);
    rex["tool_timeout_sec"] = toml_edit::value(600_i64);

    servers_table.insert("rex", toml_edit::Item::Table(rex.clone()));

    let mut updated_content = doc.to_string();
    if !updated_content.ends_with('\n') {
        updated_content.push('\n');
    }

    let mut preview_doc = toml_edit::DocumentMut::new();
    let mut preview_servers = toml_edit::Table::new();
    preview_servers.set_implicit(true);
    preview_servers.insert("rex", toml_edit::Item::Table(rex));
    preview_doc["mcp_servers"] = toml_edit::Item::Table(preview_servers);

    Ok(PlannedInstall {
        harness: "codex",
        path,
        resolved_mode: mode,
        updated_content,
        snippet: preview_doc.to_string().trim_end().to_owned(),
    })
}

/// Strips `//` and `/* ... */` comments outside JSON string literals so JSONC configs merge safely.
fn strip_jsonc_comments(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let mut in_string = false;
    let mut escaped = false;

    while i < bytes.len() {
        let ch = bytes[i];
        if in_string {
            let next_ch = input[i..].chars().next().expect("non-empty slice");
            out.push(next_ch);
            if escaped {
                escaped = false;
            } else if next_ch == '\\' {
                escaped = true;
            } else if next_ch == '"' {
                in_string = false;
            }
            i += next_ch.len_utf8();
            continue;
        }

        if ch == b'"' {
            in_string = true;
            out.push('"');
            i += 1;
        } else if ch == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if ch == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
        } else {
            // Preserve UTF-8 characters properly.
            let rest = &input[i..];
            let next_ch = rest.chars().next().expect("non-empty slice");
            out.push(next_ch);
            i += next_ch.len_utf8();
        }
    }
    out
}

fn atomic_write_text(path: &Path, content: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed creating directory {}", parent.display()))?;
    }
    let tmp = path.with_extension("rex-mcp.tmp");
    fs::write(&tmp, content).with_context(|| format!("failed writing {}", tmp.display()))?;
    fs::rename(&tmp, path)
        .with_context(|| format!("failed moving {} into {}", tmp.display(), path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_mode_picks_tools_for_native_codemode_harnesses() {
        assert_eq!(
            resolve_mode_for(InstallTarget::Codex, InstallMode::Auto),
            "tools"
        );
        assert_eq!(
            resolve_mode_for(InstallTarget::Opencode, InstallMode::Auto),
            "tools"
        );
        assert_eq!(
            resolve_mode_for(InstallTarget::Pi, InstallMode::Auto),
            "tools"
        );
        assert_eq!(
            resolve_mode_for(InstallTarget::Claude, InstallMode::Auto),
            "codemode"
        );
        assert_eq!(
            resolve_mode_for(InstallTarget::Agy, InstallMode::Auto),
            "codemode"
        );
        assert_eq!(
            resolve_mode_for(InstallTarget::Fx, InstallMode::Auto),
            "codemode"
        );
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
      "existing": { "type": "remote", "url": "https://example.com/mcp" }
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
            home_dir: dir.path().to_path_buf(),
        };
        let plans = plan_installs(&opts).unwrap();
        assert_eq!(plans.len(), 1);
        apply_plans(&plans).unwrap();

        let merged: Value =
            serde_json::from_str(&fs::read_to_string(&opencode_path).unwrap()).unwrap();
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
            home_dir: dir.path().to_path_buf(),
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
        assert!(rendered.contains("tool_timeout_sec = 600"));
        assert!(rendered.contains("\"--mode\", \"tools\""));
    }

    #[test]
    fn fx_config_sets_unshared_and_env_passthrough() {
        let dir = tempfile::tempdir().unwrap();
        let opts = InstallOptions {
            target: InstallTarget::Fx,
            mode: InstallMode::Auto,
            preset: "sandboxed".to_owned(),
            bin_path: "rex-mcp".to_owned(),
            home_dir: dir.path().to_path_buf(),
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
}
