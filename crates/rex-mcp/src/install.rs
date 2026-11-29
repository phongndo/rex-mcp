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
    pub config_dir: PathBuf,
    pub codex_dir: PathBuf,
}

#[derive(Clone, Debug)]
pub struct PlannedInstall {
    pub harness: &'static str,
    pub path: PathBuf,
    pub resolved_mode: &'static str,
    pub updated_content: String,
    pub snippet: String,
    original_digest: Option<[u8; 32]>,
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
        if current.as_deref() == Some(&plan.updated_content) {
            continue;
        }
        let dir = path.parent().context("missing config directory")?;
        let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
        if let Ok(metadata) = fs::metadata(&path) {
            tmp.as_file().set_permissions(fs::Permissions::from_mode(
                metadata.permissions().mode() & 0o600,
            ))?;
        }
        tmp.write_all(plan.updated_content.as_bytes())?;
        tmp.as_file().sync_all()?;
        replacements.push((tmp, path, plan));
    }
    for (tmp, path, plan) in replacements {
        if resolve_write_path(&plan.path)? != path {
            bail!("config destination changed during install");
        }
        let existing = validate_destination(plan, &path)?.is_some();
        if existing {
            tmp.persist(&path)
        } else {
            tmp.persist_noclobber(&path)
        }
        .with_context(|| format!("replacing {}", path.display()))?;
        let dir = path.parent().context("missing config directory")?;
        fs::File::open(dir)?
            .sync_all()
            .with_context(|| format!("syncing {}", dir.display()))?;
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
            let path = opts.codex_dir.join("config.toml");
            plan_codex_toml(path, mode, &opts.bin_path, &args)
        }
        InstallTarget::Opencode => {
            let dir = opts.config_dir.join("opencode");
            let json = dir.join("opencode.json");
            let jsonc = dir.join("opencode.jsonc");
            let path = if json.try_exists()? && !jsonc.try_exists()? {
                json
            } else {
                jsonc
            };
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
                "timeout": 600_000,
            });
            plan_json_merge("copilot", path, mode, &["mcpServers"], "rex", entry)
        }
        InstallTarget::Zed => {
            let path = opts.config_dir.join("zed/settings.json");
            let entry = json!({
                "command": opts.bin_path,
                "args": args,
                "env": {},
                "timeout": 600,
            });
            plan_json_merge("zed", path, mode, &["context_servers"], "rex", entry)
        }
        InstallTarget::Muse => {
            let path = opts.config_dir.join("muse/settings.json");
            let entry = json!({
                "command": opts.bin_path,
                "args": args,
                "env": {
                    "REX_BLOCK": "${REX_BLOCK:-}",
                    "REX_SESSION": "${REX_SESSION:-}",
                    "REX_SERVER": "${REX_SERVER:-}",
                },
            });
            plan_json_merge("muse", path, mode, &["mcpServers"], "rex", entry)
        }
        InstallTarget::All => unreachable!("All expanded in plan_installs"),
    }
}

fn content_digest(text: Option<&str>) -> Option<[u8; 32]> {
    text.map(|value| Sha256::digest(value.as_bytes()).into())
}

fn read_config(path: &Path) -> Result<Option<String>> {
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

fn cst_input(value: &Value) -> CstInputValue {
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
fn property(object: &CstObject, name: &str) -> Option<CstObjectProp> {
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

fn render_json(
    raw: &str,
    harness: &str,
    container_path: &[&str],
    server_key: &str,
    entry: &Value,
) -> Result<(String, Vec<String>)> {
    let mut selected = Vec::new();
    let jsonc = matches!(harness, "opencode" | "zed");
    let options = ParseOptions {
        allow_comments: jsonc,
        allow_trailing_commas: jsonc,
        allow_loose_object_property_names: false,
        allow_missing_commas: false,
        allow_single_quoted_strings: false,
        allow_hexadecimal_numbers: false,
        allow_unary_plus_numbers: false,
        allow_bare_decimal_point_numbers: false,
        allow_non_finite_numbers: false,
        allow_extended_string_escapes: false,
    };
    let root = CstRootNode::parse(raw, &options)?;
    let mut object = root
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
    let legacy_key = match harness {
        "muse" => Some("mcp_servers"),
        "fx" => Some("mcp"),
        _ => None,
    };
    for &key in container_path {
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
        object = child_object(&object, field)?;
    }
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
    Ok((text, selected))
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
    let (updated_content, selected) = render_json(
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
    Ok(PlannedInstall {
        harness,
        path,
        resolved_mode: mode,
        updated_content,
        snippet,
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

    // Codex strips ambient stdio environment variables down to a small allowlist unless listed here.
    let mut env_vars = toml_edit::Array::new();
    env_vars.push("REX_BLOCK");
    env_vars.push("REX_SESSION");
    env_vars.push("REX_SERVER");
    rex["env_vars"] = toml_edit::value(env_vars);
    rex["tool_timeout_sec"] = toml_edit::value(600_i64);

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
                for name in ["REX_BLOCK", "REX_SESSION", "REX_SERVER"] {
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

    Ok(PlannedInstall {
        harness: "codex",
        path,
        resolved_mode: mode,
        updated_content,
        snippet: preview_doc.to_string().trim_end().to_owned(),
        original_digest: content_digest(original.as_deref()),
    })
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
            home_dir: dir.path().to_path_buf(),
            config_dir: dir.path().join(".config"),
            codex_dir: dir.path().join(".codex"),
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
            home_dir: dir.path().to_path_buf(),
            config_dir: dir.path().join(".config"),
            codex_dir: dir.path().join(".codex"),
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
            config_dir: dir.path().join(".config"),
            codex_dir: dir.path().join(".codex"),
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
            home_dir: home.into(),
            config_dir: home.join(".config"),
            codex_dir: home.join(".codex"),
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
        let path = opts.config_dir.join("opencode/opencode.json");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, r#"{"mcp":{"rex":{"type":"local","command":["first"]}, "rex":{"type":"local","command":["second"],"timeout":42}}}"#).unwrap();
        apply_plans(&plan_installs(&opts).unwrap()).unwrap();
        let raw = fs::read_to_string(path).unwrap();
        let config: Value = serde_json::from_str(&raw).unwrap();
        assert!(raw.contains(r#"["first"]"#));
        assert_eq!(config["mcp"]["rex"]["command"][0], "rex-mcp");
        assert_eq!(config["mcp"]["rex"]["timeout"], 42);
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
        assert_eq!(rex["env_vars"].as_array().unwrap().len(), 4);
        assert_eq!(rex["tool_timeout_sec"].as_integer(), Some(17));
    }
}
