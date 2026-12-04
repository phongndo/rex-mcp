//! Rex's own `rex skill remove`, which knows every place Rex's skill and hook have lived.

use std::path::PathBuf;
use std::process::Command;

use anyhow::{Context, Result, bail};
use serde_json::Value;

/// A skill or hook of Rex's that `rex skill remove` takes away.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RexPiece {
    /// The agents that read it.
    pub agents: Vec<String>,
    /// `skill` or `hook`.
    pub kind: String,
    /// The skill's directory, or the settings file that holds the hook.
    pub path: PathBuf,
}

/// Runs `program skill remove` for `agents` and returns what it removed. With `dry_run`, Rex
/// changes nothing and returns what it would remove. Rex removes only what it installed, so
/// rex-mcp's hook and skill, and anything else, stay.
pub fn remove(program: &str, agents: &[&str], dry_run: bool) -> Result<Vec<RexPiece>> {
    let mut command = Command::new(program);
    command.args(["skill", "remove", "--json"]);
    if dry_run {
        command.arg("--dry-run");
    }
    for agent in agents {
        command.args(["--agent", agent]);
    }
    let output = command
        .output()
        .with_context(|| format!("could not run `{program} skill remove`"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let reason = stderr.lines().find(|line| !line.trim().is_empty());
        bail!(
            "`{program} skill remove` failed ({}){}",
            output.status,
            reason
                .map(|line| format!(": {}", line.trim()))
                .unwrap_or_default()
        );
    }
    removed(&String::from_utf8_lossy(&output.stdout))
}

/// The pieces a `rex skill remove --json` result removed, or would remove.
fn removed(json: &str) -> Result<Vec<RexPiece>> {
    let result: Value =
        serde_json::from_str(json).context("`rex skill remove --json` did not print JSON")?;
    let steps = result
        .get("steps")
        .and_then(Value::as_array)
        .context("`rex skill remove --json` listed no steps")?;
    Ok(steps
        .iter()
        .filter(|step| step["change"] == "removed")
        .filter_map(|step| {
            Some(RexPiece {
                agents: step["harnesses"]
                    .as_array()?
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect(),
                kind: step["kind"].as_str()?.to_owned(),
                path: PathBuf::from(step["path"].as_str()?),
            })
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    /// What Rex 0.x prints for `rex skill remove --dry-run --json` after `rex-mcp setup` has
    /// taken the place of its main skill and hooks, with older copies of its skill left.
    const DRY_RUN: &str = r#"{
  "dry_run": true,
  "action": "remove",
  "scope": "user",
  "steps": [
    { "harnesses": ["claude"], "kind": "skill", "path": "/h/.claude/skills/rex", "change": "kept" },
    { "harnesses": ["codex", "opencode", "pi"], "kind": "skill", "path": "/h/.agents/skills/rex", "change": "kept" },
    { "harnesses": ["codex"], "kind": "skill", "path": "/h/.codex/skills/rex", "change": "removed" },
    { "harnesses": ["opencode"], "kind": "skill", "path": "/h/.config/opencode/skills/rex", "change": "absent" },
    { "harnesses": ["claude"], "kind": "hook", "path": "/h/.claude/settings.json", "change": "removed" },
    { "harnesses": ["opencode"], "kind": "hook", "change": "skipped", "reason": "OpenCode has no command hooks" }
  ]
}"#;

    #[test]
    fn lists_only_what_rex_removes() {
        assert_eq!(
            removed(DRY_RUN).unwrap(),
            [
                RexPiece {
                    agents: vec!["codex".to_owned()],
                    kind: "skill".to_owned(),
                    path: PathBuf::from("/h/.codex/skills/rex"),
                },
                RexPiece {
                    agents: vec!["claude".to_owned()],
                    kind: "hook".to_owned(),
                    path: PathBuf::from("/h/.claude/settings.json"),
                },
            ]
        );
        assert!(removed("not json").is_err());
        assert!(removed(r#"{"error": "unknown flag"}"#).is_err());
    }

    /// A stand-in `rex` that records its arguments and prints `stdout`.
    fn fake_rex(dir: &std::path::Path, stdout: &str, code: i32) -> String {
        let out = dir.join("out.json");
        fs::write(&out, stdout).unwrap();
        let program = dir.join("rex");
        fs::write(
            &program,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{args}'\ncat '{out}'\necho 'rex: it broke' >&2\nexit {code}\n",
                args = dir.join("args").display(),
                out = out.display(),
            ),
        )
        .unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
        program.display().to_string()
    }

    #[test]
    fn runs_rex_for_the_named_agents() {
        let dir = tempfile::tempdir().unwrap();
        let program = fake_rex(dir.path(), DRY_RUN, 0);
        let pieces = remove(&program, &["claude", "codex"], true).unwrap();
        assert_eq!(pieces.len(), 2);
        assert_eq!(
            fs::read_to_string(dir.path().join("args")).unwrap(),
            "skill\nremove\n--json\n--dry-run\n--agent\nclaude\n--agent\ncodex\n"
        );

        remove(&program, &["pi"], false).unwrap();
        assert_eq!(
            fs::read_to_string(dir.path().join("args")).unwrap(),
            "skill\nremove\n--json\n--agent\npi\n"
        );
    }

    #[test]
    fn a_failed_run_says_why() {
        let dir = tempfile::tempdir().unwrap();
        let program = fake_rex(dir.path(), "", 2);
        let err = remove(&program, &["claude"], true).unwrap_err();
        assert!(
            format!("{err:#}").ends_with("skill remove` failed (exit status: 2): rex: it broke"),
            "{err:#}"
        );
        let missing = dir.path().join("nothing-here").display().to_string();
        assert!(remove(&missing, &["claude"], true).is_err());
    }
}
