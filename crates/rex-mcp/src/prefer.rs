//! `rex-mcp setup --prefer-mcp`: make the rex MCP server the way agents reach Rex.
//!
//! `rex skill setup` gives Claude Code and Codex a SessionStart hook, and Claude Code, Codex,
//! OpenCode and Pi a `rex` skill. Both point the agent at the `rex` CLI, so an agent that
//! also has rex-mcp is told two ways to do the same work. Preferring MCP, which `setup` does
//! unless told not to, puts rex-mcp's own hook and skill in their place. Turning it off
//! removes them, hands the integration back to `rex skill setup`, and is remembered.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use jsonc_parser::cst::{CstObject, CstRootNode};
use rex_client::AmbientContext;
use serde_json::{Value, json};

use crate::install::{
    Change, InstallEnv, InstallMode, InstallOptions, InstallTarget, JSON_OPTIONS, PlanKind,
    PlannedInstall, SINGLE_TARGETS, content_digest, cst_input, plan_removals, property,
    read_config,
};
use crate::setup::display_path;

/// Whether rex-mcp's hook and skill should stand in for Rex's own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Preference {
    /// Keep each agent's current choice, refreshing rex-mcp's hook and skill where installed.
    Keep,
    /// Put rex-mcp's hook and skill in place of Rex's.
    On,
    /// Remove rex-mcp's hook and skill.
    Off,
}

impl Preference {
    /// `--prefer-mcp` wins, then the choice an earlier `--prefer-mcp` recorded. With neither,
    /// rex-mcp's hook and skill go in. A recorded "no" keeps what is there, so a later
    /// `setup` neither adds them back nor runs `rex skill setup` again.
    pub fn resolve(flag: Option<bool>, recorded: Option<bool>) -> Self {
        match (flag, recorded) {
            (Some(true), _) => Self::On,
            (Some(false), _) => Self::Off,
            (None, Some(false)) => Self::Keep,
            (None, _) => Self::On,
        }
    }
}

/// Where `setup` remembers `--prefer-mcp`, for every agent on the machine: Codex, OpenCode and
/// Pi share one skill, so the choice can't differ between them.
fn choice_path(env: &InstallEnv) -> PathBuf {
    env.config_dir.join("rex-mcp/setup.json")
}

/// The choice an earlier `setup --prefer-mcp[=BOOL]` recorded, if any.
pub fn recorded_choice(env: &InstallEnv) -> Option<bool> {
    let raw = std::fs::read_to_string(choice_path(env)).ok()?;
    serde_json::from_str::<Value>(&raw)
        .ok()?
        .get("preferMcp")?
        .as_bool()
}

/// Records `--prefer-mcp[=BOOL]`, keeping anything else in the file.
pub fn record_choice(env: &InstallEnv, prefer: bool) -> Result<()> {
    let path = choice_path(env);
    let mut settings = std::fs::read_to_string(&path)
        .ok()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .filter(Value::is_object)
        .unwrap_or_else(|| json!({}));
    settings["preferMcp"] = json!(prefer);
    let dir = path.parent().context("missing config directory")?;
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    std::io::Write::write_all(&mut tmp, format!("{settings:#}\n").as_bytes())?;
    tmp.persist(&path)
        .with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

/// Where one agent keeps the hook and skill that Rex installs.
struct Integration {
    /// The `--agent` value Rex's hook and `rex skill setup` use.
    agent: &'static str,
    /// The settings file holding SessionStart hooks, for agents that have hooks.
    hooks: Option<PathBuf>,
    skill: PathBuf,
}

fn integration(target: InstallTarget, env: &InstallEnv) -> Option<Integration> {
    // `rex skill setup` puts the skill for every agent but Claude Code in this shared directory.
    let shared_skill = || env.home.join(".agents/skills/rex/SKILL.md");
    let (agent, hooks, skill) = match target {
        InstallTarget::Claude => {
            let dir = env.claude_config_dir();
            (
                "claude",
                Some(dir.join("settings.json")),
                dir.join("skills/rex/SKILL.md"),
            )
        }
        InstallTarget::Codex => (
            "codex",
            Some(env.codex_dir.join("hooks.json")),
            shared_skill(),
        ),
        InstallTarget::Opencode => ("opencode", None, shared_skill()),
        InstallTarget::Pi => ("pi", None, shared_skill()),
        _ => return None,
    };
    Some(Integration {
        agent,
        hooks,
        skill,
    })
}

/// The hook and skill changes for a set of agents.
pub struct PreferPlan {
    pub plans: Vec<PlannedInstall>,
    /// Things left alone that the user should know about.
    pub notes: Vec<String>,
    /// Agents whose rex-mcp hook or skill goes, for `rex skill setup` to take back.
    pub restore: Vec<&'static str>,
    /// Those of them whose removed hook told agents to name their session.
    pub naming: Vec<&'static str>,
    /// Agents whose files could not be read or edited.
    pub failures: Vec<(InstallTarget, anyhow::Error)>,
}

impl PreferPlan {
    /// The `rex skill setup` commands that give Rex's own skill and hook back: one for the
    /// agents whose hook named sessions and one for the rest, so each keeps its choice.
    pub fn restore_commands(&self) -> Vec<Vec<String>> {
        let (named, plain): (Vec<&&str>, Vec<&&str>) = self
            .restore
            .iter()
            .partition(|agent| self.naming.contains(agent));
        [(plain, false), (named, true)]
            .into_iter()
            .filter(|(agents, _)| !agents.is_empty())
            .map(|(agents, naming)| {
                let mut args = vec!["skill".to_owned(), "setup".to_owned()];
                for agent in agents {
                    args.push("--agent".to_owned());
                    args.push((*agent).to_owned());
                }
                if naming {
                    args.push("--session-naming".to_owned());
                }
                args
            })
            .collect()
    }
}

/// The agent name Rex uses for a target, for the targets Rex integrates with.
pub fn rex_agent(target: InstallTarget, env: &InstallEnv) -> Option<&'static str> {
    integration(target, env).map(|integration| integration.agent)
}

/// The settings files, with their agents, where a hook of the user's runs Rex's hook command
/// along with other things. rex-mcp leaves such a hook alone, but Rex's uninstaller takes any
/// hook that runs its command, so setup must not have it sweep these agents.
pub fn user_hooks_rex_would_take(
    targets: &[InstallTarget],
    bin_path: &str,
    env: &InstallEnv,
) -> Vec<(&'static str, PathBuf)> {
    targets
        .iter()
        .filter_map(|&target| integration(target, env))
        .filter_map(|integration| {
            let path = integration.hooks?;
            let raw = read_config(&path).ok()??;
            let scan = scan_hooks(&raw, bin_path).ok()?;
            scan.others
                .iter()
                .any(|command| command.contains("__internal session-start"))
                .then_some((integration.agent, path))
        })
        .collect()
}

/// What every agent's plan shares.
struct Inputs<'a> {
    preference: Preference,
    session_naming: Option<bool>,
    bin_path: &'a str,
    env: &'a InstallEnv,
    /// Agents that Rex's own uninstaller found a skill or hook of Rex's for.
    rex_agents: &'a [String],
    /// The skills those agents read, by real path.
    rex_skills: HashSet<PathBuf>,
    /// Skills that agents left out of this run still read, by real path, with those agents.
    kept_skills: HashMap<PathBuf, Vec<&'static str>>,
}

/// Plans rex-mcp's hook and skill for each target that Rex integrates with.
/// `session_naming` sets whether rex-mcp's hook asks agents to name their session; `None`
/// keeps the choice Rex's or rex-mcp's hook already made. `rex_agents` names the agents
/// `rex skill remove` found Rex's skill or hook for, wherever it was, so rex-mcp's record that
/// they took its place.
pub fn plan(
    targets: &[InstallTarget],
    preference: Preference,
    session_naming: Option<bool>,
    bin_path: &str,
    env: &InstallEnv,
    rex_agents: &[String],
) -> PreferPlan {
    let mut out = PreferPlan {
        plans: Vec::new(),
        notes: Vec::new(),
        restore: Vec::new(),
        naming: Vec::new(),
        failures: Vec::new(),
    };
    let integrations: Vec<_> = targets
        .iter()
        .filter_map(|&target| Some((target, integration(target, env)?)))
        .collect();
    let inputs = Inputs {
        preference,
        session_naming,
        bin_path,
        env,
        rex_agents,
        rex_skills: integrations
            .iter()
            .filter(|(_, integration)| rex_agents.iter().any(|agent| agent == integration.agent))
            .map(|(_, integration)| real_path(&integration.skill))
            .collect(),
        kept_skills: if preference == Preference::Off {
            skills_still_read(targets, bin_path, env)
        } else {
            HashMap::new()
        },
    };
    let mut skills_seen = HashSet::new();
    for (target, integration) in &integrations {
        if let Err(err) = plan_agent(*target, integration, &inputs, &mut skills_seen, &mut out) {
            out.failures.push((*target, err));
        }
    }
    out
}

/// The skills that agents outside `targets` read and still need, because rex-mcp's server is
/// configured for them: turning the preference off for some agents leaves a shared skill for
/// the rest.
fn skills_still_read(
    targets: &[InstallTarget],
    bin_path: &str,
    env: &InstallEnv,
) -> HashMap<PathBuf, Vec<&'static str>> {
    let mut kept: HashMap<PathBuf, Vec<&'static str>> = HashMap::new();
    for target in SINGLE_TARGETS.into_iter().filter(|t| !targets.contains(t)) {
        let Some(integration) = integration(target, env) else {
            continue;
        };
        let opts = InstallOptions {
            target,
            mode: InstallMode::Auto,
            preset: String::new(),
            bin_path: bin_path.to_owned(),
            env: env.clone(),
        };
        // An entry it could take out is one it has.
        if plan_removals(&opts).is_ok_and(|plans| !plans.is_empty()) {
            kept.entry(real_path(&integration.skill))
                .or_default()
                .push(target.display_name());
        }
    }
    kept
}

fn plan_agent(
    target: InstallTarget,
    integration: &Integration,
    inputs: &Inputs,
    skills_seen: &mut HashSet<PathBuf>,
    out: &mut PreferPlan,
) -> Result<()> {
    let Inputs {
        preference,
        session_naming,
        bin_path,
        env,
        ..
    } = *inputs;
    let rex_found = inputs
        .rex_agents
        .iter()
        .any(|agent| agent == integration.agent);
    let skill_raw = read_config(&integration.skill)?;
    let skill_owner = SkillOwner::of(skill_raw.as_deref());
    let hooks = match &integration.hooks {
        Some(path) => {
            let raw = read_config(path)?;
            let scan = scan_hooks(raw.as_deref().unwrap_or(""), bin_path)
                .with_context(|| format!("reading {}", path.display()))?;
            Some((path, raw, scan))
        }
        None => None,
    };
    // Keeping the choice refreshes each of rex-mcp's files that is there and adds none.
    let (want_hook, want_skill) = match preference {
        Preference::On => (true, true),
        Preference::Off => (false, false),
        Preference::Keep => (
            hooks.as_ref().is_some_and(|(_, _, scan)| scan.ours > 0),
            matches!(skill_owner, SkillOwner::RexMcp { .. }),
        ),
    };
    // Whether Rex's own hook or skill was here before rex-mcp's, so turning the preference
    // off should give it back.
    let mut restore = false;

    if let Some((path, raw, scan)) = hooks {
        if want_hook {
            for command in &scan.others {
                out.notes.push(format!(
                    "{} also runs another Rex SessionStart hook, which rex-mcp leaves alone: \
                     {command}",
                    display_path(path, &env.home)
                ));
            }
        }
        let naming = session_naming.or(scan.naming).unwrap_or(false);
        let replaces_rex = scan.rex > 0 || scan.ours_replaces_rex || rex_found;
        let handler = hook_handler(integration.agent, bin_path, naming, replaces_rex);
        let edited = edit_hooks(
            raw.as_deref().unwrap_or(""),
            want_hook.then(|| handler.clone()),
            bin_path,
        )
        .with_context(|| format!("editing {}", path.display()))?;
        // Show rex-mcp's hook as up to date when it needs no edit.
        let edited = edited.or_else(|| want_hook.then(|| raw.clone().unwrap_or_default()));
        if let Some(updated) = edited {
            let change = match (want_hook, scan.ours + scan.rex) {
                (false, _) => {
                    if scan.ours_replaces_rex {
                        restore = true;
                        if scan.naming.unwrap_or(false) {
                            out.naming.push(integration.agent);
                        }
                    }
                    Change::Remove
                }
                (true, _) if raw.as_deref() == Some(updated.as_str()) => Change::Unchanged,
                (true, 0) => Change::Add,
                (true, _) => Change::Update,
            };
            out.plans.push(PlannedInstall {
                target,
                kind: PlanKind::Hook,
                harness: integration.agent,
                path: path.clone(),
                resolved_mode: "",
                snippet: handler_command(&handler).unwrap_or_default().to_owned(),
                updated_content: updated,
                change,
                delete: false,
                original_digest: content_digest(raw.as_deref()),
            });
        }
    }

    let skill_replaces_rex = match skill_owner {
        SkillOwner::RexMcp { replaces_rex } => replaces_rex,
        _ => false,
    };
    let skill_path = real_path(&integration.skill);
    let still_read = inputs
        .kept_skills
        .get(&skill_path)
        .filter(|_| !want_skill && matches!(skill_owner, SkillOwner::RexMcp { .. }));
    if let Some(readers) = still_read {
        if skills_seen.insert(skill_path) {
            out.notes.push(format!(
                "{} stays: {} still {} rex-mcp and {} it. Set up those agents the same way to \
                 take it out too.",
                display_path(&integration.skill, &env.home),
                readers.join(" and "),
                if readers.len() == 1 { "uses" } else { "use" },
                if readers.len() == 1 { "reads" } else { "read" },
            ));
        }
    } else if !skills_seen.insert(skill_path) {
        // Another target already planned this shared skill.
        restore |= !want_skill && skill_replaces_rex;
    } else if let Some(plan) = plan_skill(
        target,
        integration,
        skill_raw.as_deref(),
        skill_owner,
        want_skill,
        inputs.rex_skills.contains(&real_path(&integration.skill)),
    ) {
        restore |= plan.delete && skill_replaces_rex;
        out.plans.push(plan);
    } else if want_skill && skill_owner == SkillOwner::Other {
        out.notes.push(format!(
            "{} is a `rex` skill that neither Rex nor rex-mcp installed, so it was left alone. \
             Move it aside to use rex-mcp's.",
            display_path(&integration.skill, &env.home)
        ));
    }
    if restore {
        out.restore.push(integration.agent);
    }
    Ok(())
}

/// `path` with its directory's symlinks resolved, so one skill reached two ways is planned once.
fn real_path(path: &Path) -> PathBuf {
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
        return path.to_owned();
    };
    std::fs::canonicalize(dir).map_or_else(|_| path.to_owned(), |dir| dir.join(name))
}

fn plan_skill(
    target: InstallTarget,
    integration: &Integration,
    raw: Option<&str>,
    owner: SkillOwner,
    want: bool,
    rex_found: bool,
) -> Option<PlannedInstall> {
    let text = skill_text(
        rex_found
            || match owner {
                SkillOwner::Rex => true,
                SkillOwner::RexMcp { replaces_rex } => replaces_rex,
                SkillOwner::None | SkillOwner::Other => false,
            },
    );
    let change = match (want, owner) {
        (_, SkillOwner::Other) | (false, SkillOwner::None | SkillOwner::Rex) => return None,
        (false, SkillOwner::RexMcp { .. }) => Change::Remove,
        (true, _) if raw == Some(text.as_str()) => Change::Unchanged,
        (true, SkillOwner::None) => Change::Add,
        (true, SkillOwner::Rex | SkillOwner::RexMcp { .. }) => Change::Update,
    };
    Some(PlannedInstall {
        target,
        kind: PlanKind::Skill,
        harness: integration.agent,
        // Through a linked directory, edit the real one, so removing the skill removes it.
        path: real_path(&integration.skill),
        resolved_mode: "",
        updated_content: if want { text.clone() } else { String::new() },
        snippet: text,
        change,
        delete: !want,
        original_digest: content_digest(raw),
    })
}

/// Who installed the `rex` skill at a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SkillOwner {
    None,
    /// `rex skill setup`, which marks its stub with `rex-stub` metadata.
    Rex,
    /// rex-mcp, noting whether it took the place of Rex's stub.
    RexMcp {
        replaces_rex: bool,
    },
    /// Someone else, such as the user. Neither Rex nor rex-mcp replaces it.
    Other,
}

impl SkillOwner {
    fn of(raw: Option<&str>) -> Self {
        let Some(raw) = raw else {
            return Self::None;
        };
        let frontmatter = raw
            .strip_prefix("---")
            .and_then(|rest| rest.split_once("\n---"))
            .map_or("", |(front, _)| front);
        let has_key = |key: &str| {
            frontmatter
                .lines()
                .any(|line| line.trim_start().starts_with(key))
        };
        if has_key(SKILL_MARKER) {
            Self::RexMcp {
                replaces_rex: has_key(REPLACES_REX_MARKER),
            }
        } else if has_key("rex-stub:") {
            Self::Rex
        } else {
            Self::Other
        }
    }
}

const SKILL_MARKER: &str = "rex-mcp-skill:";
const REPLACES_REX_MARKER: &str = "rex-mcp-replaces: rex-stub";

/// rex-mcp's skill, noting in its metadata when it took the place of Rex's stub.
fn skill_text(replaces_rex: bool) -> String {
    if replaces_rex {
        SKILL.replacen(
            "  rex-mcp-skill: \"1\"\n",
            &format!("  rex-mcp-skill: \"1\"\n  {REPLACES_REX_MARKER}\n"),
            1,
        )
    } else {
        SKILL.to_owned()
    }
}

/// rex-mcp's `rex` skill. Its frontmatter marker tells rex-mcp it may replace or remove it,
/// and tells `rex skill setup`, which looks for its own `rex-stub` marker, to leave it alone.
pub const SKILL: &str = r#"---
name: rex
description: Use the rex MCP server to manage Rex sessions, tabs and panes, run commands, read terminal output, reach other Rex hosts and steer agents. Falls back to the rex CLI.
metadata:
  rex-mcp-skill: "1"
---
<!-- Installed by "rex-mcp setup --prefer-mcp". Remove it with "rex-mcp setup --prefer-mcp=false". -->

Use the rex MCP server for Rex work. Start with `rex_search({})`: it lists the tools your grant allows and `here`, the session and pane you're in. `rex_describe` gives a tool's schema. Call the tools directly when they're exposed, or through `rex_execute` in Code Mode.

When you call tools from a script, as in Code Mode or Codex's `exec`, put the steps whose inputs you already know in one script and print only what you need: for example, open a tab with its command, wait for it to exit, read its output and close it in one go, rather than one call per turn. A server you just started isn't listening yet: wait for its ready line with `rex_terminals_waitForOutput` before you fetch from it.

The tools use Rex's words, as `rex_<namespace>_<operation>`, where the namespace is what the tool acts on:

- A **session** is a workspace, a **window** is a tab, a **block** is a pane, a **terminal** is a block that runs a shell or a program, and a **layer** is a floating pane. The name any of them shows is its **label**, so renaming is `setLabel`.
- Arrange panes with `rex_blocks_*`: `splitBeside`, `close`, `move`, `zoom`, `setLabel`.
- Open, close, focus and rename tabs with `rex_windows_*`: `create`, `close`, `focus`, `setLabel`.
- Work in a terminal with `rex_terminals_*`: `run`, `writeLine`, `readTail`, `sendKeys`, and `readFile` and `listDir` for the files on its machine.
- See what a session holds with `rex_sessions_*`: `view` for its tabs and their panes, `listBlocks` for its panes.
- Operations are camelCase, such as `rex_terminals_waitForOutput`. Don't guess a name: `rex_search` lists them.

- Act on the session and pane the user names, and otherwise on `here`. Leave out `sessionId` to act on the session of the pane you name, or on your own. Outside Rex there is no `here`: create a named session with `rex_sessions_create` (it opens with one terminal) and tell the user the session's name.
- To run a command and get its exit code and output, use `rex_terminals_run`. If it returns `timedOut: true`, the program is still running in the returned `blockId`: wait with `rex_terminals_waitForExit` or tail it with `rex_terminals_follow`.
- Before you type into a pane you didn't open, or read files in its folder, check it: `rex_sessions_listBlocks({ details: true })` gives each terminal's `cwd`, `program` and whether it `exited`. `readFile` and `listDir` read a relative path in the folder of the pane you name.
- To restart a pane's program, such as a dev server, use `rex_terminals_restart`: the new terminal takes the old one's place and label. Leave out the command to rerun the pane's own; if the error says it can't tell what that is, pass it.
- To type into a pane that's already open, use `rex_terminals_writeLine` and pass its `markId` as `since` to `rex_terminals_waitForOutput`, so earlier output can't match.
- To work on another machine, pass `host` on every operation against it, including waits and cleanup. There is no `here` on another host, so pass `sessionId` too.
- To run or steer another agent, use the agents tools (`rex_agents_start`, `rex_agents_act`, `rex_agents_waitFor`) rather than reading its screen or polling for its files: `rex_agents_waitFor` says when it's done.
- Close the panes and sessions you opened when you're done. A pane opened on a program rather than a shell closes itself when the program exits.

Where you'd reach for a `rex` command, use its tool instead:

| `rex` CLI | rex MCP tool |
|---|---|
| `rex ls`, `rex block ls` | `rex_sessions_list`, `rex_sessions_listBlocks` |
| `rex new` | `rex_sessions_create` |
| `rex run`, or `rex split` then `rex send` | `rex_terminals_run` for a command; `rex_blocks_splitBeside` for a pane to keep |
| `rex send`, `rex send-key` | `rex_terminals_writeLine`, `rex_terminals_sendKeys` |
| `rex capture` | `rex_terminals_readTail`, `rex_terminals_read` |
| `rex wait` | `rex_terminals_waitForExit` |
| `rex block close`, `rex kill` | `rex_blocks_close`, `rex_sessions_destroy` |
| `rex -S <host> …` | the same tool with `host` |

Use the `rex` CLI only for what the MCP server can't do, or when it isn't connected. `rex skill show` prints the CLI guide. A permission or approval answer from the MCP server still applies to the same action through the CLI.
"#;

/// What a settings file's SessionStart hooks hold.
#[derive(Debug, Default)]
struct HookScan {
    /// Handlers that `rex skill setup` installed.
    rex: usize,
    ours: usize,
    /// Whether one of rex-mcp's handlers took the place of Rex's.
    ours_replaces_rex: bool,
    /// Commands of other handlers that look like they come from Rex.
    others: Vec<String>,
    /// The session-naming choice of the first Rex or rex-mcp handler.
    naming: Option<bool>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HookOwner {
    Rex,
    RexMcp,
    OtherRex,
    Other,
}

/// Whose SessionStart hook `command` is. Rex's and rex-mcp's are recognized by their whole
/// shape, a single command and its flags, so a hook that also does something else is the
/// user's own and is left alone, even when it runs one of theirs.
fn hook_owner(command: &str, bin_path: &str) -> HookOwner {
    if let Some(words) = hook_words(command)
        && let [program, verb, event, flags @ ..] = words.as_slice()
        && event == "session-start"
        && only_flags(flags)
    {
        let name = Path::new(program)
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default();
        if verb == "__internal" && name == "rex" {
            return HookOwner::Rex;
        }
        // Ours, wherever rex-mcp was installed when it was written.
        if verb == "hook"
            && (name.starts_with("rex-mcp")
                || program == bin_path
                || flags
                    .iter()
                    .any(|flag| flag.starts_with("--feature-session-naming=")))
        {
            return HookOwner::RexMcp;
        }
    }
    if command
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
        .any(|word| word.starts_with("rex"))
    {
        HookOwner::OtherRex
    } else {
        HookOwner::Other
    }
}

/// The words of a hook command that runs one program, as Rex and rex-mcp write it:
/// `/bin/sh -c '<words> 2>/dev/null || true'`, or the words alone. `None` when the shell
/// would do more than run it, such as a second command, a pipe or a substitution.
fn hook_words(command: &str) -> Option<Vec<String>> {
    let inner = match command
        .strip_prefix("/bin/sh -c '")
        .and_then(|rest| rest.strip_suffix('\''))
    {
        Some(quoted) => quoted.replace(r"'\''", "'"),
        None => command.to_owned(),
    };
    let inner = inner.trim();
    let inner = inner
        .strip_suffix("2>/dev/null || true")
        .map_or(inner, str::trim_end);
    let words = sh_words(inner)?;
    (!words.is_empty()).then_some(words)
}

/// Splits words quoted the way `sh_word` quotes them. `None` at an unquoted character `sh`
/// would treat specially.
fn sh_words(line: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut word: Option<String> = None;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' => words.extend(word.take()),
            '"' => {
                let word = word.get_or_insert_with(String::new);
                loop {
                    match chars.next()? {
                        '"' => break,
                        '$' | '`' => return None,
                        '\\' => {
                            let next = chars.next()?;
                            if !matches!(next, '\\' | '"' | '$' | '`') {
                                word.push('\\');
                            }
                            word.push(next);
                        }
                        other => word.push(other),
                    }
                }
            }
            '\'' => {
                let word = word.get_or_insert_with(String::new);
                loop {
                    match chars.next()? {
                        '\'' => break,
                        other => word.push(other),
                    }
                }
            }
            c if c.is_ascii_alphanumeric() || "/._-+:@%,=".contains(c) => {
                word.get_or_insert_with(String::new).push(c);
            }
            _ => return None,
        }
    }
    words.extend(word);
    Some(words)
}

/// Whether `words` are only `--agent <name>` and `--flag` or `--flag=value`.
fn only_flags(words: &[String]) -> bool {
    let mut words = words.iter();
    while let Some(word) = words.next() {
        if word == "--agent" {
            if words.next().is_none_or(|agent| agent.starts_with('-')) {
                return false;
            }
        } else if !word.starts_with("--") {
            return false;
        }
    }
    true
}

/// The session-naming choice a Rex or rex-mcp hook command carries. Rex names sessions
/// unless the command turns it off.
fn command_naming(command: &str) -> bool {
    !command.contains("--feature-session-naming=false")
}

fn handler_command(handler: &Value) -> Option<&str> {
    handler.get("command").and_then(Value::as_str)
}

fn session_start_groups(root: &Value) -> Result<&[Value]> {
    match root
        .get("hooks")
        .and_then(|hooks| hooks.get("SessionStart"))
    {
        None => Ok(&[]),
        Some(Value::Array(groups)) => Ok(groups),
        Some(_) => bail!("expected an array at `hooks.SessionStart`"),
    }
}

/// Parses JSON with comments, returning `None` for an empty file.
fn parse_value(raw: &str) -> Result<Option<Value>> {
    let root = CstRootNode::parse(raw, &JSON_OPTIONS)?;
    Ok(root.value().and_then(|node| node.to_serde_value()))
}

fn scan_hooks(raw: &str, bin_path: &str) -> Result<HookScan> {
    let mut scan = HookScan::default();
    let Some(root) = parse_value(raw)? else {
        return Ok(scan);
    };
    for group in session_start_groups(&root)? {
        let handlers = group.get("hooks").and_then(Value::as_array);
        for command in handlers.into_iter().flatten().filter_map(handler_command) {
            match hook_owner(command, bin_path) {
                HookOwner::Rex => scan.rex += 1,
                HookOwner::RexMcp => {
                    scan.ours += 1;
                    scan.ours_replaces_rex |= command.contains(REPLACES_REX_FLAG);
                }
                HookOwner::OtherRex => {
                    scan.others.push(command.to_owned());
                    continue;
                }
                HookOwner::Other => continue,
            }
            scan.naming.get_or_insert(command_naming(command));
        }
    }
    Ok(scan)
}

/// Rewrites the SessionStart hooks so rex-mcp's `handler` is the only Rex hook, or, with no
/// handler, removes rex-mcp's. Rex's hook is replaced in place, keeping its other fields.
/// Returns `None` when there is nothing to edit.
fn edit_hooks(raw: &str, handler: Option<Value>, bin_path: &str) -> Result<Option<String>> {
    let root = CstRootNode::parse(raw, &JSON_OPTIONS)?;
    let Some(object) = (match handler {
        Some(_) => Some(
            root.object_value_or_create()
                .context("expected a JSON object")?,
        ),
        None => root.object_value(),
    }) else {
        return Ok(None);
    };
    let hooks = match property(&object, "hooks") {
        Some(prop) => prop
            .value()
            .and_then(|v| v.as_object())
            .context("expected an object at `hooks`")?,
        None if handler.is_some() => object
            .append("hooks", cst_input(&json!({})))
            .value()
            .and_then(|v| v.as_object())
            .context("expected an object at `hooks`")?,
        None => return Ok(None),
    };
    let groups = match property(&hooks, "SessionStart") {
        Some(prop) => prop
            .value()
            .and_then(|v| v.as_array())
            .context("expected an array at `hooks.SessionStart`")?,
        None if handler.is_some() => hooks
            .append("SessionStart", cst_input(&json!([])))
            .value()
            .and_then(|v| v.as_array())
            .context("expected an array at `hooks.SessionStart`")?,
        None => return Ok(None),
    };

    let command = handler
        .as_ref()
        .and_then(handler_command)
        .map(str::to_owned);
    let mut placed = false;
    let mut edited = false;
    for group in groups.elements() {
        let Some(handlers) = group
            .as_object()
            .and_then(|g| property(&g, "hooks"))
            .and_then(|p| p.value())
            .and_then(|v| v.as_array())
        else {
            continue;
        };
        let mut removed_here = false;
        for node in handlers.elements() {
            let Some(entry) = node.as_object() else {
                continue;
            };
            let Some(current) = command_of(&entry) else {
                continue;
            };
            let owner = hook_owner(&current, bin_path);
            let replace = match (&command, owner) {
                (Some(_), HookOwner::Rex | HookOwner::RexMcp) => !placed,
                (None, HookOwner::RexMcp) => false,
                _ => continue,
            };
            if replace {
                placed = true;
                if current != *command.as_ref().expect("replacing needs a command") {
                    set_string(&entry, "command", command.as_deref().unwrap_or_default());
                    edited = true;
                }
            } else {
                node.remove();
                removed_here = true;
                edited = true;
            }
        }
        if removed_here && handlers.elements().is_empty() {
            group.remove();
        }
    }
    if let Some(handler) = handler.filter(|_| !placed) {
        groups.append(cst_input(&json!({ "hooks": [handler] })));
        edited = true;
    } else if edited && groups.elements().is_empty() {
        // Removing rex-mcp's hook emptied what held it.
        if let Some(prop) = property(&hooks, "SessionStart") {
            prop.remove();
        }
        if hooks.properties().is_empty()
            && let Some(prop) = property(&object, "hooks")
        {
            prop.remove();
        }
    }
    if !edited {
        return Ok(None);
    }
    let mut text = root.to_string();
    if !text.ends_with('\n') {
        text.push('\n');
    }
    Ok(Some(text))
}

fn command_of(entry: &CstObject) -> Option<String> {
    property(entry, "command")?
        .value()?
        .to_serde_value()?
        .as_str()
        .map(str::to_owned)
}

fn set_string(object: &CstObject, key: &str, value: &str) {
    if let Some(prop) = property(object, key) {
        prop.set_value(value.to_owned().into());
    }
}

/// Marks a rex-mcp hook that took the place of Rex's, so turning the preference off gives
/// Rex's back. The hook command accepts and ignores it.
const REPLACES_REX_FLAG: &str = " --replaces-rex";

/// The command for rex-mcp's hook. Like Rex's, it runs through `sh` and never fails, so a
/// missing binary costs the agent nothing.
pub(crate) fn hook_command(
    agent: &str,
    bin_path: &str,
    naming: bool,
    replaces_rex: bool,
) -> String {
    let inner = format!(
        "{} hook session-start --agent {agent} --feature-session-naming={naming}{} 2>/dev/null || true",
        sh_word(bin_path),
        if replaces_rex { REPLACES_REX_FLAG } else { "" },
    );
    format!("/bin/sh -c '{}'", inner.replace('\'', r"'\''"))
}

fn hook_handler(agent: &str, bin_path: &str, naming: bool, replaces_rex: bool) -> Value {
    let mut handler = json!({
        "type": "command",
        "command": hook_command(agent, bin_path, naming, replaces_rex),
        "timeout": 5,
    });
    if agent == "codex" {
        handler["statusMessage"] = json!("Loading Rex terminal context");
    }
    handler
}

/// Quotes a word for `sh` only when it needs it.
fn sh_word(word: &str) -> String {
    if !word.is_empty()
        && word
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._-+:@%,=".contains(c))
    {
        word.to_owned()
    } else {
        let mut quoted = String::from('"');
        for c in word.chars() {
            if matches!(c, '\\' | '"' | '$' | '`') {
                quoted.push('\\');
            }
            quoted.push(c);
        }
        quoted.push('"');
        quoted
    }
}

/// What rex-mcp's SessionStart hook tells an agent.
/// `rex_hooks` lists the settings files from which Rex's own hook also runs this session.
pub fn session_start_context(
    ambient: &AmbientContext,
    naming: bool,
    rex_hooks: &[String],
) -> String {
    let mut out = String::new();
    // Agents add each hook's text in turn, so Rex's may come after this and point at the CLI.
    let also_rex = (!rex_hooks.is_empty()).then(|| {
        format!(
            "\nRex's own SessionStart hook also runs here, from {}, and describes the `rex` CLI. \
             The rex MCP server still comes first for Rex work. Leave those files alone unless \
             the user asks: `rex-mcp setup --prefer-mcp` takes back a user-wide hook, and \
             `rex skill remove --project`, run in a repository, takes out what \
             `rex skill setup --project` added there.\n",
            rex_hooks.join(" and ")
        )
    });
    if ambient.block_id.is_none() && ambient.session_id.is_none() {
        out.push_str(
            "You're not in a Rex terminal. For Rex work, use the rex MCP server and start with \
             rex_search({}). Its tools use Rex's words: a tab is a window and a pane is a block. \
             There is no current pane: for new work, create a named session \
             with rex_sessions_create and tell the user its name. Use the `rex` CLI only for \
             what the MCP server can't do.\n",
        );
        out.extend(also_rex);
        return out;
    }
    out.push_str(
        "You're in a Rex terminal. Use the rex MCP server for Rex work: sessions, tabs, panes, \
         running commands, reading output, other Rex hosts and other agents. Its tools use Rex's \
         words: a tab is a window and a pane is a block. Use the `rex` CLI only for what the \
         MCP server can't do.\n\n",
    );
    if let Some(session) = &ambient.session_id {
        out.push_str(&format!("REX_SESSION={session}\n"));
    }
    if let Some(block) = &ambient.block_id {
        out.push_str(&format!("REX_BLOCK={block}\n"));
    }
    out.push('\n');
    if ambient.block_id.is_some() {
        out.push_str(
            "These IDs come from the environment and haven't been checked. Start with \
             rex_search({}): its `here` is the pane the MCP server sees, and it lists the tools \
             you may use. If a target can't be found, pass explicit session and pane IDs. The \
             rex skill covers the details.\n",
        );
    } else {
        out.push_str(
            "Rex didn't say which pane you're in, so pass explicit pane IDs to the rex MCP \
             server. Start with rex_search({}). The rex skill covers the details.\n",
        );
    }
    if naming {
        out.push_str(
            "\nName the session as part of handling the first request that identifies the \
             work: call rex_sessions_setLabel on your session without waiting to be asked. Use \
             two to four lowercase words joined by hyphens, such as fix-login-redirect. Keep \
             the existing label if it already describes the work.\n",
        );
    }
    out.extend(also_rex);
    out
}

/// The settings files from which Rex's own SessionStart hook runs for `agent` alongside
/// rex-mcp's: the user's, and a project's at `cwd` or above it.
pub fn rex_hooks_also_running(agent: &str, cwd: &Path, env: &InstallEnv) -> Vec<String> {
    let (user, project): (PathBuf, &[&str]) = match agent {
        "claude" => (
            env.claude_config_dir().join("settings.json"),
            &[".claude/settings.json", ".claude/settings.local.json"],
        ),
        "codex" => (env.codex_dir.join("hooks.json"), &[".codex/hooks.json"]),
        _ => return Vec::new(),
    };
    let mut files = vec![user];
    for dir in cwd.ancestors().take_while(|dir| *dir != env.home) {
        files.extend(project.iter().map(|file| dir.join(file)));
    }
    let mut seen = HashSet::new();
    files
        .into_iter()
        .filter(|file| seen.insert(real_path(file)))
        .filter(|file| {
            std::fs::read_to_string(file)
                .ok()
                .and_then(|raw| scan_hooks(&raw, "rex-mcp").ok())
                .is_some_and(|scan| scan.rex > 0)
        })
        .map(|file| display_path(&file, &env.home))
        .collect()
}

/// Which Rex integration each agent has, for `doctor`.
pub fn status(env: &InstallEnv, bin_path: &str) -> Value {
    let mut agents = serde_json::Map::new();
    for target in [
        InstallTarget::Claude,
        InstallTarget::Codex,
        InstallTarget::Opencode,
        InstallTarget::Pi,
    ] {
        let Some(integration) = integration(target, env) else {
            continue;
        };
        let skill = match read_config(&integration.skill).map(|raw| SkillOwner::of(raw.as_deref()))
        {
            Ok(SkillOwner::None) => "none",
            Ok(SkillOwner::Rex) => "rex",
            Ok(SkillOwner::RexMcp { .. }) => "rex-mcp",
            Ok(SkillOwner::Other) => "other",
            Err(_) => "unreadable",
        };
        let hook = integration
            .hooks
            .as_deref()
            .map(|path| hook_status(path, bin_path));
        agents.insert(
            integration.agent.to_owned(),
            json!({ "hook": hook, "skill": skill }),
        );
    }
    Value::Object(agents)
}

fn hook_status(path: &Path, bin_path: &str) -> &'static str {
    let Ok(raw) = read_config(path) else {
        return "unreadable";
    };
    let Ok(scan) = scan_hooks(raw.as_deref().unwrap_or(""), bin_path) else {
        return "unreadable";
    };
    match (scan.rex > 0, scan.ours > 0) {
        (false, false) if !scan.others.is_empty() => "other",
        (false, false) => "none",
        (true, false) => "rex",
        (false, true) => "rex-mcp",
        // Rex's setup ran again after rex-mcp's; `rex-mcp setup` takes it back.
        (true, true) => "both",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::install::{apply_plans, plan_installs};
    use std::fs;

    const BIN: &str = "/usr/local/bin/rex-mcp";

    const REX_CLAUDE: &str = r#"{
  "env": { "A": "1" },
  "hooks": {
    "SessionStart": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "/bin/sh -c 'rex __internal session-start --agent claude 2>/dev/null || true'",
            "timeout": 5
          }
        ]
      },
      {
        "hooks": [
          { "type": "command", "command": "direnv export bash", "timeout": 300 }
        ]
      }
    ]
  }
}
"#;

    fn commands(raw: &str) -> Vec<String> {
        let root = parse_value(raw).unwrap().unwrap();
        session_start_groups(&root)
            .unwrap()
            .iter()
            .flat_map(|g| g["hooks"].as_array().unwrap().clone())
            .map(|h| h["command"].as_str().unwrap().to_owned())
            .collect()
    }

    #[test]
    fn replaces_rex_hook_in_place_and_keeps_its_naming_choice() {
        let ours = hook_handler("claude", BIN, true, false);
        let edited = edit_hooks(REX_CLAUDE, Some(ours), BIN).unwrap().unwrap();
        let cmds = commands(&edited);
        assert_eq!(cmds.len(), 2);
        assert_eq!(cmds[0], hook_command("claude", BIN, true, false));
        assert_eq!(cmds[1], "direnv export bash");
        assert!(edited.contains(r#""env": { "A": "1" }"#));
        // Running it again changes nothing.
        let again =
            edit_hooks(&edited, Some(hook_handler("claude", BIN, true, false)), BIN).unwrap();
        assert_eq!(again, None);
        // Rex's command named sessions, since it didn't turn naming off.
        assert_eq!(scan_hooks(REX_CLAUDE, BIN).unwrap().naming, Some(true));
    }

    #[test]
    fn displaces_a_rex_hook_added_back_beside_ours_and_refreshes_the_path() {
        let with_ours = edit_hooks(
            REX_CLAUDE,
            Some(hook_handler("claude", BIN, false, false)),
            BIN,
        )
        .unwrap()
        .unwrap();
        // `rex skill setup` runs again and appends its hook.
        let readded = with_ours.replace(
            r#""SessionStart": ["#,
            r#""SessionStart": [{ "hooks": [{ "type": "command", "command": "/bin/sh -c 'rex __internal session-start --agent claude --feature-session-naming=false 2>/dev/null || true'" }] },"#,
        );
        let scan = scan_hooks(&readded, BIN).unwrap();
        assert_eq!((scan.rex, scan.ours), (1, 1));
        let moved = "/opt/bin/rex-mcp";
        let fixed = edit_hooks(
            &readded,
            Some(hook_handler("claude", moved, false, false)),
            moved,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            commands(&fixed),
            [
                hook_command("claude", moved, false, false),
                "direnv export bash".to_owned()
            ]
        );
    }

    #[test]
    fn removing_takes_only_our_hook_and_its_empty_group() {
        let with_ours = edit_hooks(
            REX_CLAUDE,
            Some(hook_handler("claude", BIN, false, false)),
            BIN,
        )
        .unwrap()
        .unwrap();
        let removed = edit_hooks(&with_ours, None, BIN).unwrap().unwrap();
        assert_eq!(commands(&removed), ["direnv export bash"]);
        // Rex's own hook is never removed.
        assert_eq!(edit_hooks(REX_CLAUDE, None, BIN).unwrap(), None);
        assert_eq!(edit_hooks("", None, BIN).unwrap(), None);
    }

    #[test]
    fn adds_a_hook_to_a_new_settings_file() {
        let added = edit_hooks("", Some(hook_handler("codex", BIN, false, false)), BIN)
            .unwrap()
            .unwrap();
        let root: Value = serde_json::from_str(&added).unwrap();
        let handler = &root["hooks"]["SessionStart"][0]["hooks"][0];
        assert_eq!(handler["command"], hook_command("codex", BIN, false, false));
        assert_eq!(handler["statusMessage"], "Loading Rex terminal context");
    }

    #[test]
    fn classifies_hooks_and_notes_other_rex_hooks() {
        let wrapper = r#""$HOME/.local/bin/rex-agent-context" --agent claude"#;
        assert!(matches!(hook_owner(wrapper, BIN), HookOwner::OtherRex));
        assert!(matches!(
            hook_owner("direnv export bash; prexec", BIN),
            HookOwner::Other
        ));
        let custom = "/opt/custom/agent-bridge";
        assert!(matches!(
            hook_owner(&hook_command("claude", custom, false, false), custom),
            HookOwner::RexMcp
        ));
    }

    /// Found in review: any hook mentioning `rex __internal session-start` was taken for Rex's
    /// and replaced whole, with whatever else it did.
    #[test]
    fn only_a_hook_shaped_like_rexs_or_ours_is_theirs() {
        let rex = |command: &str| matches!(hook_owner(command, BIN), HookOwner::Rex);
        let ours = |command: &str| matches!(hook_owner(command, BIN), HookOwner::RexMcp);
        let user = |command: &str| matches!(hook_owner(command, BIN), HookOwner::OtherRex);
        // What Rex writes, and the same command without the wrapper or from a full path.
        for agent in ["claude", "codex"] {
            assert!(rex(&format!(
                "/bin/sh -c 'rex __internal session-start --agent {agent} 2>/dev/null || true'"
            )));
            assert!(rex(&format!(
                "/bin/sh -c 'rex __internal session-start --agent {agent} --feature-session-naming=false 2>/dev/null || true'"
            )));
        }
        assert!(rex("rex __internal session-start --agent claude"));
        assert!(rex(
            "/usr/local/bin/rex __internal session-start --agent claude"
        ));
        // Ours, here or from where rex-mcp used to be.
        assert!(ours(&hook_command("claude", BIN, true, true)));
        assert!(ours(&hook_command(
            "claude",
            "/Users/a b/it's/rex-mcp",
            false,
            false
        )));
        assert!(ours(&hook_command(
            "codex",
            "/opt/old/bridge",
            false,
            false
        )));
        // A hook of the user's that runs either one and does more is theirs.
        for command in [
            "/bin/sh -c 'my-setup && rex __internal session-start --agent claude'",
            "/bin/sh -c 'rex __internal session-start --agent claude; notify-send hi'",
            "rex __internal session-start --agent claude | tee -a ~/hook.log",
            "/bin/sh -c 'rex __internal session-start --agent $(whoami) 2>/dev/null || true'",
            "/bin/sh -c 'rex __internal session-start --agent claude extra 2>/dev/null || true'",
            "/bin/sh -c 'rex-mcp hook session-start --agent claude && echo done'",
            "rex-wrapper __internal session-start --agent claude",
            r#"/bin/sh -c 'test -n "$REX_BLOCK$REX_SESSION" || echo "Not in a Rex terminal. Load the rex skill."'"#,
        ] {
            assert!(user(command), "{command}");
        }
    }

    /// Rex's uninstaller takes any hook that runs its command, so a hook of the user's that
    /// does is pointed out, and Rex's own exact hook is not.
    #[test]
    fn finds_user_hooks_that_rexs_uninstaller_would_take() {
        let dir = tempfile::tempdir().unwrap();
        let env = InstallEnv::for_home(dir.path());
        let settings = dir.path().join(".claude/settings.json");
        let targets = [InstallTarget::Claude, InstallTarget::Codex];
        write(&settings, REX_CLAUDE);
        assert!(user_hooks_rex_would_take(&targets, BIN, &env).is_empty());
        write(
            &settings,
            &REX_CLAUDE.replace(
                "/bin/sh -c 'rex __internal",
                "/bin/sh -c 'my-setup && rex __internal",
            ),
        );
        assert_eq!(
            user_hooks_rex_would_take(&targets, BIN, &env),
            [("claude", settings)]
        );
    }

    #[test]
    fn hook_command_quotes_unusual_paths() {
        let cmd = hook_command("claude", "/Users/a b/it's/rex-mcp", false, false);
        assert_eq!(
            cmd,
            r#"/bin/sh -c '"/Users/a b/it'\''s/rex-mcp" hook session-start --agent claude --feature-session-naming=false 2>/dev/null || true'"#
        );
        assert_eq!(sh_word(r#"a"$`\b"#), r#""a\"\$\`\\b""#);
    }

    #[test]
    fn skill_ownership_comes_from_frontmatter() {
        assert_eq!(SkillOwner::of(None), SkillOwner::None);
        assert_eq!(
            SkillOwner::of(Some(SKILL)),
            SkillOwner::RexMcp {
                replaces_rex: false
            }
        );
        assert_eq!(
            SkillOwner::of(Some(&skill_text(true))),
            SkillOwner::RexMcp { replaces_rex: true }
        );
        let stub = "---\nname: rex\nmetadata:\n  rex-stub: \"2\"\n---\nRun rex.\n";
        assert_eq!(SkillOwner::of(Some(stub)), SkillOwner::Rex);
        let mine = "---\nname: rex\n---\nMention rex-stub: here.\n";
        assert_eq!(SkillOwner::of(Some(mine)), SkillOwner::Other);
    }

    fn write(path: &Path, text: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    #[test]
    fn toggling_round_trips_through_apply() {
        let dir = tempfile::tempdir().unwrap();
        let env = InstallEnv::for_home(dir.path());
        let settings = dir.path().join(".claude/settings.json");
        let claude_skill = dir.path().join(".claude/skills/rex/SKILL.md");
        let shared_skill = dir.path().join(".agents/skills/rex/SKILL.md");
        let stub = "---\nname: rex\nmetadata:\n  rex-stub: \"2\"\n---\nRun rex.\n";
        write(&settings, REX_CLAUDE);
        write(&claude_skill, stub);
        write(&shared_skill, stub);
        let targets = [
            InstallTarget::Claude,
            InstallTarget::Codex,
            InstallTarget::Opencode,
            InstallTarget::Pi,
        ];

        // Keep changes nothing while Rex's integration is the current choice.
        let keep = plan(&targets, Preference::Keep, None, BIN, &env, &[]);
        assert!(keep.plans.is_empty());

        let on = plan(&targets, Preference::On, None, BIN, &env, &[]);
        // Claude's hook and skill, Codex's new hook, and the shared skill once.
        assert_eq!(on.plans.len(), 4);
        apply_plans(&on.plans).unwrap();
        // Each records that it took the place of Rex's.
        assert_eq!(fs::read_to_string(&claude_skill).unwrap(), skill_text(true));
        assert_eq!(fs::read_to_string(&shared_skill).unwrap(), skill_text(true));
        assert!(
            scan_hooks(&fs::read_to_string(&settings).unwrap(), BIN)
                .unwrap()
                .ours_replaces_rex
        );
        assert_eq!(status(&env, BIN)["claude"]["hook"], "rex-mcp");

        // Applying again, or keeping the choice, is up to date.
        for preference in [Preference::On, Preference::Keep] {
            let again = plan(&targets, preference, None, BIN, &env, &[]);
            assert!(again.plans.iter().all(|p| p.change == Change::Unchanged));
        }

        let off = plan(&targets, Preference::Off, None, BIN, &env, &[]);
        assert!(off.plans.iter().all(|p| p.change == Change::Remove));
        assert_eq!(off.restore, ["claude", "codex", "opencode", "pi"]);
        // Rex's Claude hook named sessions, and ours carried that on; Codex's never did.
        assert_eq!(off.naming, ["claude"]);
        apply_plans(&off.plans).unwrap();
        assert!(!claude_skill.exists() && !claude_skill.parent().unwrap().exists());
        assert!(!shared_skill.exists());
        assert_eq!(
            commands(&fs::read_to_string(&settings).unwrap()),
            ["direnv export bash"]
        );
        assert_eq!(status(&env, BIN)["codex"]["hook"], "none");
    }

    #[test]
    fn the_flag_then_the_recorded_choice_then_on() {
        use Preference::*;
        for (flag, recorded, want) in [
            (None, None, On),
            (None, Some(true), On),
            (None, Some(false), Keep),
            (Some(true), Some(false), On),
            (Some(false), None, Off),
            (Some(false), Some(true), Off),
        ] {
            assert_eq!(
                Preference::resolve(flag, recorded),
                want,
                "{flag:?} {recorded:?}"
            );
        }
    }

    #[test]
    fn the_choice_is_recorded_beside_other_settings() {
        let dir = tempfile::tempdir().unwrap();
        let env = InstallEnv::for_home(dir.path());
        assert_eq!(recorded_choice(&env), None);
        write(&choice_path(&env), "{ \"other\": 1 }");
        record_choice(&env, false).unwrap();
        assert_eq!(recorded_choice(&env), Some(false));
        record_choice(&env, true).unwrap();
        assert_eq!(recorded_choice(&env), Some(true));
        let saved: Value =
            serde_json::from_str(&fs::read_to_string(choice_path(&env)).unwrap()).unwrap();
        assert_eq!(saved, json!({ "other": 1, "preferMcp": true }));
        // A file it can't read counts as no choice, and recording replaces it.
        write(&choice_path(&env), "not json");
        assert_eq!(recorded_choice(&env), None);
        record_choice(&env, false).unwrap();
        assert_eq!(recorded_choice(&env), Some(false));
    }

    /// `--session-naming` changes what rex-mcp's hook asks, and refreshing keeps it; Codex
    /// approves a hook by its exact text, so an unchanged choice leaves the bytes alone.
    #[test]
    fn a_shared_skill_stays_while_another_agent_still_uses_rex_mcp() {
        // Found in review: turning the preference off for Codex alone took out the skill
        // OpenCode shares with it, though OpenCode still used rex-mcp.
        let dir = tempfile::tempdir().unwrap();
        let env = InstallEnv::for_home(dir.path());
        let both = [InstallTarget::Codex, InstallTarget::Opencode];
        apply_plans(&plan(&both, Preference::On, None, BIN, &env, &[]).plans).unwrap();
        let shared_skill = dir.path().join(".agents/skills/rex/SKILL.md");
        let opencode = InstallOptions {
            target: InstallTarget::Opencode,
            mode: InstallMode::Auto,
            preset: "full".into(),
            bin_path: BIN.into(),
            env: env.clone(),
        };
        apply_plans(&plan_installs(&opencode).unwrap()).unwrap();

        let off = plan(
            &[InstallTarget::Codex],
            Preference::Off,
            None,
            BIN,
            &env,
            &[],
        );
        assert!(off.plans.iter().all(|p| p.kind == PlanKind::Hook));
        assert!(
            off.notes
                .iter()
                .any(|note| note.contains("stays: OpenCode still uses rex-mcp and reads it")),
            "{:?}",
            off.notes
        );
        apply_plans(&off.plans).unwrap();
        assert!(shared_skill.exists());

        // Once OpenCode is without rex-mcp, the skill goes with Codex's.
        apply_plans(&plan_removals(&opencode).unwrap()).unwrap();
        let off = plan(
            &[InstallTarget::Codex],
            Preference::Off,
            None,
            BIN,
            &env,
            &[],
        );
        assert!(off.notes.is_empty());
        apply_plans(&off.plans).unwrap();
        assert!(!shared_skill.exists());
    }

    #[test]
    fn giving_rex_back_keeps_each_agents_session_naming() {
        // Found in review: one agent's naming choice was applied to every agent restored.
        let dir = tempfile::tempdir().unwrap();
        let env = InstallEnv::for_home(dir.path());
        write(&dir.path().join(".claude/settings.json"), REX_CLAUDE);
        write(
            &dir.path().join(".codex/hooks.json"),
            &REX_CLAUDE.replace(
                "--agent claude",
                "--agent codex --feature-session-naming=false",
            ),
        );
        let targets = [InstallTarget::Claude, InstallTarget::Codex];
        apply_plans(&plan(&targets, Preference::On, None, BIN, &env, &[]).plans).unwrap();
        let off = plan(&targets, Preference::Off, None, BIN, &env, &[]);
        let commands: Vec<String> = off
            .restore_commands()
            .iter()
            .map(|args| args.join(" "))
            .collect();
        assert_eq!(
            commands,
            [
                "skill setup --agent codex",
                "skill setup --agent claude --session-naming"
            ]
        );
    }

    #[test]
    fn session_naming_is_set_once_and_kept() {
        let dir = tempfile::tempdir().unwrap();
        let env = InstallEnv::for_home(dir.path());
        let hooks = dir.path().join(".codex/hooks.json");
        write(
            &hooks,
            &REX_CLAUDE.replace(
                "--agent claude",
                "--agent codex --feature-session-naming=false",
            ),
        );
        fs::set_permissions(&hooks, std::os::unix::fs::PermissionsExt::from_mode(0o644)).unwrap();
        let codex = [InstallTarget::Codex];
        apply_plans(&plan(&codex, Preference::On, None, BIN, &env, &[]).plans).unwrap();
        assert!(
            fs::read_to_string(&hooks)
                .unwrap()
                .contains("--feature-session-naming=false")
        );

        apply_plans(&plan(&codex, Preference::Keep, Some(true), BIN, &env, &[]).plans).unwrap();
        let named = fs::read_to_string(&hooks).unwrap();
        assert!(named.contains("--feature-session-naming=true --replaces-rex"));
        // Hooks and skills hold nothing secret, so they keep the usual modes.
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&hooks), 0o644);
        assert_eq!(mode(&dir.path().join(".agents/skills/rex/SKILL.md")), 0o644);
        let again = plan(&codex, Preference::Keep, None, BIN, &env, &[]);
        assert!(again.plans.iter().all(|p| p.change == Change::Unchanged));
        apply_plans(&again.plans).unwrap();
        assert_eq!(fs::read_to_string(&hooks).unwrap(), named);
    }

    /// A skill directory linked to the shared one is one skill, planned once.
    #[cfg(unix)]
    #[test]
    fn a_linked_skill_is_planned_once() {
        let dir = tempfile::tempdir().unwrap();
        let env = InstallEnv::for_home(dir.path());
        let shared = dir.path().join(".agents/skills/rex");
        write(
            &shared.join("SKILL.md"),
            "---\nname: rex\nmetadata:\n  rex-stub: \"2\"\n---\n",
        );
        fs::create_dir_all(dir.path().join(".claude/skills")).unwrap();
        std::os::unix::fs::symlink(&shared, dir.path().join(".claude/skills/rex")).unwrap();
        let on = plan(
            &[InstallTarget::Claude, InstallTarget::Codex],
            Preference::On,
            None,
            BIN,
            &env,
            &[],
        );
        let skills = on
            .plans
            .iter()
            .filter(|p| p.kind == PlanKind::Skill)
            .count();
        assert_eq!(
            skills,
            1,
            "{:?}",
            on.plans.iter().map(|p| &p.path).collect::<Vec<_>>()
        );
        apply_plans(&on.plans).unwrap();
        assert!(
            fs::read_to_string(shared.join("SKILL.md"))
                .unwrap()
                .contains(REPLACES_REX_MARKER)
        );

        let off = plan(
            &[InstallTarget::Claude, InstallTarget::Codex],
            Preference::Off,
            None,
            BIN,
            &env,
            &[],
        );
        assert_eq!(off.restore, ["claude", "codex"]);
        apply_plans(&off.plans).unwrap();
        assert!(!shared.exists(), "the real directory goes with the skill");
    }

    /// Without Rex's integration, turning the preference on and off again leaves every file
    /// as it was, and Rex's is not installed.
    #[test]
    fn toggling_without_rex_integration_restores_the_start() {
        let dir = tempfile::tempdir().unwrap();
        let env = InstallEnv::for_home(dir.path());
        let settings = dir.path().join(".claude/settings.json");
        let skill = dir.path().join(".claude/skills/rex/SKILL.md");
        let shared_skill = dir.path().join(".agents/skills/rex/SKILL.md");
        let start = r#"{
  "hooks": {
    "SessionStart": [
      { "hooks": [{ "type": "command", "command": "\"$HOME/.local/bin/rex-agent-context\" --agent claude" }] }
    ]
  }
}
"#;
        let own = "---\nname: rex\n---\nMy own.\n";
        write(&settings, start);
        write(&skill, own);
        let targets = [InstallTarget::Claude, InstallTarget::Codex];

        let on = plan(&targets, Preference::On, None, BIN, &env, &[]);
        // The other Rex hook and the user's skill are reported, not replaced.
        assert_eq!(on.notes.len(), 2);
        apply_plans(&on.plans).unwrap();
        assert!(
            !scan_hooks(&fs::read_to_string(&settings).unwrap(), BIN)
                .unwrap()
                .ours_replaces_rex
        );

        let off = plan(&targets, Preference::Off, None, BIN, &env, &[]);
        assert!(off.restore.is_empty() && off.restore_commands().is_empty());
        apply_plans(&off.plans).unwrap();
        assert_eq!(fs::read_to_string(&settings).unwrap(), start);
        assert_eq!(fs::read_to_string(&skill).unwrap(), own);
        assert!(!shared_skill.exists());
        // Codex had no hooks file, and keeps the empty one rex-mcp made.
        assert_eq!(
            fs::read_to_string(dir.path().join(".codex/hooks.json")).unwrap(),
            "{}\n"
        );
    }

    /// `rex skill remove` can find Rex's skill or hook where setup doesn't look, such as an
    /// older copy. rex-mcp's then record that they took its place, so turning the preference
    /// off gives Rex's back.
    #[test]
    fn what_rex_finds_elsewhere_is_given_back() {
        let dir = tempfile::tempdir().unwrap();
        let env = InstallEnv::for_home(dir.path());
        let targets = [
            InstallTarget::Claude,
            InstallTarget::Codex,
            InstallTarget::Opencode,
        ];
        let found = ["claude".to_owned(), "opencode".to_owned()];
        let on = plan(&targets, Preference::On, None, BIN, &env, &found);
        assert!(on.plans.iter().all(|p| p.change == Change::Add));
        apply_plans(&on.plans).unwrap();
        let replaces = |file: &str| {
            scan_hooks(&fs::read_to_string(dir.path().join(file)).unwrap(), BIN)
                .unwrap()
                .ours_replaces_rex
        };
        assert!(replaces(".claude/settings.json"));
        assert!(!replaces(".codex/hooks.json"));
        let skill = |file: &str| fs::read_to_string(dir.path().join(file)).unwrap();
        assert_eq!(skill(".claude/skills/rex/SKILL.md"), skill_text(true));
        // OpenCode reads the skill Codex does.
        assert_eq!(skill(".agents/skills/rex/SKILL.md"), skill_text(true));

        let off = plan(&targets, Preference::Off, None, BIN, &env, &[]);
        assert_eq!(off.restore, ["claude", "codex", "opencode"]);
    }

    #[test]
    fn keeping_the_choice_refreshes_only_what_is_there() {
        let dir = tempfile::tempdir().unwrap();
        let env = InstallEnv::for_home(dir.path());
        let shared_skill = dir.path().join(".agents/skills/rex/SKILL.md");
        write(
            &shared_skill,
            "---\nname: rex\nmetadata:\n  rex-mcp-skill: \"0\"\n---\nOld.\n",
        );
        let keep = plan(
            &[InstallTarget::Codex],
            Preference::Keep,
            None,
            BIN,
            &env,
            &[],
        );
        // The old skill is refreshed, and no Codex hook is added for it.
        assert_eq!(keep.plans.len(), 1);
        assert_eq!(keep.plans[0].kind, PlanKind::Skill);
        assert_eq!(keep.plans[0].change, Change::Update);
        assert_eq!(keep.plans[0].updated_content, SKILL);
    }

    #[test]
    fn leaves_a_skill_it_did_not_install() {
        let dir = tempfile::tempdir().unwrap();
        let env = InstallEnv::for_home(dir.path());
        let skill = dir.path().join(".claude/skills/rex/SKILL.md");
        write(&skill, "---\nname: rex\n---\nMy own.\n");
        let on = plan(
            &[InstallTarget::Claude],
            Preference::On,
            None,
            BIN,
            &env,
            &[],
        );
        assert!(on.plans.iter().all(|p| p.kind == PlanKind::Hook));
        assert_eq!(on.notes.len(), 1);
        apply_plans(&on.plans).unwrap();
        let off = plan(
            &[InstallTarget::Claude],
            Preference::Off,
            None,
            BIN,
            &env,
            &[],
        );
        assert!(off.plans.iter().all(|p| p.kind == PlanKind::Hook));
        apply_plans(&off.plans).unwrap();
        assert_eq!(
            fs::read_to_string(&skill).unwrap(),
            "---\nname: rex\n---\nMy own.\n"
        );
    }

    #[test]
    fn context_points_at_the_mcp_server() {
        let inside = AmbientContext {
            session_id: Some("session:1".into()),
            block_id: Some("block:2".into()),
            ..Default::default()
        };
        let text = session_start_context(&inside, true, &[]);
        assert!(text.contains("REX_SESSION=session:1\nREX_BLOCK=block:2\n"));
        assert!(text.contains("rex_search({})") && text.contains("rex_sessions_setLabel"));
        assert!(!text.contains("also runs"));
        assert!(!session_start_context(&inside, false, &[]).contains("rex_sessions_setLabel"));
        let outside = session_start_context(&AmbientContext::default(), true, &[]);
        assert!(outside.contains("not in a Rex terminal") && !outside.contains("setLabel"));
        let rival = ["./.claude/settings.json".to_owned()];
        for ambient in [inside, AmbientContext::default()] {
            let text = session_start_context(&ambient, false, &rival);
            assert!(text.contains("hook also runs here, from ./.claude/settings.json"));
        }
    }

    /// Rex's hook can come back, from `rex skill setup` or a project's settings; rex-mcp's
    /// hook then says the MCP server still comes first.
    #[test]
    fn notices_rex_hooks_that_still_run() {
        let dir = tempfile::tempdir().unwrap();
        let env = InstallEnv::for_home(dir.path());
        let project = dir.path().join("code/app");
        let nested = project.join("src");
        std::fs::create_dir_all(nested.join(".claude")).unwrap();
        std::fs::create_dir_all(project.join(".claude")).unwrap();
        let rex_hook = |agent: &str| {
            json!({ "hooks": { "SessionStart": [{ "hooks": [{ "type": "command",
                "command": format!("/bin/sh -c 'rex __internal session-start --agent {agent} 2>/dev/null || true'") }] }] } })
            .to_string()
        };
        assert!(rex_hooks_also_running("claude", &nested, &env).is_empty());
        std::fs::write(
            project.join(".claude/settings.local.json"),
            rex_hook("claude"),
        )
        .unwrap();
        // Another hook in a nearer project file isn't Rex's.
        std::fs::write(nested.join(".claude/settings.json"), "{\"hooks\":{}}").unwrap();
        assert_eq!(
            rex_hooks_also_running("claude", &nested, &env),
            ["~/code/app/.claude/settings.local.json"]
        );
        std::fs::create_dir_all(&env.codex_dir).unwrap();
        std::fs::write(env.codex_dir.join("hooks.json"), rex_hook("codex")).unwrap();
        assert_eq!(
            rex_hooks_also_running("codex", &nested, &env),
            ["~/.codex/hooks.json"]
        );
        assert!(rex_hooks_also_running("pi", &nested, &env).is_empty());
    }
}
