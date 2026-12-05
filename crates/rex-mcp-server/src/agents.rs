//! Agents: panes whose program reports its status with OSC 7501 (the Program Status Protocol).
//!
//! rex-mcp reads what a program reports (OSC 7501 status, OSC 7577 resume commands) and drives it
//! with the input any terminal takes (a paste, key presses). What differs between programs, such
//! as which keys approve a prompt, lives in data: the profiles in `agent_profiles.json`, which a
//! user's own `agents.json` can extend. A program that reports nothing is still a terminal, with
//! state `none`.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::LazyLock;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rex_client::{InputStep, RexEventMessage, RexEventWait, RexHostClient};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::time::Instant;

use crate::error::{ErrorCode, ToolError};
use crate::tools::{AgentResume, AgentState, AgentStatus, AgentTask};

/// The flavor of terminal blocks; other blocks never report program status.
const TERMINAL_CREATOR: &str = "com.superlogical.terminal";
/// Why the resume command is left out for a grant without rex:files.
const RESUME_WITHHELD: &str = "reading resume commands needs rex:files";
/// Programs that, when they take over the foreground from an agent, mean the agent quit back to
/// its shell.
pub(crate) const SHELLS: &[&str] = &[
    "zsh", "bash", "fish", "sh", "dash", "ksh", "tcsh", "csh", "nu", "pwsh", "xonsh", "elvish",
];

// ---------------------------------------------------------------------------------------------
// Profiles
// ---------------------------------------------------------------------------------------------

/// What rex-mcp knows about one program, keyed by the `app` it reports.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Profile {
    /// Process names that identify the program before it reports an `app`.
    #[serde(default)]
    pub names: Vec<String>,
    /// Named actions, such as approve or interrupt, and the keys that perform them.
    #[serde(default)]
    pub actions: BTreeMap<String, ActionSpec>,
    /// The states that mean it finished a turn. Defaults to done.
    pub finished: Option<Vec<AgentStatus>>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ActionSpec {
    pub keys: Vec<String>,
    /// Refuse the action while the program's message contains this (case-insensitive), as for
    /// a prompt where the same keys would do something else.
    pub not_when_msg: Option<String>,
    /// What to tell the caller when `notWhenMsg` refuses it.
    pub instead: Option<String>,
}

static PROFILES: LazyLock<BTreeMap<String, Profile>> = LazyLock::new(load_profiles);

fn load_profiles() -> BTreeMap<String, Profile> {
    let mut profiles: BTreeMap<String, Profile> =
        serde_json::from_str(include_str!("agent_profiles.json"))
            .expect("the built-in agent profiles parse");
    if let Some(path) = override_path()
        && let Ok(text) = std::fs::read_to_string(&path)
    {
        match serde_json::from_str::<BTreeMap<String, Profile>>(&text) {
            // A user's profile for a program replaces the built-in one.
            Ok(own) => profiles.extend(own),
            Err(e) => eprintln!("rex-mcp: ignoring {}: {e}", path.display()),
        }
    }
    profiles
}

/// `$REX_MCP_AGENT_PROFILES`, or `agents.json` in rex-mcp's config directory.
fn override_path() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("REX_MCP_AGENT_PROFILES") {
        return Some(path.into());
    }
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
    Some(base.join("rex-mcp").join("agents.json"))
}

/// The profile for a program: by the app it reports, or else by its process name.
pub(crate) fn profile_for(app: Option<&str>, process: Option<&str>) -> Option<&'static Profile> {
    let profiles = &*PROFILES;
    if let Some(profile) = app.and_then(|app| profiles.get(app)) {
        return Some(profile);
    }
    let process = process?;
    profiles
        .values()
        .find(|p| p.names.iter().any(|n| n == process))
}

/// The keys for a named action on this agent, or why it can't be done.
pub(crate) fn action_keys(agent: &Agent, action: &str) -> Result<Vec<String>, ToolError> {
    let profile = profile_for(agent.app.as_deref(), agent.process.as_deref());
    let spec = profile.and_then(|p| p.actions.get(action));
    let Some(spec) = spec else {
        // Clearing the input line is the same in every program tried, so it needs no profile.
        if action == "clear" {
            return Ok(vec!["ctrl+u".into()]);
        }
        let known = profile
            .map(|p| p.actions.keys().cloned().collect::<Vec<_>>().join(", "))
            .filter(|k| !k.is_empty())
            .unwrap_or_else(|| "none".into());
        return Err(ToolError::invalid_input(format!(
            "rex_agents_act: no `{action}` action for {}; its actions: {known}. Pass `keys`, or add it to agents.json",
            agent
                .app
                .as_deref()
                .or(agent.process.as_deref())
                .unwrap_or("this program"),
        )));
    };
    if let Some(needle) = &spec.not_when_msg
        && agent
            .msg()
            .is_some_and(|m| m.to_lowercase().contains(&needle.to_lowercase()))
    {
        return Err(ToolError::invalid_input(format!(
            "rex_agents_act: not `{action}`: {}",
            spec.instead
                .as_deref()
                .unwrap_or("its prompt doesn't take that action")
        )));
    }
    Ok(spec.keys.clone())
}

/// The states that mean this agent finished a turn.
/// Whether `paste` reads as a slash command, such as `/new` or `/model opus`: its first word
/// is a slash and a name, not a path like `/home/me/x`.
pub(crate) fn looks_like_slash_command(paste: &str) -> bool {
    let Some(first) = paste.split_whitespace().next() else {
        return false;
    };
    let Some(name) = first.strip_prefix('/') else {
        return false;
    };
    !paste.trim().contains('\n')
        && name.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ':'))
}

pub(crate) fn finished_states(agent: &Agent) -> Vec<AgentStatus> {
    profile_for(agent.app.as_deref(), agent.process.as_deref())
        .and_then(|p| p.finished.clone())
        .unwrap_or_else(|| vec![AgentStatus::Done])
}

fn actions_of(app: Option<&str>, process: Option<&str>) -> Vec<String> {
    let mut actions: Vec<String> = profile_for(app, process)
        .map(|p| p.actions.keys().cloned().collect())
        .unwrap_or_default();
    if !actions.iter().any(|a| a == "clear") {
        actions.push("clear".into());
    }
    actions.sort();
    actions
}

// ---------------------------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------------------------

/// A state as Rex reports it. Per the protocol, a value we don't know reads as `idle`.
pub(crate) fn status_of(state: &str) -> AgentStatus {
    match state {
        "working" => AgentStatus::Working,
        "done" => AgentStatus::Done,
        "blocked" => AgentStatus::Blocked,
        "error" => AgentStatus::Error,
        _ => AgentStatus::Idle,
    }
}

fn record_id(record: &Value) -> &str {
    record.get("id").and_then(Value::as_str).unwrap_or("")
}

/// What changed for one block, from one Rex event.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Change {
    /// The program reported a new root status record.
    Status(Value),
    /// It reported a record for one of its tasks (`Some`), or removed one (`None`).
    Task(String, Option<Value>),
    /// The root record was removed, and why: `clear`, `prompt`, `foreground`, ...
    Cleared(String),
    /// The terminal's program exited.
    Exited(Option<i64>),
    /// The pane closed.
    Closed,
    /// Another process took the foreground.
    Foreground(Option<i64>, Option<String>),
}

/// The session (when the event names one), block and changes an event carries, if it is one
/// agents care about.
pub(crate) fn classify(ev: &RexEventMessage) -> Option<(Option<String>, String, Vec<Change>)> {
    let view = ev.view()?;
    let session = view.session_id.map(str::to_owned);
    let block = view.block_id?.to_owned();
    let changes = match view.name {
        "program_status_changed" => {
            let id = view.fields.get("id").and_then(Value::as_str).unwrap_or("");
            let record = view.fields.get("record")?.clone();
            if id.is_empty() {
                vec![Change::Status(record)]
            } else {
                vec![Change::Task(id.to_owned(), Some(record))]
            }
        }
        "program_status_removed" => {
            let reason = view
                .fields
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            view.fields
                .get("ids")?
                .as_array()?
                .iter()
                .filter_map(Value::as_str)
                .map(|id| {
                    if id.is_empty() {
                        Change::Cleared(reason.clone())
                    } else {
                        Change::Task(id.to_owned(), None)
                    }
                })
                .collect()
        }
        "child_exited" => vec![Change::Exited(
            view.fields.get("exit_code").and_then(Value::as_i64),
        )],
        "block_closed" => vec![Change::Closed],
        "process_changed" => {
            let fg = view.fields.get("foreground");
            vec![Change::Foreground(
                fg.and_then(|f| f.get("pid")).and_then(Value::as_i64),
                fg.and_then(|f| f.get("name"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            )]
        }
        _ => return None,
    };
    Some((session, block, changes))
}

/// An agent as this server tracks it. [`Agent::view`] gives the form tools return.
///
/// What only makes sense in some states lives inside them: why it is blocked, its progress,
/// its message and its exit code can't outlast the state they describe. What is worked out from
/// other fields, such as its named actions, isn't stored.
#[derive(Clone, Debug)]
pub(crate) struct Agent {
    pub session_id: String,
    pub block_id: String,
    pub label: Option<String>,
    pub status: Status,
    /// The state before: `working` then `idle` usually means interrupted.
    pub previous_state: Option<AgentStatus>,
    /// The program's name for itself.
    pub app: Option<String>,
    pub updated_at: Option<String>,
    pub tasks: Vec<AgentTask>,
    /// How to resume its session, or that it was withheld.
    pub resume: Option<Resume>,
    /// The process that last reported its status, to tell when it quits back to a shell.
    pub owner_pid: Option<i64>,
    /// The terminal's foreground process name, which identifies a program before it reports.
    pub process: Option<String>,
    /// Its program has reported a status at some point, which makes the pane an agent rather
    /// than a terminal whose program merely exited.
    pub reported: bool,
}

/// What an agent is doing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Status {
    /// Nothing reported, or the report was withdrawn without the program quitting.
    Silent,
    /// The program's latest report, and the line it gave with it.
    Reported { report: Report, msg: Option<String> },
    /// The program quit.
    Exited { code: Option<i64> },
}

/// A program's report of its state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Report {
    Working {
        progress: Option<u64>,
    },
    /// `kind` is what it waits for: permission, question or auth.
    Blocked {
        kind: Option<String>,
        progress: Option<u64>,
    },
    Done,
    Error,
    Idle,
}

/// How to resume an agent's session.
#[derive(Clone, Debug)]
pub(crate) enum Resume {
    Command(AgentResume),
    /// The grant may not read commands.
    Withheld,
}

impl Status {
    pub fn state(&self) -> AgentStatus {
        match self {
            Status::Silent => AgentStatus::None,
            Status::Exited { .. } => AgentStatus::Exited,
            Status::Reported { report, .. } => match report {
                Report::Working { .. } => AgentStatus::Working,
                Report::Blocked { .. } => AgentStatus::Blocked,
                Report::Done => AgentStatus::Done,
                Report::Error => AgentStatus::Error,
                Report::Idle => AgentStatus::Idle,
            },
        }
    }

    /// A report, from a status record. Per the protocol, a state we don't know reads as idle.
    /// Why it's blocked and its progress are kept only with the states they belong to.
    fn from_record(record: &Value) -> Status {
        let text = |key: &str| record.get(key).and_then(Value::as_str).map(str::to_owned);
        let progress = || record.get("progress").and_then(Value::as_u64);
        let report = match status_of(record.get("state").and_then(Value::as_str).unwrap_or("")) {
            AgentStatus::Working => Report::Working {
                progress: progress(),
            },
            AgentStatus::Blocked => Report::Blocked {
                kind: text("kind"),
                progress: progress(),
            },
            AgentStatus::Done => Report::Done,
            AgentStatus::Error => Report::Error,
            _ => Report::Idle,
        };
        Status::Reported {
            report,
            msg: text("msg"),
        }
    }

    fn msg(&self) -> Option<&str> {
        match self {
            Status::Reported { msg, .. } => msg.as_deref(),
            _ => None,
        }
    }

    fn kind(&self) -> Option<&str> {
        match self {
            Status::Reported {
                report: Report::Blocked { kind, .. },
                ..
            } => kind.as_deref(),
            _ => None,
        }
    }

    fn progress(&self) -> Option<u64> {
        match self {
            Status::Reported {
                report: Report::Working { progress } | Report::Blocked { progress, .. },
                ..
            } => *progress,
            _ => None,
        }
    }
}

impl Agent {
    pub fn state(&self) -> AgentStatus {
        self.status.state()
    }

    pub fn msg(&self) -> Option<&str> {
        self.status.msg()
    }

    pub fn exit_code(&self) -> Option<i64> {
        match self.status {
            Status::Exited { code } => code,
            _ => None,
        }
    }

    /// Named actions for rex_agents_act, from its profile.
    pub fn actions(&self) -> Vec<String> {
        actions_of(self.app.as_deref(), self.process.as_deref())
    }

    /// The agent as tools return it.
    pub fn view(&self) -> AgentState {
        let (resume, resume_withheld) = match &self.resume {
            Some(Resume::Command(command)) => (Some(command.clone()), None),
            Some(Resume::Withheld) => (None, Some(RESUME_WITHHELD.to_owned())),
            None => (None, None),
        };
        AgentState {
            session_id: self.session_id.clone(),
            block_id: self.block_id.clone(),
            label: self.label.clone(),
            state: self.state(),
            previous_state: self.previous_state,
            kind: self.status.kind().map(str::to_owned),
            msg: self.msg().map(str::to_owned),
            app: self.app.clone(),
            progress: self.status.progress(),
            updated_at: self.updated_at.clone(),
            exit_code: self.exit_code(),
            actions: self.actions(),
            tasks: self.tasks.clone(),
            resume,
            resume_withheld,
        }
    }
}

/// The state an agent is in after `change`, keeping what the change doesn't replace.
pub(crate) fn apply(agent: &mut Agent, change: Change) {
    let previous = agent.state();
    match change {
        Change::Status(record) => report(agent, &record),
        Change::Task(id, record) => {
            // Tasks stay sorted by ID, one per ID, so each change is a search, not a re-sort.
            let at = agent.tasks.binary_search_by(|t| t.id.as_str().cmp(&id));
            match (at, record) {
                (Ok(i), Some(record)) => agent.tasks[i] = task_from_record(&id, &record),
                (Ok(i), None) => {
                    agent.tasks.remove(i);
                }
                (Err(i), Some(record)) => agent.tasks.insert(i, task_from_record(&id, &record)),
                (Err(_), None) => {}
            }
        }
        Change::Cleared(reason) => {
            // A new shell prompt, or the terminal's program exiting, means it quit. Leaving the
            // foreground may only mean it opened an editor: a shell taking over is what makes
            // that an exit (see `Change::Foreground`). A program clearing its own record, or a
            // reset, only means it says nothing now.
            if matches!(reason.as_str(), "prompt" | "child_exited") {
                exit(agent, None);
            } else {
                fall_silent(agent);
            }
        }
        Change::Exited(code) => {
            exit(agent, None);
            // The terminal's own exit has the last word on the code, even after a quit.
            agent.status = Status::Exited { code };
        }
        Change::Closed => exit(agent, None),
        Change::Foreground(pid, name) => {
            if left_for_shell(agent.owner_pid, pid, name.as_deref()) {
                exit(agent, None);
            }
            agent.process = name.or(agent.process.take());
        }
    }
    if agent.state() != previous {
        agent.previous_state = Some(previous);
    }
}

/// A shell took the foreground from the process that reported the agent's status: it quit back
/// to the shell it was started from. Any other program taking over (an editor the agent opened)
/// isn't an exit.
fn left_for_shell(owner: Option<i64>, foreground: Option<i64>, name: Option<&str>) -> bool {
    owner.is_some()
        && foreground.is_some()
        && foreground != owner
        && name.is_some_and(|n| SHELLS.contains(&n))
}

/// Its program withdrew its report without quitting. An exit stands: only a new report undoes
/// it (see `report`), as a new program in the same pane.
fn fall_silent(agent: &mut Agent) {
    if !matches!(agent.status, Status::Exited { .. }) {
        agent.status = Status::Silent;
    }
}

/// Its program quit, which ends its tasks. A later exit doesn't replace an earlier one.
fn exit(agent: &mut Agent, code: Option<i64>) {
    if !matches!(agent.status, Status::Exited { .. }) {
        agent.status = Status::Exited { code };
        agent.tasks.clear();
    }
}

fn report(agent: &mut Agent, record: &Value) {
    let text = |key: &str| record.get(key).and_then(Value::as_str).map(str::to_owned);
    if matches!(agent.status, Status::Exited { .. }) {
        start_new_program(agent);
    }
    agent.reported = true;
    agent.status = Status::from_record(record);
    agent.app = text("effective_app")
        .or_else(|| text("app"))
        .or(agent.app.take());
    agent.updated_at = text("updated_at");
    if let Some(pid) = record.pointer("/owner/pid").and_then(Value::as_i64) {
        agent.owner_pid = Some(pid);
    }
}

/// A program reporting after an exit is a new one in the same pane. Of the old one, only what
/// belongs to the pane carries over: which pane it is, what runs in its foreground, and its
/// status for `apply` to record as the previous one. The tasks carry over too: the exit
/// cleared the old program's, so any there now the new one reported before its status.
/// Anything else, a field added later included, starts blank.
fn start_new_program(agent: &mut Agent) {
    let fresh = blank(&agent.session_id, &agent.block_id, agent.label.take());
    *agent = Agent {
        status: std::mem::replace(&mut agent.status, Status::Silent),
        process: agent.process.take(),
        tasks: std::mem::take(&mut agent.tasks),
        ..fresh
    };
}

/// What a watch knows of a pane after reading it again: the snapshot, plus what only the watch
/// saw. A snapshot has no history, so the previous state comes from the watch. The process that
/// reported carries over only while both describe the same program: once either shows an exit,
/// the old owner would make the next shell prompt look like the new program quitting.
pub(crate) fn merge_snapshot(known: &Agent, fresh: Agent) -> Agent {
    let same_program = known.state() != AgentStatus::Exited && fresh.state() != AgentStatus::Exited;
    Agent {
        previous_state: if fresh.state() == known.state() {
            known.previous_state
        } else {
            Some(known.state())
        },
        owner_pid: fresh.owner_pid.or(known.owner_pid.filter(|_| same_program)),
        reported: fresh.reported || known.reported,
        ..fresh
    }
}

fn task_from_record(id: &str, record: &Value) -> AgentTask {
    let text = |key: &str| record.get(key).and_then(Value::as_str).map(str::to_owned);
    AgentTask {
        id: id.to_owned(),
        state: status_of(record.get("state").and_then(Value::as_str).unwrap_or("")),
        title: text("title"),
        msg: text("msg"),
    }
}

pub(crate) fn blank(session_id: &str, block_id: &str, label: Option<String>) -> Agent {
    Agent {
        session_id: session_id.to_owned(),
        block_id: block_id.to_owned(),
        label,
        status: Status::Silent,
        previous_state: None,
        app: None,
        updated_at: None,
        tasks: Vec::new(),
        resume: None,
        owner_pid: None,
        process: None,
        reported: false,
    }
}

/// A block's current status, read from Rex. The same rules as events: a status left behind by
/// a program that quit back to its shell reads as exited.
pub(crate) async fn read_state(
    client: &RexHostClient,
    session_id: &str,
    block_id: &str,
    label: Option<String>,
    timeout: Option<Duration>,
) -> Result<Agent, ToolError> {
    let mut agent = blank(session_id, block_id, label);
    let reply = client
        .call_block_method(session_id, block_id, "program_status", None, timeout)
        .await?;
    // The snapshot goes through the same transitions as events, so both read a pane alike.
    for record in reply
        .get("records")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let change = match record_id(record) {
            "" => Change::Status(record.clone()),
            id => Change::Task(id.to_owned(), Some(record.clone())),
        };
        apply(&mut agent, change);
    }
    // Done, error and idle records outlive the program; and a program that hasn't reported
    // yet is known only by its process name.
    let check = agent.app.is_none()
        || matches!(
            agent.state(),
            AgentStatus::Done | AgentStatus::Error | AgentStatus::Idle
        );
    if check
        && let Ok(process) = client
            .call_block_method(session_id, block_id, "process", None, timeout)
            .await
    {
        // A pane kept open after its program exited records the exit, and no new event will
        // say so.
        let last_exit = process
            .pointer("/last_exit/exit_code")
            .and_then(Value::as_i64);
        let fg = process.get("foreground").filter(|f| !f.is_null());
        let change = match last_exit {
            Some(code) if fg.is_none() => Change::Exited(Some(code)),
            _ => Change::Foreground(
                fg.and_then(|f| f.get("pid")).and_then(Value::as_i64),
                fg.and_then(|f| f.get("name"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            ),
        };
        apply(&mut agent, change);
    }
    // A snapshot has no history: what it was before is for events to tell.
    agent.previous_state = None;
    Ok(agent)
}

/// Adds how to resume the agent's session, or says it was withheld.
pub(crate) async fn add_resume(
    client: &RexHostClient,
    agent: &mut Agent,
    may_read_commands: bool,
    timeout: Option<Duration>,
) {
    let Ok(reply) = client
        .call_block_method(
            &agent.session_id,
            &agent.block_id,
            "program_resume_records",
            None,
            timeout,
        )
        .await
    else {
        return;
    };
    let records = reply
        .get("records")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    // The record Rex would resume, or else this agent's own newest report (records come newest
    // first). A record from some earlier program in the pane isn't this agent's.
    let own = |r: &&Value| {
        agent.owner_pid.is_some()
            && r.pointer("/owner/pid").and_then(Value::as_i64) == agent.owner_pid
    };
    let Some(record) = records
        .iter()
        .find(|r| r.get("chosen").and_then(Value::as_bool) == Some(true))
        .or_else(|| records.iter().find(own))
    else {
        return;
    };
    if !may_read_commands {
        agent.resume = Some(Resume::Withheld);
        return;
    }
    let command = record
        .get("command")
        .and_then(Value::as_array)
        .map(|c| {
            c.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    agent.resume = Some(Resume::Command(AgentResume {
        program: record
            .get("program")
            .and_then(Value::as_str)
            .map(str::to_owned),
        command,
        cwd: record.get("cwd").and_then(Value::as_str).map(str::to_owned),
        trusted: record.get("trusted").and_then(Value::as_bool) == Some(true),
    }));
}

/// The terminal panes of a session, with their labels.
pub(crate) async fn terminal_blocks(
    client: &RexHostClient,
    session_id: &str,
    timeout: Option<Duration>,
) -> Result<Vec<(String, Option<String>)>, ToolError> {
    let reply = client
        .call(
            "session.list_blocks",
            Some(json!({ "session_id": session_id })),
            timeout,
        )
        .await?;
    Ok(reply
        .get("blocks")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|b| b.get("creator_name").and_then(Value::as_str) == Some(TERMINAL_CREATOR))
        .filter_map(|b| {
            let id = b.get("block_id")?.as_str()?.to_owned();
            let label = b.get("label").and_then(Value::as_str).map(str::to_owned);
            Some((id, label))
        })
        .collect())
}

/// Reads the state of many blocks at once.
pub(crate) async fn read_states(
    client: &RexHostClient,
    blocks: &[(String, String, Option<String>)],
    timeout: Option<Duration>,
) -> Vec<(String, Result<Agent, ToolError>)> {
    let reads = blocks.iter().map(|(session, block, label)| async move {
        let read = read_state(client, session, block, label.clone(), timeout).await;
        (block.clone(), read)
    });
    futures_util::future::join_all(reads).await
}

/// A cursor at the current end of the host's events, so a later wait sees every change from
/// here on.
pub(crate) async fn cursor_now(client: &RexHostClient) -> Result<String, ToolError> {
    match client
        .wait_for_event(None, None, None, None, Duration::ZERO)
        .await?
    {
        RexEventWait::Arrived { cursor, .. } | RexEventWait::TimedOut { cursor, .. } => Ok(cursor),
    }
}

// ---------------------------------------------------------------------------------------------
// Cursors that remember what each agent was doing
// ---------------------------------------------------------------------------------------------

const CURSOR_PREFIX: &str = "ag1.";

#[derive(Serialize, Deserialize)]
struct CursorData {
    /// Rex's event cursor.
    c: String,
    /// What each watched agent was doing at that point (see [`seen_key`]).
    s: BTreeMap<String, String>,
}

/// What an agent is doing, as far as waking a wait goes: its state, and for a blocked one, what
/// it waits for, so a second prompt right after the first still counts as a change.
pub(crate) fn seen_key(agent: &Agent) -> String {
    match agent.state() {
        AgentStatus::Blocked => format!(
            "blocked:{}:{}",
            agent.status.kind().unwrap_or(""),
            agent.msg().unwrap_or("")
        ),
        state => serde_json::to_value(state)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default(),
    }
}

fn encode_cursor(raw: &str, seen: &BTreeMap<String, String>) -> String {
    let data = CursorData {
        c: raw.to_owned(),
        s: seen.clone(),
    };
    let json = serde_json::to_vec(&data).expect("a cursor serializes");
    format!("{CURSOR_PREFIX}{}", URL_SAFE_NO_PAD.encode(json))
}

/// Rex's event cursor and, for a cursor from an agents tool, what each agent was doing.
fn decode_cursor(cursor: &str) -> (String, Option<BTreeMap<String, String>>) {
    let decoded = cursor
        .strip_prefix(CURSOR_PREFIX)
        .and_then(|rest| URL_SAFE_NO_PAD.decode(rest).ok())
        .and_then(|bytes| serde_json::from_slice::<CursorData>(&bytes).ok());
    match decoded {
        Some(data) => (data.c, Some(data.s)),
        None => (cursor.to_owned(), None),
    }
}

// ---------------------------------------------------------------------------------------------
// Watching agents
// ---------------------------------------------------------------------------------------------

/// An agent in the state a cursor's seen key records, to replay later events onto.
fn from_seen(block_id: &str, key: &str) -> Agent {
    let mut agent = blank("", block_id, None);
    let text = |s: &str| (!s.is_empty()).then(|| s.to_owned());
    agent.status = if let Some(rest) = key.strip_prefix("blocked:") {
        let (kind, msg) = rest.split_once(':').unwrap_or((rest, ""));
        Status::Reported {
            report: Report::Blocked {
                kind: text(kind),
                progress: None,
            },
            msg: text(msg),
        }
    } else {
        let report = |report| Status::Reported { report, msg: None };
        match serde_json::from_value(json!(key)).unwrap_or(AgentStatus::None) {
            AgentStatus::None => Status::Silent,
            AgentStatus::Exited => Status::Exited { code: None },
            AgentStatus::Working => report(Report::Working { progress: None }),
            AgentStatus::Blocked => report(Report::Blocked {
                kind: None,
                progress: None,
            }),
            AgentStatus::Done => report(Report::Done),
            AgentStatus::Error => report(Report::Error),
            AgentStatus::Idle => report(Report::Idle),
        }
    };
    agent.reported = agent.state() != AgentStatus::None;
    agent
}

/// What happened between a saved cursor and now.
#[derive(Default)]
struct Replayed {
    /// The end of the events read: where the watch carries on from.
    end: String,
    /// Blocks whose state changed at some point, with the session their events named, and
    /// whether their program reported a status.
    changed: Vec<(String, Option<String>, bool)>,
    /// Events may have been missed: the saved position is from before a restart, or older
    /// than the events Rex keeps.
    gap: bool,
}

/// Reads the events after `saved`, starting each agent from the state `seen` recorded, and
/// notes which agents changed in between, even if they ended where they started: an agent
/// that went done, working, done finished a new turn.
async fn replay(
    client: &RexHostClient,
    saved: &str,
    seen: &BTreeMap<String, String>,
    sessions: &[String],
) -> Result<Replayed, ToolError> {
    let session_filter = (sessions.len() == 1).then(|| sessions[0].as_str());
    let mut shadows: HashMap<String, (Agent, String)> = HashMap::new();
    let mut out = Replayed::default();
    let mut raw = saved.to_owned();
    loop {
        let (event, cursor, gap) = match client
            .wait_for_event(Some(&raw), None, session_filter, None, Duration::ZERO)
            .await?
        {
            RexEventWait::TimedOut { cursor, gap } => (None, cursor, gap),
            RexEventWait::Arrived { event, cursor, gap } => (Some(event), cursor, gap),
        };
        raw = cursor;
        out.gap |= gap;
        let Some(event) = event else { break };
        let Some((session, block, changes)) = classify(&event) else {
            continue;
        };
        if session.as_ref().is_some_and(|s| !sessions.contains(s)) {
            continue;
        }
        let (shadow, last) = shadows.entry(block.clone()).or_insert_with(|| {
            let key = seen.get(&block).cloned().unwrap_or_else(|| "none".into());
            (from_seen(&block, &key), key)
        });
        for change in changes {
            apply(shadow, change);
        }
        let key = seen_key(shadow);
        if key != *last {
            *last = key;
            match out.changed.iter_mut().find(|(b, _, _)| *b == block) {
                Some(entry) => entry.2 |= shadow.reported,
                None => out.changed.push((block, session, shadow.reported)),
            }
        }
    }
    out.end = raw;
    Ok(out)
}

/// The agents being watched in one or more sessions of a host, kept current from Rex's events.
pub(crate) struct Watch {
    sessions: Vec<String>,
    pub agents: Watched,
    raw: String,
    /// What each agent was doing as of `raw`: only a change from it wakes a wait.
    seen: BTreeMap<String, String>,
    /// Agents whose state differs from what the caller's cursor last saw.
    changed_since: Vec<String>,
    /// Add panes in the watched sessions that start reporting while the watch runs.
    adopt: bool,
    origin: Origin,
    pub gap: bool,
}

/// What a watch counts as a change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Origin {
    /// No cursor: what each agent is doing as the watch starts is the baseline.
    Fresh,
    /// An agents cursor: what the caller last saw is the baseline, and the events since it are
    /// replayed, so an agent that changed and changed back still counts.
    Resumed,
    /// A plain event cursor: every report after it counts, even one that changes nothing.
    EveryReport,
}

/// The agents a watch follows, in the order they were given or appeared. Agents are only ever
/// added, never removed, so the order and the states always name the same panes.
#[derive(Default)]
pub(crate) struct Watched {
    order: Vec<String>,
    states: HashMap<String, Agent>,
}

impl Watched {
    /// Starts following a pane, keyed by its block ID. A pane already followed keeps its place.
    fn add(&mut self, agent: Agent) {
        if !self.states.contains_key(&agent.block_id) {
            self.order.push(agent.block_id.clone());
        }
        self.states.insert(agent.block_id.clone(), agent);
    }

    pub fn get(&self, block: &str) -> Option<&Agent> {
        self.states.get(block)
    }

    fn get_mut(&mut self, block: &str) -> Option<&mut Agent> {
        self.states.get_mut(block)
    }

    /// The followed agents, in order.
    pub fn iter(&self) -> impl Iterator<Item = &Agent> {
        self.order.iter().map(|block| &self.states[block])
    }

    pub fn blocks(&self) -> &[String] {
        &self.order
    }
}

impl<Q: AsRef<str> + ?Sized> std::ops::Index<&Q> for Watched {
    type Output = Agent;

    fn index(&self, block: &Q) -> &Agent {
        &self.states[block.as_ref()]
    }
}

/// What a wait on a [`Watch`] ended with.
pub(crate) enum Waited {
    /// These agents (block IDs) are in a wanted state.
    Matched(Vec<String>),
    TimedOut,
}

impl Watch {
    /// Starts watching `blocks` (session, block, label) in `sessions`.
    ///
    /// - With `after` from an earlier agents result, the events since it are replayed, so an
    ///   agent that changed and changed back between the calls is still in `changed_since`.
    /// - With a plain event cursor as `after`, every report after it counts.
    /// - Otherwise the watch starts at `start`, a cursor the caller took before it listed
    ///   `blocks`, or at the current end of the events. Either way the cursor comes before
    ///   the blocks are read, so no change between the two is lost.
    pub async fn start(
        client: &RexHostClient,
        sessions: Vec<String>,
        mut blocks: Vec<(String, String, Option<String>)>,
        after: Option<&str>,
        start: Option<String>,
        adopt: bool,
        timeout: Option<Duration>,
    ) -> Result<Self, ToolError> {
        for session in &sessions {
            client.control().ensure_attached(session).await?;
        }
        let mut replayed = Replayed::default();
        let (raw, seen, origin) = match after.map(decode_cursor) {
            Some((saved, Some(seen))) => {
                replayed = Box::pin(replay(client, &saved, &seen, &sessions)).await?;
                (replayed.end.clone(), seen, Origin::Resumed)
            }
            Some((raw, None)) => (raw, BTreeMap::new(), Origin::EveryReport),
            None => match start {
                Some(cursor) => (cursor, BTreeMap::new(), Origin::Fresh),
                None => (cursor_now(client).await?, BTreeMap::new(), Origin::Fresh),
            },
        };
        // A pane that started reporting since the saved cursor, in a watched session.
        if adopt {
            for (block, session, reported) in &replayed.changed {
                if *reported
                    && let Some(session) = session.as_ref().filter(|s| sessions.contains(s))
                    && !blocks.iter().any(|(_, b, _)| b == block)
                {
                    blocks.push((session.clone(), block.clone(), None));
                }
            }
        }
        let mut watch = Watch {
            sessions,
            agents: Watched::default(),
            raw,
            seen,
            changed_since: Vec::new(),
            adopt,
            origin,
            gap: replayed.gap,
        };
        for (block, read) in Box::pin(read_states(client, &blocks, timeout)).await {
            let (session, _, label) = blocks
                .iter()
                .find(|(_, b, _)| *b == block)
                .expect("read the blocks given");
            let mut agent = match read {
                Ok(agent) => agent,
                // A pane that is gone reads as exited, once, rather than failing the wait.
                Err(e) if e.is(ErrorCode::RexNotFound) || e.is(ErrorCode::RexBlockClosed) => {
                    let mut gone = blank(session, &block, label.clone());
                    exit(&mut gone, None);
                    gone
                }
                Err(e) => return Err(e),
            };
            let replay = replayed.changed.iter().find(|(b, _, _)| *b == block);
            // An agent the caller's cursor knew, or one whose program reported since, is an
            // agent even if its status is gone now.
            agent.reported |= watch.seen.get(&block).is_some_and(|k| k != "none")
                || replay.is_some_and(|(_, _, reported)| *reported);
            let key = seen_key(&agent);
            if origin == Origin::Resumed
                && (watch.seen.get(&block) != Some(&key) || replay.is_some() || watch.gap)
            {
                watch.changed_since.push(block.clone());
            }
            if origin != Origin::EveryReport {
                watch.seen.insert(block.clone(), key);
            }
            watch.agents.add(agent);
        }
        Ok(watch)
    }

    /// Whether a pane counts as an agent here: anything named explicitly, or, when adopting,
    /// a pane whose program has reported a status. A plain terminal that exits is not one.
    fn is_agent(&self, agent: &Agent) -> bool {
        !self.adopt || agent.reported
    }

    /// The watched agents in one of `states`, in watch order.
    pub fn matching(&self, states: &[AgentStatus]) -> Vec<String> {
        self.agents
            .iter()
            .filter(|a| self.is_agent(a) && states.contains(&a.state()))
            .map(|a| a.block_id.clone())
            .collect()
    }

    /// Agents that changed since the caller's cursor and are now in one of `states`.
    pub fn changed_into(&self, states: &[AgentStatus]) -> Vec<String> {
        self.changed_since
            .iter()
            .filter(|b| {
                self.agents
                    .get(b)
                    .is_some_and(|a| self.is_agent(a) && states.contains(&a.state()))
            })
            .cloned()
            .collect()
    }

    /// The cursor to hand back: Rex's position, and what each watched agent was doing.
    pub fn cursor(&self) -> String {
        if self.origin == Origin::EveryReport {
            return self.raw.clone();
        }
        let seen = self
            .agents
            .iter()
            .map(|a| (a.block_id.clone(), seen_key(a)))
            .collect();
        encode_cursor(&self.raw, &seen)
    }

    /// Ends the watch, giving back one agent's final state.
    pub fn into_agent(mut self, block: &str) -> Agent {
        self.agents.states.remove(block).expect("watched")
    }

    /// Reads one block's status again, keeping what the watch knew of its previous state.
    pub async fn reread(
        &mut self,
        client: &RexHostClient,
        block: &str,
        timeout: Option<Duration>,
    ) -> Result<(), ToolError> {
        let Some(known) = self.agents.get(block) else {
            return Ok(());
        };
        let (session, label) = (known.session_id.clone(), known.label.clone());
        let fresh = read_state(client, &session, block, label, timeout).await?;
        let agent = self.agents.get_mut(block).expect("watched");
        *agent = merge_snapshot(agent, fresh);
        self.seen.insert(block.to_owned(), seen_key(agent));
        Ok(())
    }

    /// Reads every watched block again, after events may have been missed, and carries on
    /// from a point taken before the reads, so no older event is replayed over them. A pane
    /// that is gone reads as exited.
    async fn refresh(
        &mut self,
        client: &RexHostClient,
        timeout: Option<Duration>,
    ) -> Result<(), ToolError> {
        for session in &self.sessions {
            client.control().ensure_attached(session).await?;
        }
        self.raw = cursor_now(client).await?;
        for block in self.agents.blocks().to_vec() {
            match self.reread(client, &block, timeout).await {
                Ok(()) => {}
                Err(e) if e.is(ErrorCode::RexNotFound) || e.is(ErrorCode::RexBlockClosed) => {
                    if let Some(agent) = self.agents.get_mut(&block) {
                        apply(agent, Change::Closed);
                        self.seen.insert(block.clone(), seen_key(agent));
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Waits until a change puts a watched agent in a state `done` accepts, or the deadline.
    /// Only a change from what was last seen counts, unless the watch counts every report.
    pub async fn wait_until(
        &mut self,
        client: &RexHostClient,
        deadline: Instant,
        timeout: Option<Duration>,
        mut done: impl FnMut(&str, &Agent) -> bool,
    ) -> Result<Waited, ToolError> {
        let session_filter = (self.sessions.len() == 1).then(|| self.sessions[0].clone());
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let waited = client
                .wait_for_event(
                    Some(&self.raw),
                    None,
                    session_filter.as_deref(),
                    None,
                    remaining,
                )
                .await?;
            let (event, gap) = match waited {
                RexEventWait::TimedOut { cursor, gap } => {
                    self.raw = cursor;
                    (None, gap)
                }
                RexEventWait::Arrived { event, cursor, gap } => {
                    self.raw = cursor;
                    (Some(event), gap)
                }
            };
            if gap {
                self.gap = true;
                // The fresh reads replace the events: carry on after them.
                Box::pin(self.refresh(client, timeout)).await?;
                let hits: Vec<String> = self
                    .agents
                    .iter()
                    .filter(|a| self.is_agent(a) && done(&a.block_id, a))
                    .map(|a| a.block_id.clone())
                    .collect();
                if !hits.is_empty() {
                    return Ok(Waited::Matched(hits));
                }
                if event.is_none() {
                    return Ok(Waited::TimedOut);
                }
                continue;
            }
            let Some(event) = event else {
                return Ok(Waited::TimedOut);
            };
            let Some((session, block, changes)) = classify(&event) else {
                continue;
            };
            if let Some(agent) = self.agents.get(&block) {
                // A pane that moved to another session is no longer the one watched there.
                if session.as_ref().is_some_and(|s| *s != agent.session_id) {
                    continue;
                }
            } else {
                // Adopt a pane only when its event names a watched session.
                let Some(session) = session.filter(|s| self.adopt && self.sessions.contains(s))
                else {
                    continue;
                };
                self.agents.add(blank(&session, &block, None));
            }
            let agent = self.agents.get_mut(&block).expect("watched");
            for change in changes {
                apply(agent, change);
            }
            let key = seen_key(agent);
            let unchanged = self.seen.insert(block.clone(), key.clone()) == Some(key);
            if unchanged && self.origin != Origin::EveryReport {
                continue;
            }
            let agent = &self.agents[&block];
            if self.is_agent(agent) && done(&block, agent) {
                return Ok(Waited::Matched(vec![block]));
            }
        }
    }

    pub fn states_of(&self, blocks: &[String]) -> Vec<AgentState> {
        blocks
            .iter()
            .filter_map(|b| self.agents.get(b).map(Agent::view))
            .collect()
    }
}

// ---------------------------------------------------------------------------------------------
// Input
// ---------------------------------------------------------------------------------------------

/// How long the screen must be quiet after a paste before Enter submits it: some TUIs, such as
/// fx and OpenCode, ignore an Enter that arrives right after a paste.
const SUBMIT_SETTLE: Duration = Duration::from_millis(300);

/// The input that clears the input line, pastes `text` and presses Enter once it settles, then
/// presses `keys`, in order.
pub(crate) fn input_steps(
    clear: &[crate::keys::KeyPress],
    paste: Option<&str>,
    submit: bool,
    keys: &[crate::keys::KeyPress],
) -> Vec<InputStep> {
    let press = |steps: &mut Vec<InputStep>, key: &crate::keys::KeyPress| {
        steps.push(InputStep::Event(key.event("press")));
        steps.push(InputStep::Event(key.event("release")));
    };
    let mut steps = Vec::new();
    for key in clear {
        press(&mut steps, key);
    }
    if let Some(text) = paste {
        steps.push(InputStep::Event(
            json!({ "type": "paste", "payload": { "text": text } }),
        ));
        if submit {
            steps.push(InputStep::Settle(SUBMIT_SETTLE));
            press(
                &mut steps,
                &crate::keys::parse("enter").expect("enter is a key"),
            );
        }
    }
    for key in keys {
        press(&mut steps, key);
    }
    steps
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slash_commands_are_told_from_paths_and_prompts() {
        for command in [
            "/new",
            "/model opus",
            "/compact keep the plan",
            "/mcp:tools",
            "/clear\n",
        ] {
            assert!(looks_like_slash_command(command), "{command}");
        }
        for other in [
            "/home/dp/x is broken",
            "fix /new",
            "/",
            "/1password",
            "/new\nand more",
            "",
            "new",
        ] {
            assert!(!looks_like_slash_command(other), "{other}");
        }
    }

    fn event(payload: Value) -> RexEventMessage {
        RexEventMessage {
            seq: 1,
            payload,
            received: 0,
            connection_ended: false,
        }
    }

    fn block_event(name: &str, fields: Value) -> RexEventMessage {
        event(json!({
            "type": "session_event",
            "payload": {
                "session_id": "session:s",
                "event": {
                    "type": "block_event",
                    "payload": { "block_id": "block:a", "name": name, "payload": fields },
                },
            },
        }))
    }

    fn agent() -> Agent {
        blank("session:s", "block:a", None)
    }

    #[test]
    fn status_tasks_removals_exits_and_foreground_are_classified() {
        let root = block_event(
            "program_status_changed",
            json!({ "id": "", "record": { "state": "blocked" }, "reason": "report" }),
        );
        let (session, block, changes) = classify(&root).unwrap();
        assert_eq!(
            (session.as_deref(), block.as_str()),
            (Some("session:s"), "block:a")
        );
        assert_eq!(changes, [Change::Status(json!({ "state": "blocked" }))]);
        let task = block_event(
            "program_status_changed",
            json!({ "id": "build/test", "record": { "state": "working" }, "reason": "report" }),
        );
        assert!(
            matches!(&classify(&task).unwrap().2[0], Change::Task(id, Some(_)) if id == "build/test")
        );
        let removed = block_event(
            "program_status_removed",
            json!({ "ids": ["", "x"], "reason": "prompt" }),
        );
        assert_eq!(
            classify(&removed).unwrap().2,
            [
                Change::Cleared("prompt".into()),
                Change::Task("x".into(), None)
            ]
        );
        let fg = block_event(
            "process_changed",
            json!({ "generation": 2, "foreground": { "pid": 7, "name": "zsh" } }),
        );
        assert_eq!(
            classify(&fg).unwrap().2,
            [Change::Foreground(Some(7), Some("zsh".into()))]
        );
        let closed = event(json!({
            "type": "session_event",
            "payload": { "session_id": "session:s",
                "event": { "type": "block_closed", "payload": { "block_id": "block:a" } } },
        }));
        assert_eq!(classify(&closed).unwrap().2, [Change::Closed]);
    }

    #[test]
    fn quitting_back_to_a_shell_is_an_exit_and_opening_an_editor_is_not() {
        let mut a = agent();
        apply(
            &mut a,
            Change::Status(json!({ "state": "done", "owner": { "pid": 10, "name": "claude" } })),
        );
        apply(&mut a, Change::Foreground(Some(11), Some("vim".into())));
        assert_eq!(a.state(), AgentStatus::Done);
        apply(&mut a, Change::Foreground(Some(10), Some("claude".into())));
        assert_eq!(a.state(), AgentStatus::Done);
        apply(&mut a, Change::Foreground(Some(9), Some("zsh".into())));
        assert_eq!(a.state(), AgentStatus::Exited);
        assert_eq!(a.previous_state, Some(AgentStatus::Done));
        // A program clearing its own status says nothing; a new prompt means it quit.
        let mut b = agent();
        apply(&mut b, Change::Status(json!({ "state": "working" })));
        apply(&mut b, Change::Cleared("clear".into()));
        assert_eq!(b.state(), AgentStatus::None);
        apply(&mut b, Change::Cleared("prompt".into()));
        assert_eq!(b.state(), AgentStatus::Exited);
    }

    #[test]
    fn losing_the_foreground_is_not_quitting_and_actions_follow_the_process() {
        let mut a = agent();
        apply(
            &mut a,
            Change::Status(json!({ "state": "working", "owner": { "pid": 10 } })),
        );
        assert!(a.reported);
        // The agent opened an editor: its status goes, but it hasn't quit.
        apply(&mut a, Change::Cleared("foreground".into()));
        assert_eq!(a.state(), AgentStatus::None);
        // A shell taking over is what makes it an exit.
        apply(&mut a, Change::Foreground(Some(9), Some("zsh".into())));
        assert_eq!(a.state(), AgentStatus::Exited);
        // A program that takes the foreground before reporting gets its profile's actions.
        let mut b = agent();
        apply(&mut b, Change::Foreground(Some(20), Some("codex".into())));
        assert!(
            b.actions().contains(&"trust".to_owned()),
            "{:?}",
            b.actions()
        );
        assert!(!b.reported);
        // A plain terminal's program exiting doesn't make it an agent.
        apply(&mut b, Change::Exited(Some(0)));
        assert!(!b.reported);
    }

    #[test]
    fn a_cursors_seen_state_is_where_replay_starts() {
        let mut blocked = agent();
        apply(
            &mut blocked,
            Change::Status(json!({ "state": "blocked", "kind": "permission", "msg": "rm: a:b" })),
        );
        for a in [blocked, {
            let mut done = agent();
            apply(&mut done, Change::Status(json!({ "state": "done" })));
            done
        }] {
            let key = seen_key(&a);
            let back = from_seen("block:a", &key);
            assert_eq!(seen_key(&back), key);
            assert!(back.reported);
        }
        assert!(!from_seen("block:a", "none").reported);
    }

    #[test]
    fn applying_changes_tracks_the_previous_state_and_tasks() {
        let mut a = agent();
        apply(
            &mut a,
            Change::Status(json!({ "state": "working", "app": "claude-code", "progress": 40 })),
        );
        assert_eq!(
            (a.state(), a.previous_state, a.status.progress()),
            (AgentStatus::Working, Some(AgentStatus::None), Some(40))
        );
        assert!(
            a.actions().contains(&"approve".to_owned()),
            "{:?}",
            a.actions()
        );
        apply(&mut a, Change::Status(json!({ "state": "working" })));
        assert_eq!(a.previous_state, Some(AgentStatus::None));
        apply(
            &mut a,
            Change::Task(
                "sub/1".into(),
                Some(json!({ "state": "working", "title": "dGVzdA" })),
            ),
        );
        assert_eq!(a.tasks.len(), 1);
        apply(&mut a, Change::Task("sub/1".into(), None));
        assert!(a.tasks.is_empty());
        apply(&mut a, Change::Exited(Some(0)));
        apply(&mut a, Change::Cleared("clear".into()));
        assert_eq!((a.state(), a.exit_code()), (AgentStatus::Exited, Some(0)));
        assert_eq!(status_of("paused"), AgentStatus::Idle);
    }

    #[test]
    fn a_new_program_after_an_exit_drops_the_old_exit_code_and_owner() {
        let mut a = agent();
        apply(
            &mut a,
            Change::Status(json!({ "state": "working", "owner": { "pid": 10 } })),
        );
        apply(&mut a, Change::Exited(Some(1)));
        assert_eq!((a.state(), a.exit_code()), (AgentStatus::Exited, Some(1)));
        apply(&mut a, Change::Status(json!({ "state": "working" })));
        assert_eq!(
            (a.state(), a.previous_state, a.exit_code(), a.owner_pid),
            (AgentStatus::Working, Some(AgentStatus::Exited), None, None)
        );
    }

    #[test]
    fn a_new_program_after_an_exit_keeps_nothing_of_the_old_one() {
        let mut a = agent();
        a.label = Some("pane".into());
        apply(&mut a, Change::Foreground(Some(10), Some("codex".into())));
        apply(
            &mut a,
            Change::Status(json!({ "state": "working", "app": "codex", "owner": { "pid": 10 } })),
        );
        a.resume = Some(Resume::Withheld);
        apply(&mut a, Change::Foreground(Some(9), Some("zsh".into())));
        assert_eq!(a.state(), AgentStatus::Exited);

        // Something else reports from the shell's pane, without naming itself.
        apply(&mut a, Change::Status(json!({ "state": "idle" })));
        assert_eq!(a.app, None, "the old program's name");
        assert_eq!(a.actions(), ["clear"], "the old program's keys");
        assert!(a.resume.is_none(), "the old program's session");
        assert_eq!(a.process.as_deref(), Some("zsh"));
        assert_eq!(a.label.as_deref(), Some("pane"));
        assert_eq!(a.previous_state, Some(AgentStatus::Exited));
    }

    #[test]
    fn a_new_program_keeps_the_tasks_it_reported_before_its_status() {
        let mut a = agent();
        apply(&mut a, Change::Status(json!({ "state": "working" })));
        apply(
            &mut a,
            Change::Task("old".into(), Some(json!({ "state": "working" }))),
        );
        apply(&mut a, Change::Exited(Some(0)));
        assert!(a.tasks.is_empty(), "an exit ends the old program's tasks");

        apply(
            &mut a,
            Change::Task("t1".into(), Some(json!({ "state": "working" }))),
        );
        apply(&mut a, Change::Status(json!({ "state": "working" })));
        let ids: Vec<_> = a.tasks.iter().map(|t| t.id.as_str()).collect();
        assert_eq!(ids, ["t1"]);
    }

    #[test]
    fn rereading_keeps_the_owner_only_for_the_same_program() {
        let mut known = agent();
        apply(
            &mut known,
            Change::Status(json!({ "state": "working", "owner": { "pid": 10 } })),
        );
        // The same program, read from a snapshot that doesn't name its owner.
        let same = merge_snapshot(&known, {
            let mut b = agent();
            apply(&mut b, Change::Status(json!({ "state": "done" })));
            b
        });
        assert_eq!(
            (same.owner_pid, same.previous_state),
            (Some(10), Some(AgentStatus::Working))
        );

        // The snapshot shows it exited, then a new program in the pane.
        let exited = merge_snapshot(&known, {
            let mut b = agent();
            apply(&mut b, Change::Exited(Some(0)));
            b
        });
        assert_eq!(exited.owner_pid, None);
        let mut b = agent();
        apply(&mut b, Change::Status(json!({ "state": "working" })));
        let next = merge_snapshot(&exited, b);
        assert_eq!(next.owner_pid, None, "the exited program's process");
        assert_eq!(next.previous_state, Some(AgentStatus::Exited));
    }

    #[test]
    fn cursors_round_trip_and_plain_event_cursors_still_work() {
        let seen = BTreeMap::from([("block:a".to_owned(), "done".to_owned())]);
        let cursor = encode_cursor("abc:5", &seen);
        assert_eq!(decode_cursor(&cursor), ("abc:5".to_owned(), Some(seen)));
        assert_eq!(decode_cursor("abc:5"), ("abc:5".to_owned(), None));
        let mut blocked = agent();
        apply(
            &mut blocked,
            Change::Status(json!({ "state": "blocked", "msg": "approve ls" })),
        );
        assert_ne!(seen_key(&blocked), {
            let mut other = blocked.clone();
            apply(
                &mut other,
                Change::Status(json!({ "state": "blocked", "msg": "approve rm" })),
            );
            seen_key(&other)
        });
    }

    #[test]
    fn profiles_give_named_actions_and_refuse_the_trust_trap() {
        let mut a = agent();
        a.app = Some("claude-code".into());
        assert_eq!(action_keys(&a, "approve").unwrap(), ["enter"]);
        apply(
            &mut a,
            Change::Status(
                json!({ "state": "blocked", "msg": "trust this folder", "app": "claude-code" }),
            ),
        );
        let err = action_keys(&a, "approve").unwrap_err().to_string();
        assert!(err.contains("use action trust"), "{err}");
        assert_eq!(action_keys(&a, "trust").unwrap(), ["down", "enter"]);
        // Known before it reports, by its process name.
        let mut codex = agent();
        codex.process = Some("codex".into());
        assert_eq!(action_keys(&codex, "trust").unwrap(), ["enter"]);
        // Its command approval: "1. Yes, proceed (y)" and "3. No, and tell Codex what to do
        // differently (esc)".
        assert_eq!(action_keys(&codex, "approve").unwrap(), ["y"]);
        assert_eq!(action_keys(&codex, "deny").unwrap(), ["esc"]);
        // Clearing the input line works without a profile.
        assert_eq!(action_keys(&agent(), "clear").unwrap(), ["ctrl+u"]);
        let mut oc = agent();
        oc.app = Some("opencode".into());
        assert!(finished_states(&oc).contains(&AgentStatus::Idle));
        assert_eq!(finished_states(&agent()), [AgentStatus::Done]);
    }

    #[test]
    fn input_clears_pastes_settles_submits_then_presses_keys() {
        let esc = crate::keys::parse("esc").unwrap();
        let ctrl_u = crate::keys::parse("ctrl+u").unwrap();
        let steps = input_steps(
            std::slice::from_ref(&ctrl_u),
            Some("hello"),
            true,
            std::slice::from_ref(&esc),
        );
        let kinds: Vec<String> = steps
            .iter()
            .map(|s| match s {
                InputStep::Event(e) => e["type"].as_str().unwrap().to_owned(),
                InputStep::Settle(_) => "settle".to_owned(),
            })
            .collect();
        assert_eq!(
            kinds,
            ["key", "key", "paste", "settle", "key", "key", "key", "key"]
        );
        assert_eq!(input_steps(&[], Some("x"), false, &[]).len(), 1);
    }
}

/// The agent transitions as they were before `Agent` (kept verbatim, on a copy of the old
/// struct), to check the new ones against. A deliberate change of behaviour changes this too.
#[cfg(test)]
#[allow(dead_code)]
mod oracle {
    use super::{AgentStatus, AgentTask, Change, SHELLS, actions_of, status_of, task_from_record};
    use serde_json::Value;

    #[derive(Clone, Debug)]
    pub struct OldAgent {
        pub session_id: String,
        pub block_id: String,
        pub label: Option<String>,
        pub state: AgentStatus,
        pub previous_state: Option<AgentStatus>,
        pub kind: Option<String>,
        pub msg: Option<String>,
        pub app: Option<String>,
        pub progress: Option<u64>,
        pub updated_at: Option<String>,
        pub exit_code: Option<i64>,
        pub actions: Vec<String>,
        pub tasks: Vec<AgentTask>,
        pub resume: Option<crate::tools::AgentResume>,
        pub resume_withheld: Option<String>,
        pub owner_pid: Option<i64>,
        pub process: Option<String>,
        pub reported: bool,
    }

    /// The state an agent is in after `change`, keeping what the change doesn't replace.
    pub fn apply(agent: &mut OldAgent, change: Change) {
        let previous = agent.state;
        match change {
            Change::Status(record) => fill_from_record(agent, &record),
            Change::Task(id, record) => {
                agent.tasks.retain(|t| t.id != id);
                if let Some(record) = record {
                    agent.tasks.push(task_from_record(&id, &record));
                    agent.tasks.sort_by(|a, b| a.id.cmp(&b.id));
                }
            }
            Change::Cleared(reason) => {
                // A new shell prompt, or the terminal's program exiting, means it quit. Leaving the
                // foreground may only mean it opened an editor: a shell taking over is what makes
                // that an exit (see `Change::Foreground`). A program clearing its own record, or a
                // reset, only means it says nothing now.
                let quit = matches!(reason.as_str(), "prompt" | "child_exited");
                clear_status(
                    agent,
                    if quit {
                        AgentStatus::Exited
                    } else {
                        AgentStatus::None
                    },
                );
            }
            Change::Exited(code) => {
                clear_status(agent, AgentStatus::Exited);
                agent.exit_code = code;
            }
            Change::Closed => clear_status(agent, AgentStatus::Exited),
            Change::Foreground(pid, name) => {
                agent.process = name.clone().or(agent.process.take());
                agent.actions = actions_of(agent.app.as_deref(), agent.process.as_deref());
                if left_for_shell(agent.owner_pid, pid, name.as_deref()) {
                    clear_status(agent, AgentStatus::Exited);
                }
            }
        }
        if agent.state != previous {
            agent.previous_state = Some(previous);
        }
    }

    /// A shell took the foreground from the process that reported the agent's status: it quit back
    /// to the shell it was started from. Any other program taking over (an editor the agent opened)
    /// isn't an exit.
    fn left_for_shell(owner: Option<i64>, foreground: Option<i64>, name: Option<&str>) -> bool {
        owner.is_some()
            && foreground.is_some()
            && foreground != owner
            && name.is_some_and(|n| SHELLS.contains(&n))
    }

    fn clear_status(agent: &mut OldAgent, state: AgentStatus) {
        // A later status removal for the same program doesn't undo an exit. Only a new status
        // report does (see `fill_from_record`): that is a new program in the same pane.
        if agent.state == AgentStatus::Exited {
            return;
        }
        agent.state = state;
        agent.kind = None;
        agent.msg = None;
        agent.progress = None;
        if state == AgentStatus::Exited {
            agent.tasks.clear();
        }
    }

    fn fill_from_record(agent: &mut OldAgent, record: &Value) {
        let text = |key: &str| record.get(key).and_then(Value::as_str).map(str::to_owned);
        if agent.state == AgentStatus::Exited {
            start_new_program(agent);
        }
        agent.reported = true;
        agent.state = status_of(record.get("state").and_then(Value::as_str).unwrap_or(""));
        // `kind` and `progress` only mean something with the states that carry them.
        agent.kind = (agent.state == AgentStatus::Blocked)
            .then(|| text("kind"))
            .flatten();
        agent.progress = matches!(agent.state, AgentStatus::Working | AgentStatus::Blocked)
            .then(|| record.get("progress").and_then(Value::as_u64))
            .flatten();
        agent.msg = text("msg");
        agent.app = text("effective_app")
            .or_else(|| text("app"))
            .or(agent.app.take());
        agent.updated_at = text("updated_at");
        if let Some(pid) = record.pointer("/owner/pid").and_then(Value::as_i64) {
            agent.owner_pid = Some(pid);
        }
        agent.actions = actions_of(agent.app.as_deref(), agent.process.as_deref());
    }

    /// A program reporting after an exit is a new one in the same pane. Of the old one, only what
    /// belongs to the pane carries over: which pane it is, what runs in its foreground, and its
    /// state for `apply` to record as the previous one. The tasks carry over too: the exit
    /// cleared the old program's, so any there now the new one reported before its status.
    /// Anything else, a field added later included, starts blank.
    fn start_new_program(agent: &mut OldAgent) {
        let fresh = blank(&agent.session_id, &agent.block_id, agent.label.take());
        *agent = OldAgent {
            state: agent.state,
            process: agent.process.take(),
            tasks: std::mem::take(&mut agent.tasks),
            ..fresh
        };
    }

    /// What a watch knows of a pane after reading it again: the snapshot, plus what only the watch
    /// saw. A snapshot has no history, so the previous state comes from the watch. The process that
    /// reported carries over only while both describe the same program: once either shows an exit,
    /// the old owner would make the next shell prompt look like the new program quitting.
    pub fn merge_snapshot(known: &OldAgent, fresh: OldAgent) -> OldAgent {
        let same_program = known.state != AgentStatus::Exited && fresh.state != AgentStatus::Exited;
        OldAgent {
            previous_state: if fresh.state == known.state {
                known.previous_state
            } else {
                Some(known.state)
            },
            owner_pid: fresh.owner_pid.or(known.owner_pid.filter(|_| same_program)),
            reported: fresh.reported || known.reported,
            ..fresh
        }
    }

    pub fn blank(session_id: &str, block_id: &str, label: Option<String>) -> OldAgent {
        OldAgent {
            session_id: session_id.to_owned(),
            block_id: block_id.to_owned(),
            label,
            state: AgentStatus::None,
            previous_state: None,
            kind: None,
            msg: None,
            app: None,
            progress: None,
            updated_at: None,
            exit_code: None,
            actions: actions_of(None, None),
            tasks: Vec::new(),
            resume: None,
            resume_withheld: None,
            owner_pid: None,
            process: None,
            reported: false,
        }
    }

    pub fn seen_key(agent: &OldAgent) -> String {
        match agent.state {
            AgentStatus::Blocked => format!(
                "blocked:{}:{}",
                agent.kind.as_deref().unwrap_or(""),
                agent.msg.as_deref().unwrap_or("")
            ),
            state => serde_json::to_value(state)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default(),
        }
    }
}

#[cfg(test)]
mod against_the_oracle {
    use super::oracle::{self, OldAgent};
    use super::*;

    /// A small deterministic generator, so a failure names its seed.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn pick<T: Clone>(&mut self, from: &[T]) -> T {
            from[(self.next() % from.len() as u64) as usize].clone()
        }

        fn maybe<T: Clone>(&mut self, from: &[T]) -> Option<T> {
            (!self.next().is_multiple_of(3)).then(|| self.pick(from))
        }
    }

    fn change(rng: &mut Rng) -> Change {
        match rng.next() % 6 {
            0 | 1 => {
                let mut record = serde_json::Map::new();
                let state =
                    rng.pick(&["working", "blocked", "done", "error", "idle", "paused", ""]);
                record.insert("state".into(), json!(state));
                if let Some(msg) = rng.maybe(&["approve ls", "trust this folder", "thinking"]) {
                    record.insert("msg".into(), json!(msg));
                }
                if let Some(kind) = rng.maybe(&["permission", "question"]) {
                    record.insert("kind".into(), json!(kind));
                }
                if let Some(progress) = rng.maybe(&[0u64, 40, 100]) {
                    record.insert("progress".into(), json!(progress));
                }
                if let Some(app) = rng.maybe(&["claude-code", "codex", "opencode", "mystery"]) {
                    let key = rng.pick(&["app", "effective_app"]);
                    record.insert(key.into(), json!(app));
                }
                if let Some(pid) = rng.maybe(&[10i64, 11]) {
                    record.insert("owner".into(), json!({ "pid": pid }));
                }
                if let Some(at) = rng.maybe(&["t1", "t2"]) {
                    record.insert("updated_at".into(), json!(at));
                }
                Change::Status(Value::Object(record))
            }
            2 => {
                let id = rng.pick(&["t3", "t1", "t4", "t2"]).to_owned();
                let record = rng
                    .maybe(&["working", "done"])
                    .map(|state| json!({ "state": state, "title": "sub", "msg": "m" }));
                Change::Task(id, record)
            }
            3 => Change::Cleared(
                rng.pick(&["clear", "prompt", "child_exited", "foreground", "reset"])
                    .to_owned(),
            ),
            4 => match rng.next() % 3 {
                0 => Change::Exited(rng.maybe(&[0i64, 1, 137])),
                _ => Change::Closed,
            },
            _ => Change::Foreground(
                rng.maybe(&[9i64, 10, 11, 20]),
                rng.maybe(&["zsh", "bash", "codex", "claude", "vim"])
                    .map(str::to_owned),
            ),
        }
    }

    /// The old agent as the tool reported it, plus the fields it kept to itself.
    fn old_view(old: &OldAgent) -> Value {
        let state = AgentState {
            session_id: old.session_id.clone(),
            block_id: old.block_id.clone(),
            label: old.label.clone(),
            state: old.state,
            previous_state: old.previous_state,
            kind: old.kind.clone(),
            msg: old.msg.clone(),
            app: old.app.clone(),
            progress: old.progress,
            updated_at: old.updated_at.clone(),
            exit_code: old.exit_code,
            actions: old.actions.clone(),
            tasks: old.tasks.clone(),
            resume: old.resume.clone(),
            resume_withheld: old.resume_withheld.clone(),
        };
        json!([state, old.owner_pid, old.process, old.reported])
    }

    fn new_view(agent: &Agent) -> Value {
        json!([agent.view(), agent.owner_pid, agent.process, agent.reported])
    }

    #[test]
    fn random_changes_leave_the_old_and_new_agent_alike() {
        let mut steps = 0;
        for seed in 1..=2_000u64 {
            let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
            let mut old = oracle::blank("session:s", "block:a", Some("pane".into()));
            let mut new = blank("session:s", "block:a", Some("pane".into()));
            let mut history = Vec::new();
            for _ in 0..40 {
                let change = change(&mut rng);
                history.push(change.clone());
                oracle::apply(&mut old, change.clone());
                apply(&mut new, change);
                steps += 1;
                assert_eq!(
                    old_view(&old),
                    new_view(&new),
                    "seed {seed} after {history:#?}"
                );
                assert_eq!(oracle::seen_key(&old), seen_key(&new), "seed {seed}");
            }
            // Rereading: what the watch knew, merged with a snapshot of another history.
            let mut old_snapshot = oracle::blank("session:s", "block:a", None);
            let mut new_snapshot = blank("session:s", "block:a", None);
            for _ in 0..(rng.next() % 6) {
                let change = change(&mut rng);
                oracle::apply(&mut old_snapshot, change.clone());
                apply(&mut new_snapshot, change);
            }
            old_snapshot.previous_state = None;
            new_snapshot.previous_state = None;
            assert_eq!(
                old_view(&oracle::merge_snapshot(&old, old_snapshot)),
                new_view(&merge_snapshot(&new, new_snapshot)),
                "seed {seed}, merged"
            );
        }
        assert_eq!(steps, 80_000);
    }

    #[test]
    fn a_seen_key_reads_back_the_same_as_before() {
        for key in [
            "none",
            "working",
            "done",
            "error",
            "idle",
            "exited",
            "blocked::",
            "blocked:permission:approve ls",
            "blocked::msg",
            "garbage",
        ] {
            let old = {
                // The old from_seen, on the old struct.
                let mut agent = oracle::blank("", "block:a", None);
                let text = |s: &str| (!s.is_empty()).then(|| s.to_owned());
                if let Some(rest) = key.strip_prefix("blocked:") {
                    let (kind, msg) = rest.split_once(':').unwrap_or((rest, ""));
                    agent.state = AgentStatus::Blocked;
                    agent.kind = text(kind);
                    agent.msg = text(msg);
                } else {
                    agent.state = serde_json::from_value(json!(key)).unwrap_or(AgentStatus::None);
                }
                agent.reported = agent.state != AgentStatus::None;
                agent
            };
            assert_eq!(
                old_view(&old),
                new_view(&from_seen("block:a", key)),
                "{key}"
            );
        }
    }
}
