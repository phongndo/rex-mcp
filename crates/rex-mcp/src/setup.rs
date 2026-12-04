//! `rex-mcp setup`: find the agents on this machine and add rex-mcp to each of them.

use std::collections::BTreeSet;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::Path;
use std::process::Command;

use anyhow::Result;

use crate::install::{
    Change, InstallEnv, InstallMode, InstallOptions, InstallTarget, PlanKind, PlannedInstall,
    SINGLE_TARGETS, apply_plans, plan_installs, plan_removals, resolve_bin_path,
};
use crate::prefer::{self, Preference};
use crate::rex_skill::{self, RexPiece};

pub struct SetupArgs {
    pub targets: Vec<InstallTarget>,
    pub yes: bool,
    pub dry_run: bool,
    pub remove: bool,
    pub mode: InstallMode,
    pub preset: String,
    pub bin_path: Option<String>,
    /// `--prefer-mcp`: `None` uses the choice recorded by an earlier run, or else prefers MCP.
    pub prefer_mcp: Option<bool>,
    /// `--session-naming`: `None` keeps the choice each hook already made.
    pub session_naming: Option<bool>,
}

pub fn run(args: SetupArgs) -> Result<()> {
    let env = InstallEnv::from_process()?;
    let explicit = !args.targets.is_empty();
    let targets: Vec<InstallTarget> = if args.targets.contains(&InstallTarget::All) {
        SINGLE_TARGETS.to_vec()
    } else if explicit {
        let mut targets = args.targets.clone();
        targets.sort();
        targets.dedup();
        targets
    } else {
        SINGLE_TARGETS
            .into_iter()
            .filter(|&target| env.detects(target))
            .collect()
    };
    if targets.is_empty() {
        println!("No supported agents found on this machine.");
        println!("Pass --target to configure one anyway; `rex-mcp setup --help` lists them.");
        return Ok(());
    }

    let bin_path = match args.bin_path {
        Some(path) => path,
        None => {
            let (path, warning) = resolve_bin_path(&env);
            if let Some(warning) = warning
                && !args.remove
            {
                eprintln!("warning: {warning}\n");
            }
            path
        }
    };
    if !args.remove {
        println!("rex-mcp: {bin_path}\n");
    }

    let mut plans = Vec::new();
    let mut failures = Vec::new();
    for &target in &targets {
        let opts = InstallOptions {
            target,
            mode: args.mode,
            preset: args.preset.clone(),
            bin_path: bin_path.clone(),
            env: env.clone(),
        };
        let planned = if args.remove {
            plan_removals(&opts)
        } else {
            plan_installs(&opts)
        };
        match planned {
            Ok(planned) if planned.is_empty() => {
                if explicit {
                    println!("  {:<15} not configured", target.display_name());
                }
            }
            Ok(mut planned) => plans.append(&mut planned),
            Err(err) => failures.push((target, err)),
        }
    }

    // The hook and skill point agents at rex-mcp's server, so they follow it: an agent whose
    // server entry could not be planned gets neither, nor Rex's sweep.
    let planned_targets: Vec<InstallTarget> = targets
        .iter()
        .copied()
        .filter(|target| !failures.iter().any(|(failed, _)| failed == target))
        .collect();
    // Removing rex-mcp takes its hook and skill too, so no hook is left pointing at it.
    let recorded = prefer::recorded_choice(&env);
    let preference = if args.remove {
        Preference::Off
    } else {
        Preference::resolve(args.prefer_mcp, recorded)
    };
    // Only an explicit choice is remembered, and only once it has been carried out.
    let record = args.prefer_mcp.filter(|_| !args.remove && !args.dry_run);
    // Rex's own uninstaller knows every place Rex's skill and hook have lived, older copies
    // included. Asking it first lets rex-mcp's hook and skill record that they took the place
    // of what it finds, so turning the preference off gives it back.
    let mut rex_agents: Vec<&str> = if preference == Preference::On {
        planned_targets
            .iter()
            .filter_map(|&target| prefer::rex_agent(target, &env))
            .collect()
    } else {
        Vec::new()
    };
    let mut rex_note = None;
    let mut rex_note_guarded = Vec::new();
    if !rex_agents.is_empty() && !env.on_path("rex") {
        rex_note = Some(
            "rex isn't on your PATH, so setup couldn't have Rex remove any other copies of its \
             own skill and hook, such as older ones."
                .to_owned(),
        );
        rex_agents.clear();
    }
    let rex_pieces = if rex_agents.is_empty() {
        Vec::new()
    } else {
        rex_skill::remove("rex", &rex_agents, true).unwrap_or_else(|err| {
            rex_note = Some(format!(
                "Rex could not list its own skill and hook, so setup leaves any it has \
                 elsewhere, such as older copies: {err:#}"
            ));
            Vec::new()
        })
    };
    // Rex's uninstaller takes any hook that runs its command, so a hook of the user's that does
    // that and more would go too. Setup counts none of it as Rex's and has Rex sweep nothing
    // for that agent.
    let guarded = if rex_pieces.is_empty() {
        Vec::new()
    } else {
        prefer::user_hooks_rex_would_take(&planned_targets, &bin_path, &env)
    };
    let rex_pieces: Vec<RexPiece> = rex_pieces
        .into_iter()
        .filter(|piece| {
            piece.kind != "hook" || !guarded.iter().any(|(_, path)| same_file(path, &piece.path))
        })
        .collect();
    for (agent, path) in &guarded {
        rex_note_guarded.push(format!(
            "Rex's own uninstaller would also take the hook in {} that runs Rex's hook command \
             with others, so setup didn't have Rex remove anything for {agent}.",
            display_path(path, &env.home)
        ));
        rex_agents.retain(|rex_agent| rex_agent != agent);
    }
    let rex_found: Vec<String> = rex_pieces
        .iter()
        .flat_map(|piece| piece.agents.iter().cloned())
        .collect();
    let mut prefer = prefer::plan(
        &planned_targets,
        preference,
        args.session_naming,
        &bin_path,
        &env,
        &rex_found,
    );
    prefer.notes.extend(rex_note);
    prefer.notes.append(&mut rex_note_guarded);
    if args.session_naming.is_some() && !prefer.plans.iter().any(|p| p.kind == PlanKind::Hook) {
        prefer.notes.push(
            "--session-naming sets what rex-mcp's hook asks, and no agent has that hook. \
             Add it with --prefer-mcp."
                .to_owned(),
        );
    }
    plans.append(&mut prefer.plans);
    failures.extend(std::mem::take(&mut prefer.failures));
    // Once rex-mcp's hook and skill are written, Rex removes whatever of its own is left, for
    // the agents setup could plan.
    let failed: Vec<&str> = failures
        .iter()
        .filter_map(|(target, _)| prefer::rex_agent(*target, &env))
        .collect();
    let swept: Vec<&str> = rex_agents
        .iter()
        .copied()
        .filter(|agent| !failed.contains(agent))
        .collect();
    // What Rex removes beyond the pieces rex-mcp's own edits replace.
    let rex_left: Vec<&RexPiece> = rex_pieces
        .iter()
        .filter(|piece| {
            piece
                .agents
                .iter()
                .any(|agent| swept.contains(&agent.as_str()))
        })
        .filter(|piece| !plans.iter().any(|plan| replaces(plan, piece)))
        .collect();
    // Rex is asked to remove only when it has something left that setup shows.
    let rex_sweep = if rex_left.is_empty() {
        Vec::new()
    } else {
        swept
    };
    // `--prefer-mcp=false` hands the agents back to Rex; `--remove` only says how.
    let restore = prefer.restore_commands();
    let run_restore = !restore.is_empty() && !args.remove && env.on_path("rex");

    for plan in &plans {
        println!(
            "  {:<15} {:<10} {}{}",
            plan.target.display_name(),
            change_label(plan),
            display_path(&plan.path, &env.home),
            match plan.kind {
                PlanKind::Server => "",
                PlanKind::Hook => " (SessionStart hook)",
                PlanKind::Skill => " (rex skill)",
            },
        );
    }
    for piece in &rex_left {
        println!(
            "  {:<15} {:<10} {} (Rex's {})",
            "Rex",
            "remove",
            display_path(&piece.path, &env.home),
            rex_piece_name(piece),
        );
    }
    for args in restore.iter().filter(|_| run_restore) {
        println!("  {:<15} {:<10} rex {}", "Rex", "restore", args.join(" "));
    }
    for (target, err) in &failures {
        println!("  {:<15} {:<10} {err:#}", target.display_name(), "skipped");
    }
    for note in &prefer.notes {
        println!("\nnote: {note}");
    }
    let by_default = preference == Preference::On
        && args.prefer_mcp.is_none()
        && plans.iter().any(|plan| {
            plan.kind != PlanKind::Server && matches!(plan.change, Change::Add | Change::Update)
        });
    if by_default {
        println!(
            "\nThe SessionStart hook and rex skill point agents at the rex MCP server, and take \
             the place of any Rex installed, which teach the rex CLI. To leave them out, run \
             setup with --prefer-mcp=false instead; setup remembers that."
        );
    }
    if !explicit {
        let missing: Vec<_> = SINGLE_TARGETS
            .into_iter()
            .filter(|target| !targets.contains(target))
            .map(InstallTarget::id)
            .collect();
        if !missing.is_empty() {
            println!("\nNot found: {}", missing.join(", "));
            println!("Pass --target <name> to configure one anyway.");
        }
    }

    let pending: Vec<PlannedInstall> = plans
        .into_iter()
        .filter(|plan| plan.change != Change::Unchanged)
        .collect();
    if pending.is_empty() && rex_left.is_empty() {
        println!("\nNothing to change.");
        if let Some(choice) = record {
            remember(&env, choice);
        }
        return finish(failures.is_empty());
    }

    if args.dry_run {
        for plan in pending.iter().filter(|plan| plan.change != Change::Remove) {
            let what = match plan.kind {
                PlanKind::Server => format!("{} mode", plan.resolved_mode),
                PlanKind::Hook => "SessionStart hook".to_owned(),
                PlanKind::Skill => "rex skill".to_owned(),
            };
            println!(
                "\n# {} ({what})\n{}",
                display_path(&plan.path, &env.home),
                plan.snippet.trim_end()
            );
        }
        println!("\nDry run: nothing was changed.");
        return finish(failures.is_empty());
    }

    if !args.yes {
        let question = if args.remove {
            "\nRemove rex-mcp from these agents? [Y/n] "
        } else {
            "\nApply these changes? [Y/n] "
        };
        match confirm(question)? {
            Some(true) => {}
            Some(false) => {
                println!("Nothing was changed.");
                return Ok(());
            }
            None => {
                println!("\nNot running in a terminal. Run `rex-mcp setup --yes` to apply.");
                // Nothing was written, but an agent that could not be planned still failed.
                return finish(failures.is_empty());
            }
        }
    }

    apply_plans(&pending)?;
    if let Some(choice) = record {
        remember(&env, choice);
    }
    let verb = if args.remove {
        "Removed from"
    } else {
        "Configured"
    };
    let count = pending
        .iter()
        .map(|plan| plan.target)
        .collect::<BTreeSet<_>>()
        .len();
    if count > 0 {
        println!(
            "\n✓ {verb} {count} agent{}.",
            if count == 1 { "" } else { "s" }
        );
    }
    if !rex_sweep.is_empty() {
        remove_rex_leftovers(&rex_sweep, &rex_left, &env.home);
    }
    let mut ok = failures.is_empty();
    if run_restore {
        for rex_args in &restore {
            ok &= restore_rex(rex_args);
        }
    } else if !restore.is_empty() {
        println!("\nTo give these agents Rex's own skill and hook back, run:");
        for rex_args in &restore {
            println!("  rex {}", rex_args.join(" "));
        }
    }
    if !args.remove {
        print_notes(&pending);
    }
    finish(ok)
}

fn remember(env: &InstallEnv, prefer_mcp: bool) {
    if let Err(err) = prefer::record_choice(env, prefer_mcp) {
        eprintln!("warning: could not record --prefer-mcp={prefer_mcp}: {err:#}");
    }
}

/// Whether applying `plan` replaces Rex's `piece`: it rewrites the file that holds it.
fn replaces(plan: &PlannedInstall, piece: &RexPiece) -> bool {
    let holder = match (plan.kind, piece.kind.as_str()) {
        (PlanKind::Hook, "hook") => Some(plan.path.as_path()),
        (PlanKind::Skill, "skill") => plan.path.parent(),
        _ => None,
    };
    plan.change == Change::Update && holder.is_some_and(|holder| same_file(holder, &piece.path))
}

/// Whether two paths name the same file, through any links.
fn same_file(a: &Path, b: &Path) -> bool {
    let real = |path: &Path| std::fs::canonicalize(path).unwrap_or_else(|_| path.to_owned());
    real(a) == real(b)
}

fn rex_piece_name(piece: &RexPiece) -> &'static str {
    if piece.kind == "hook" {
        "SessionStart hook"
    } else {
        "rex skill"
    }
}

/// Runs `rex skill remove`, which leaves rex-mcp's hook and skill and takes what remains of Rex's.
/// Rex removes whatever it finds when it runs, so it runs only if that is still no more than
/// the `shown` pieces the user agreed to.
fn remove_rex_leftovers(agents: &[&str], shown: &[&RexPiece], home: &Path) {
    let command = format!(
        "rex skill remove {}",
        agents
            .iter()
            .map(|agent| format!("--agent {agent}"))
            .collect::<Vec<_>>()
            .join(" ")
    );
    let unshown: Vec<String> = match rex_skill::remove("rex", agents, true) {
        Ok(pieces) => pieces
            .iter()
            .filter(|piece| !shown.iter().any(|seen| seen.path == piece.path))
            .map(|piece| display_path(&piece.path, home))
            .collect(),
        Err(err) => {
            eprintln!(
                "warning: Rex's own skill and hook may remain: {err:#}\nRun `{command}` to \
                 remove them."
            );
            return;
        }
    };
    if !unshown.is_empty() {
        eprintln!(
            "warning: Rex now finds more of its own than setup showed ({}), so setup had it \
             remove nothing.\nRun `{command}` to remove all of it.",
            unshown.join(", ")
        );
        return;
    }
    match rex_skill::remove("rex", agents, false) {
        Ok(pieces) if pieces.is_empty() => {}
        Ok(pieces) => {
            println!("\nRex removed its own:");
            for piece in pieces {
                println!(
                    "  {} ({})",
                    display_path(&piece.path, home),
                    rex_piece_name(&piece)
                );
            }
        }
        Err(err) => {
            eprintln!(
                "warning: Rex's own skill and hook may remain: {err:#}\nRun `{command}` to \
                 remove them."
            );
        }
    }
}

/// Runs `rex skill setup` to give the agents Rex's own skill and hook back.
fn restore_rex(args: &[String]) -> bool {
    println!(
        "\nGiving the agents Rex's own skill and hook back: rex {}",
        args.join(" ")
    );
    match Command::new("rex").args(args).status() {
        Ok(status) if status.success() => true,
        Ok(status) => {
            eprintln!("warning: `rex {}` exited with {status}", args.join(" "));
            false
        }
        Err(err) => {
            eprintln!("warning: could not run `rex {}`: {err}", args.join(" "));
            false
        }
    }
}

fn finish(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        anyhow::bail!("some agents could not be configured")
    }
}

fn change_label(plan: &PlannedInstall) -> &'static str {
    match plan.change {
        Change::Add => "add",
        Change::Update => "update",
        Change::Remove => "remove",
        Change::Unchanged => "up to date",
    }
}

pub(crate) fn display_path(path: &Path, home: &Path) -> String {
    match path.strip_prefix(home) {
        Ok(rest) => format!("~/{}", rest.display()),
        Err(_) => path.display().to_string(),
    }
}

/// Asks a yes/no question on the terminal. Returns `None` when there is no terminal to ask.
fn confirm(question: &str) -> Result<Option<bool>> {
    let answer = if io::stdin().is_terminal() {
        print!("{question}");
        io::stdout().flush()?;
        let mut line = String::new();
        io::stdin().lock().read_line(&mut line)?;
        line
    } else {
        // `curl … | sh` leaves stdin attached to the script, but the terminal is still there.
        let Ok(tty) = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
        else {
            return Ok(None);
        };
        let mut writer = &tty;
        write!(writer, "{question}")?;
        writer.flush()?;
        let mut line = String::new();
        io::BufReader::new(&tty).read_line(&mut line)?;
        line
    };
    let answer = answer.trim().to_ascii_lowercase();
    Ok(Some(answer.is_empty() || answer == "y" || answer == "yes"))
}

fn print_notes(plans: &[PlannedInstall]) {
    println!("Restart any agent that is already running to load rex-mcp.");
    if plans.iter().any(|plan| {
        plan.kind == PlanKind::Hook
            && plan.target == InstallTarget::Codex
            && plan.change != Change::Remove
    }) {
        println!(
            "\nCodex asks before it runs a new or changed hook. Approve rex-mcp's with /hooks in Codex."
        );
    }
    let gui: Vec<_> = plans
        .iter()
        .filter(|plan| plan.target.is_gui())
        .map(|plan| plan.target.display_name())
        .collect();
    if !gui.is_empty() {
        let names = match gui.split_last() {
            Some((last, [])) => (*last).to_owned(),
            Some((last, rest)) => format!("{} and {last}", rest.join(", ")),
            None => String::new(),
        };
        println!(
            "\n{names} usually start{} from the Dock or a launcher, outside any Rex pane. \
             rex-mcp still reaches your Rex server there, but it can't tell which pane you're in.",
            if gui.len() == 1 { "s" } else { "" }
        );
    }
    if plans
        .iter()
        .any(|plan| plan.target == InstallTarget::Opencode)
    {
        println!(
            "\nOpenCode starts MCP servers from a shared background service, so rex-mcp sees the \
             pane that started the service. Run `opencode --standalone` inside Rex panes."
        );
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn planned(kind: PlanKind, path: PathBuf, change: Change) -> PlannedInstall {
        PlannedInstall {
            target: InstallTarget::Claude,
            kind,
            harness: "claude",
            path,
            resolved_mode: "",
            updated_content: String::new(),
            snippet: String::new(),
            change,
            delete: false,
            original_digest: None,
        }
    }

    fn piece(kind: &str, path: PathBuf) -> RexPiece {
        RexPiece {
            agents: vec!["claude".to_owned()],
            kind: kind.to_owned(),
            path,
        }
    }

    /// Rex lists a skill by its directory and a hook by its settings file. Only rewriting
    /// that file, through any link, replaces what Rex would remove.
    #[test]
    fn a_plan_replaces_the_rex_piece_in_the_file_it_rewrites() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().canonicalize().unwrap();
        let shared = home.join(".agents/skills/rex");
        std::fs::create_dir_all(&shared).unwrap();
        std::fs::create_dir_all(home.join(".claude/skills")).unwrap();
        let linked = home.join(".claude/skills/rex");
        std::os::unix::fs::symlink(&shared, &linked).unwrap();
        let settings = home.join(".claude/settings.json");

        let hook = planned(PlanKind::Hook, settings.clone(), Change::Update);
        assert!(replaces(&hook, &piece("hook", settings.clone())));
        assert!(!replaces(&hook, &piece("skill", settings.clone())));

        let skill = planned(PlanKind::Skill, shared.join("SKILL.md"), Change::Update);
        assert!(replaces(&skill, &piece("skill", shared.clone())));
        // Claude's skill directory links to the shared one.
        assert!(replaces(&skill, &piece("skill", linked)));
        assert!(!replaces(
            &skill,
            &piece("skill", home.join(".codex/skills/rex"))
        ));
        assert!(!replaces(&skill, &piece("hook", settings.clone())));

        // A plan that adds or leaves a file found nothing of Rex's in it to replace.
        for change in [Change::Add, Change::Unchanged] {
            let hook = planned(PlanKind::Hook, settings.clone(), change);
            assert!(!replaces(&hook, &piece("hook", settings.clone())));
        }
        let server = planned(PlanKind::Server, settings.clone(), Change::Update);
        assert!(!replaces(&server, &piece("hook", settings)));
    }
}
