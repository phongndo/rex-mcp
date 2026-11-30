//! `rex-mcp setup`: find the agents on this machine and add rex-mcp to each of them.

use std::io::{self, BufRead, IsTerminal, Write};
use std::path::Path;

use anyhow::Result;

use crate::install::{
    Change, InstallEnv, InstallMode, InstallOptions, InstallTarget, PlannedInstall, SINGLE_TARGETS,
    apply_plans, plan_installs, plan_removals, resolve_bin_path,
};

pub struct SetupArgs {
    pub targets: Vec<InstallTarget>,
    pub yes: bool,
    pub dry_run: bool,
    pub remove: bool,
    pub mode: InstallMode,
    pub preset: String,
    pub bin_path: Option<String>,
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

    for plan in &plans {
        println!(
            "  {:<15} {:<10} {}",
            plan.target.display_name(),
            change_label(plan),
            display_path(&plan.path, &env.home),
        );
    }
    for (target, err) in &failures {
        println!("  {:<15} {:<10} {err:#}", target.display_name(), "skipped");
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
    if pending.is_empty() {
        println!("\nNothing to change.");
        return finish(failures.is_empty());
    }

    if args.dry_run {
        if !args.remove {
            for plan in &pending {
                println!(
                    "\n# {} ({} mode)\n{}",
                    display_path(&plan.path, &env.home),
                    plan.resolved_mode,
                    plan.snippet.trim_end()
                );
            }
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
    let verb = if args.remove {
        "Removed from"
    } else {
        "Configured"
    };
    let count = pending.len();
    println!(
        "\n✓ {verb} {count} agent{}.",
        if count == 1 { "" } else { "s" }
    );
    if !args.remove {
        print_notes(&pending);
    }
    finish(failures.is_empty())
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

fn display_path(path: &Path, home: &Path) -> String {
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
