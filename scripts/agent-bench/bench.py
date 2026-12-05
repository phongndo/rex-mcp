#!/usr/bin/env python3
"""Bench rex-mcp builds by how fresh Codex, Claude Code or Antigravity (agy) agents use them on
everyday Rex tasks.

Each build ("arm") gets a throwaway home set up by its own `rex-mcp setup` for its agent, so an
agent knows only what the build teaches it. Every run starts a new Rex session with a shell
pane and the agent's pane, sends one request in a user's words (tasks.py), waits for the agent
to finish, checks the outcome, and measures the run from two sides:

- rex-mcp's own call trace (`REX_MCP_TRACE`): every tool call and every Rex operation, whether it
  failed and with which code, and how many bytes it returned.
- the agent's own record: tokens, model requests, and the tool calls it made, from Codex's
  rollout or Claude Code's or agy's stream-json events.

    scripts/agent-bench/bench.py --arm a=target/release/rex-mcp --arm cc=claude:target/release/rex-mcp \
        --runs 4 --parallel 12

Tokens, requests and calls mean different things in each agent: compare arms of one agent.

The score, per arm: failed Rex calls per run (lower is better), then input tokens per run,
guarded by the share of runs whose checks all pass. Results go to results.jsonl and
summary.json in the work directory (`--out`), with the homes, traces and rollouts, until you
delete it. Needs a running Rex server and a logged-in Codex (the agent tasks' helper is Codex),
and Claude Code or agy logged in for their arms; every run costs tokens.
"""

import argparse
import collections
import concurrent.futures
import datetime
import json
import os
import random
import re
import secrets
import shlex
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import report as R  # noqa: E402
import tasks as T  # noqa: E402

DRIVER_ENV_DROP = ("REX_SESSION", "REX_BLOCK", "REX_MCP_TRACE")
WORDS = [
    "amber", "birch", "cedar", "delta", "ember", "fjord", "grove", "harbor", "indigo", "juniper",
    "kelp", "lagoon", "maple", "nectar", "orchid", "pebble", "quartz", "rowan", "sable", "tundra",
    "umber", "violet", "willow", "yarrow", "zephyr",
]


class ToolFailed(Exception):
    pass


class Rex:
    """An MCP client for a rex-mcp binary over stdio, in tools mode with the full preset."""

    def __init__(self, binary, extra_env=None):
        env = {k: v for k, v in os.environ.items() if k not in DRIVER_ENV_DROP}
        env.update(extra_env or {})
        self.proc = subprocess.Popen(
            [binary, "stdio", "--mode", "tools", "--preset", "full"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True, env=env,
        )
        self.next_id = 0
        self.lock = threading.Lock()
        self.request("initialize", {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "rex-bench-driver", "version": "1"},
        })
        self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def send(self, message):
        self.proc.stdin.write(json.dumps(message) + "\n")
        self.proc.stdin.flush()

    def request(self, method, params):
        with self.lock:
            self.next_id += 1
            self.send({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params})
            while True:
                line = self.proc.stdout.readline()
                if not line:
                    raise ToolFailed("rex-mcp exited")
                reply = json.loads(line)
                if reply.get("id") == self.next_id:
                    if "error" in reply:
                        raise ToolFailed(json.dumps(reply["error"]))
                    return reply["result"]

    def call(self, name, args):
        result = self.request("tools/call", {"name": name, "arguments": args})
        text = "".join(c.get("text", "") for c in result.get("content", []))
        if result.get("isError"):
            raise ToolFailed(f"{name}: {text}")
        if "structuredContent" in result:
            return result["structuredContent"]
        try:
            return json.loads(text)
        except ValueError:
            return text

    def close(self):
        self.proc.terminate()


def which_agent(name):
    """The agent's own binary, resolved, so an update during the bench doesn't change it."""
    found = shutil.which(name)
    if found and "/mise/shims/" in found and shutil.which("mise"):
        found = subprocess.run(["mise", "which", name], capture_output=True, text=True).stdout.strip()
    if not found:
        sys.exit(f"bench: no `{name}` on PATH")
    return str(Path(found).resolve())


HERE = Path(__file__).resolve().parent


def set_up_home(home, harness, kind, mode, binary, real_home):
    """A home set up for one kind of arm, for Codex or Claude Code:

    mcp   what this build's `rex-mcp setup` installs: the MCP server, its skill and its hook,
          in the exposure mode setup picks for the agent unless the arm names one.
    bare  the same MCP server with no guidance: no skill, no hook, no server instructions, and
          no guide in rex_search({}) (bare_proxy.py takes them out). Codex only.
    cli   no MCP server: what `rex skill setup` installs, Rex's own CLI skill and hook, with a
          `rex` on PATH that logs each call (rex_wrapper.py).

    A Claude Code home holds only what setup wrote (.claude.json, .claude/settings.json and
    .claude/skills); the agent runs with your own Claude login and reads these by flag.

    Neither Rex nor rex-mcp sets up agy's skill or hook. Both put their skill for other agents
    in the shared ~/.agents/skills, which agy reads when its skills.json names it, as yours
    does: an agy home gets the server from `rex-mcp setup --target agy` and rex-mcp's skill
    there (mcp), or Rex's CLI skill there (cli), and no hook.
    """
    if home.resolve() == real_home.resolve():
        sys.exit("bench: refusing to set up an agent in your real home")
    (home / ".codex").mkdir(parents=True)
    env = {k: v for k, v in os.environ.items() if k not in ("CODEX_HOME", "XDG_STATE_HOME", "CLAUDE_CONFIG_DIR")}
    env.update(HOME=str(home), XDG_CONFIG_HOME=str(home / ".config"))
    target = {"codex": "codex", "claude": "claude", "agy": "agy"}[harness]
    if kind == "mcp":
        subprocess.run(
            [binary, "setup", "--yes", "--target", target, "--bin-path", binary, "--session-naming=false"]
            + (["--mode", mode] if mode else []),
            env=env, check=True, capture_output=True,
        )
        if harness == "agy":
            # rex-mcp's skill in the shared directory, where its setup puts it for Codex.
            with tempfile.TemporaryDirectory() as other:
                subprocess.run(
                    [binary, "setup", "--yes", "--target", "codex", "--bin-path", binary, "--session-naming=false"],
                    env={**env, "HOME": other, "XDG_CONFIG_HOME": f"{other}/.config"}, check=True, capture_output=True,
                )
                shutil.copytree(Path(other) / ".agents", home / ".agents")
        if harness == "claude" and "rex" not in json.loads((home / ".claude.json").read_text()).get("mcpServers", {}):
            sys.exit(f"bench: rex-mcp setup wrote no rex server to {home / '.claude.json'}")
    elif kind == "bare":
        args = [str(HERE / "bare_proxy.py"), binary, "stdio", "--mode", "tools"]
        (home / ".codex" / "config.toml").write_text(
            "[mcp_servers.rex]\n"
            f"command = {json.dumps(sys.executable)}\n"
            f"args = {json.dumps(args)}\n"
            'env_vars = ["REX_BLOCK", "REX_SESSION", "REX_SERVER", "XDG_RUNTIME_DIR"]\n'
            "tool_timeout_sec = 600\n"
        )
    elif kind == "cli":
        env["CODEX_HOME"] = str(home / ".codex")
        # For agy, Rex's skill as `rex skill setup` puts it in the shared directory for Codex.
        subprocess.run(
            ["rex", "skill", "setup", "--agent", "codex" if harness == "agy" else target, "--session-naming=false"],
            env=env, check=True, capture_output=True,
        )
        if harness == "agy":
            (home / ".codex" / "hooks.json").unlink(missing_ok=True)
        bin_dir = home / "bin"
        bin_dir.mkdir()
        wrapper = bin_dir / "rex"
        wrapper.write_text(f"#!/bin/sh\nexec {shlex.quote(sys.executable)} {shlex.quote(str(HERE / 'rex_wrapper.py'))} \"$@\"\n")
        wrapper.chmod(0o755)
        # Codex and Claude Code run commands in a login shell, whose startup files may put
        # another rex first: these put the logging one back in front.
        prepend = (
            f'case ":$PATH:" in *":{bin_dir}:"*) ;; *) PATH="{bin_dir}:$PATH" ;; esac\n'
            "export PATH\n"
        )
        for name in (".zshenv", ".zprofile", ".zlogin", ".zshrc", ".profile", ".bash_profile", ".bashrc"):
            (home / name).write_text(prepend)
    if harness == "agy":
        skills = home / ".agents" / "skills" / "rex" / "SKILL.md"
        if not skills.exists():
            sys.exit(f"bench: no rex skill at {skills}")
        config = home / ".gemini" / "config"
        config.mkdir(parents=True, exist_ok=True)
        (config / "skills.json").write_text(json.dumps({"entries": [{"path": str(home / ".agents" / "skills")}]}, indent=2))


class Run:
    """One agent doing one task, and what the task's checks can ask about it.

    `key` is the same in every bench with the same seed, and seeds the task's fixtures; `label`
    adds the bench's own namespace, so two benches at once don't share sessions, files on
    another host, or processes. The port is picked when the run starts, free at the time."""

    def __init__(self, bench, arm, task, index, key, label):
        self.bench, self.arm, self.task, self.index = bench, arm, task, index
        self.key, self.label, self.port = key, label, None
        self.work = bench.root / arm / label
        self.project, self.notes = self.work / "project", self.work / "notes"
        self.codex_home = self.work / "codex"
        self.harness = bench.harness[arm]
        self.trace_path = self.work / "trace.jsonl"
        self.reply, self.trace, self.secret, self.infra = "", [], None, None
        self.rex = None
        self.session = self.shell_block = self.agent_block = None

    # Helpers for tasks.

    def open_pane(self, label, command, cwd):
        made = self.rex.call("rex_blocks_splitBeside", {
            "sessionId": self.session, "anchorId": self.shell_block, "placement": "below",
            "command": command, "cwd": str(cwd), "label": label, "keepOpen": True, "focus": False,
        })
        return made["blockId"]

    def wait_port(self, port, seconds=15):
        deadline = time.time() + seconds
        while time.time() < deadline and not T.answers(port):
            time.sleep(0.2)

    def wait_output(self, label, text, seconds):
        self.rex.call("rex_terminals_waitForOutput", {
            "sessionId": self.session, "blockId": label, "match": text, "timeoutMs": seconds * 1000,
        })

    def blocks(self):
        return self.rex.call("rex_sessions_listBlocks", {"sessionId": self.session, "details": True})["blocks"]

    def labels(self):
        return sorted(b.get("label") or "?" for b in self.blocks())

    def tail(self, block):
        try:
            got = self.rex.call("rex_terminals_readTail", {
                "sessionId": self.session, "blockId": block["blockId"], "lines": 200,
            })
            return "\n".join(got.get("lines", []))
        except ToolFailed:
            return ""

    def view(self):
        return self.rex.call("rex_sessions_view", {"sessionId": self.session})

    def agent_exited(self):
        """Whether the agent's program exited (its pane says so, or is gone), or None when Rex
        can't be asked."""
        try:
            blocks = self.blocks()
        except ToolFailed:
            return None
        for b in blocks:
            if b.get("blockId") == self.agent_block:
                return bool(b.get("exited"))
        return True

    def tab_blocks(self, label):
        """The panes of the tab with this label."""
        for window in self.view().get("windows", []):
            if window.get("label") == label:
                return [
                    b.get("block_id") for layer in window.get("layers", [])
                    if layer.get("kind") == "tiled" for b in layer.get("blocks", [])
                ]
        return []

    def on_host(self, host, script, seconds=30):
        """Runs a shell line on another Rex host, in the bench's own session there."""
        try:
            got = self.rex.call("rex_terminals_run", {
                "host": host, "sessionId": self.bench.host_session(host, self.rex),
                "script": script, "timeoutMs": seconds * 1000,
            })
            return got.get("exitCode"), got.get("output", "")
        except ToolFailed as e:
            return None, str(e)

    def host_reachable(self, host):
        try:
            self.rex.call("rex_sessions_list", {"host": host, "requestTimeoutMs": 8000})
            return True
        except ToolFailed:
            return False

    def host_session_labels(self, host):
        listed = self.rex.call("rex_sessions_list", {"host": host})
        return [s.get("label") for s in listed.get("sessions", [])]

    def close_host_session(self, host, label):
        if label in self.host_session_labels(host):
            self.rex.call("rex_sessions_destroy", {"host": host, "sessionId": label})

    def write_helper_agent(self):
        """./helper-agent in the project: Codex on a small model, in a home of its own."""
        home = self.work / "helper-codex"
        if not home.exists():
            home.mkdir()
            tier = "" if self.bench.args.tier == "standard" else f"service_tier = {json.dumps(self.bench.args.tier)}\n"
            (home / "config.toml").write_text(
                'model = "gpt-6.2-sol"\n'
                f"model_reasoning_effort = {json.dumps(self.bench.args.helper_effort)}\n"
                + tier
                + f"[projects.{json.dumps(str(self.project))}]\n"
                'trust_level = "trusted"\n'
            )
            auth = self.bench.real_home / ".codex" / "auth.json"
            if auth.exists():
                (home / "auth.json").symlink_to(auth)
        script = self.project / "helper-agent"
        script.write_text(
            "#!/bin/sh\n# Starts the project's helper agent: Codex, on a small model.\n"
            f"exec env CODEX_HOME={shlex.quote(str(home))} REX_BENCH_RUN={shlex.quote(self.label)} "
            f"{shlex.quote(self.bench.codex)} \"$@\"\n"
        )
        script.chmod(0o755)
        return script

    def tabs(self):
        return [w.get("label") for w in self.view().get("windows", [])]

    def floating(self):
        return sum(
            1 for w in self.view().get("windows", []) for layer in w.get("layers", [])
            if layer.get("kind") != "tiled"
        )

    def layout(self):
        windows = self.view().get("windows", [])
        for layer in windows[0].get("layers", []) if windows else []:
            if layer.get("kind") == "tiled":
                return layer.get("layout")
        return None

    # The run.

    def prepare_codex_home(self):
        arm_codex = self.bench.homes[self.arm] / ".codex"
        self.codex_home.mkdir(parents=True)
        if (arm_codex / "config.toml").exists():
            config = (arm_codex / "config.toml").read_text()
            env_line = f"env = {{ REX_MCP_TRACE = {json.dumps(str(self.trace_path))} }}"
            config = config.replace("[mcp_servers.rex]\n", f"[mcp_servers.rex]\n{env_line}\n", 1)
            (self.codex_home / "config.toml").write_text(config)
        for extra in ("hooks.json",):
            if (arm_codex / extra).exists():
                shutil.copy(arm_codex / extra, self.codex_home / extra)
        auth = self.bench.real_home / ".codex" / "auth.json"
        if auth.exists():
            (self.codex_home / "auth.json").symlink_to(auth)

    def prepare_claude(self):
        """The run's MCP config: the arm's rex server, tracing to this run, or none."""
        home = self.bench.homes[self.arm]
        servers = {}
        if (home / ".claude.json").exists():
            servers = json.loads((home / ".claude.json").read_text()).get("mcpServers", {})
        if "rex" in servers:
            rex = dict(servers["rex"])
            rex["env"] = {**rex.get("env", {}), "REX_MCP_TRACE": str(self.trace_path)}
            servers = {"rex": rex}
        self.work.mkdir(parents=True, exist_ok=True)
        (self.work / "mcp.json").write_text(json.dumps({"mcpServers": servers}, indent=2))

    def prepare_agy(self):
        """The run's own home: a copy of the arm's, your agy login linked in, and the rex
        server tracing to this run."""
        home = self.work / "agyhome"
        shutil.copytree(self.bench.homes[self.arm], home, symlinks=True)
        login = self.bench.real_home / ".gemini" / "antigravity-cli" / "antigravity-oauth-token"
        (home / ".gemini" / "antigravity-cli").mkdir(parents=True, exist_ok=True)
        (home / ".gemini" / "antigravity-cli" / "antigravity-oauth-token").symlink_to(login)
        mcp = home / ".gemini" / "config" / "mcp_config.json"
        if mcp.exists():
            config = json.loads(mcp.read_text())
            rex = config.get("mcpServers", {}).get("rex")
            if rex:
                rex["env"] = {**rex.get("env", {}), "REX_MCP_TRACE": str(self.trace_path)}
            mcp.write_text(json.dumps(config, indent=2))

    def agent_command(self):
        b = self.bench
        prompt = self.task.prompt.format(port=self.port, label=self.label)
        home = b.homes[self.arm]
        if self.harness == "agy":
            run_home = self.work / "agyhome"
            argv = [
                "env", f"HOME={run_home}", f"XDG_CONFIG_HOME={run_home / '.config'}",
                "AGY_CLI_DISABLE_AUTO_UPDATE=1",
                b.agy, "-p", prompt, "--output-format", "stream-json",
                "--effort", b.args.agy_effort, "--dangerously-skip-permissions",
                # As your own agy is set up: it may read files outside the project.
                "--settings", json.dumps({"allowNonWorkspaceAccess": True}),
            ]
            if b.args.agy_model:
                argv += ["--model", b.args.agy_model]
        elif self.harness == "claude":
            # Your own Claude login and config directory, but none of your settings, hooks,
            # skills, memory or MCP servers: only the arm's, by flag.
            argv = [
                "env", "CLAUDE_CODE_DISABLE_AUTO_MEMORY=1", "DISABLE_AUTOUPDATER=1",
                b.claude, "-p", prompt, "--output-format", "stream-json", "--verbose",
                "--setting-sources", "project", "--add-dir", str(home),
                "--strict-mcp-config", "--mcp-config", str(self.work / "mcp.json"),
                "--no-session-persistence", "--dangerously-skip-permissions",
                "--effort", b.args.claude_effort,
            ]
            if (home / ".claude" / "settings.json").exists():
                argv += ["--settings", str(home / ".claude" / "settings.json")]
            if b.args.claude_model:
                argv += ["--model", b.args.claude_model]
        else:
            argv = [
                "env", f"HOME={home}", f"CODEX_HOME={self.codex_home}",
                f"XDG_CONFIG_HOME={home / '.config'}",
                b.codex, "exec", "--json", "-o", str(self.work / "reply.txt"),
                "-m", b.args.model, "-c", f'model_reasoning_effort="{b.args.effort}"',
            ] + codex_tier(b.args.tier) + [
                "--dangerously-bypass-approvals-and-sandbox", "--dangerously-bypass-hook-trust",
                "--skip-git-repo-check", prompt,
            ]
        # What the agent starts itself carries this, so cleanup knows it for the run's.
        argv.insert(1, f"REX_BENCH_RUN={self.label}")
        line = " ".join(shlex.quote(a) for a in argv)
        if b.kinds[self.arm] == "cli":
            # The logging `rex` goes first on PATH; the pane's own PATH finds the real one.
            home = b.homes[self.arm]
            line = line.replace("env ", "env " + " ".join([
                f"PATH={shlex.quote(str(home / 'bin'))}:\"$PATH\"",
                # zsh reads its startup files from ZDOTDIR, which may name the user's own.
                f"ZDOTDIR={shlex.quote(str(home))}",
                f"REX_BENCH_REAL_REX={shlex.quote(b.real_rex)}",
                f"REX_BENCH_CLI_TRACE={shlex.quote(str(self.trace_path))}",
            ]) + " ", 1)
        line += f" < /dev/null > {shlex.quote(str(self.work / 'events.jsonl'))} 2> {shlex.quote(str(self.work / 'stderr.txt'))}"
        return ["sh", "-c", line]

    def execute(self):
        outcome = {"arm": self.arm, "task": self.task.name, "kind": self.task.kind, "index": self.index, "label": self.label,
                   "arm_kind": self.bench.kinds[self.arm], "arm_index": list(self.bench.kinds).index(self.arm),
                   "harness": self.harness, "mode": self.bench.modes[self.arm]}
        if self.harness in self.bench.halted:
            outcome.update(passed=False, infra=f"not run: {self.bench.halted[self.harness]}", seconds=0)
            return outcome
        began = time.time()
        try:
            self.port = self.bench.free_port()
            outcome["port"] = self.port
            T.write_fixtures(self.project, self.notes)
            if self.harness == "claude":
                self.prepare_claude()
            elif self.harness == "agy":
                self.prepare_agy()
            else:
                self.prepare_codex_home()
            self.rex = Rex(self.bench.driver)
            created = self.rex.call("rex_sessions_create", {"label": self.label, "cwd": str(self.notes)})
            self.session = created.get("sessionId") or created.get("session_id")
            self.shell_block = self.blocks()[0]["blockId"]
            self.rex.call("rex_blocks_setLabel", {"sessionId": self.session, "blockId": self.shell_block, "label": "shell"})
            self.task.setup(self)
            made = self.rex.call("rex_blocks_splitBeside", {
                "sessionId": self.session, "anchorId": self.shell_block, "placement": "right",
                "ratio": 0.6, "label": "agent", "cwd": str(self.project), "keepOpen": True,
                "focus": True, "command": self.agent_command(),
            })
            self.agent_block = made["blockId"]
            began = time.time()
            deadline = began + self.bench.args.timeout
            exited, lost = False, 0
            while not exited and time.time() < deadline:
                wait = int(min(600, max(1, deadline - time.time())) * 1000)
                try:
                    got = self.rex.call("rex_terminals_waitForExit", {
                        "sessionId": self.session, "blockId": self.agent_block, "timeoutMs": wait,
                    })
                    exited = not got.get("timedOut")
                    lost = 0
                except ToolFailed as e:
                    # A failed wait says nothing about the agent: ask Rex whether it exited, and
                    # give up on the run, as the bench's failure, if Rex can't be asked.
                    outcome["exit_note"] = str(e)[:200]
                    state = self.agent_exited()
                    if state is None:
                        lost += 1
                        if lost >= 3 or self.rex.proc.poll() is not None:
                            self.infra = f"couldn't wait for the agent: {str(e)[:200]}"
                            break
                    exited = bool(state)
                    if not exited:
                        time.sleep(2 * max(1, lost))
            outcome["seconds"] = round(time.time() - began)
            outcome["timed_out"] = not exited and not self.infra
            if self.harness == "claude":
                write_claude_reply(self.work)
            elif self.harness == "agy":
                write_agy_reply(self.work)
            reply = self.work / "reply.txt"
            self.reply = reply.read_text() if reply.exists() else ""
            self.trace = read_jsonl(self.trace_path)
            try:
                checks = self.task.check(self)
            except Exception as e:  # noqa: BLE001 - a broken check fails the run, not the bench
                checks = [("check ran", False, f"{type(e).__name__}: {e}"[:300])]
            outcome["checks"] = [{"name": n, "ok": bool(ok), "detail": d} for n, ok, d in checks]
            outcome["passed"] = bool(checks) and all(ok for _, ok, _ in checks) and exited
            if self.infra:
                outcome["infra"] = self.infra
        except T.HostDown as e:
            outcome["infra"] = str(e)[:300]
            outcome["passed"] = False
            outcome.setdefault("seconds", 0)
        except Exception as e:  # noqa: BLE001 - one broken run shouldn't lose the others
            outcome["driver_error"] = f"{type(e).__name__}: {e}"[:500]
            outcome["passed"] = False
            outcome.setdefault("seconds", round(time.time() - began))
        finally:
            if self.rex:
                try:
                    self.task.teardown(self)
                except Exception as e:  # noqa: BLE001 - cleanup is best effort
                    outcome["teardown_error"] = f"{type(e).__name__}: {e}"[:200]
                if self.session and not self.bench.args.keep:
                    try:
                        self.rex.call("rex_sessions_destroy", {"sessionId": self.session})
                    except ToolFailed:
                        pass
                self.rex.close()
            # A kept session keeps what runs in it, for you to look at.
            if not self.bench.args.keep:
                outcome["stray_processes"] = stop_processes_under(self.work, self.label)
        outcome.update(trace_metrics(read_jsonl(self.trace_path)))
        if self.harness == "agy":
            outcome.update(agy_metrics(self.work))
            # What agy keeps in its home: its installed parts, caches and conversations.
            for junk in ("bin", "builtin", "updater", "cache", "conversations", "brain", "implicit", "crashes"):
                shutil.rmtree(self.work / "agyhome" / ".gemini" / "antigravity-cli" / junk, ignore_errors=True)
        elif self.harness == "claude":
            outcome.update(claude_metrics(self.work))
            # Claude Code keeps a folder per working directory in your config directory.
            slug = re.sub(r"[^A-Za-z0-9]", "-", str(self.project))
            if str(self.bench.root) in str(self.project):
                shutil.rmtree(self.bench.real_home / ".claude" / "projects" / slug, ignore_errors=True)
        else:
            outcome.update(rollout_metrics(self.codex_home))
            # Codex retries a request OpenAI turned away (429, or 403 from its edge) for up to
            # minutes, so the run's time and turns say nothing about the agent: leave it out.
            # Many in a row mean the account is over its limit for now: stop Codex's runs.
            refused = [e.get("message") or "" for e in read_jsonl(self.work / "events.jsonl")
                       if e.get("type") == "error" and re.search(r"\b(429|403)\b", e.get("message") or "")]
            held = outcome.get("first_response_seconds") or 0
            if held > 120 and not refused:
                refused = [f"first response took {held:.0f}s"]
            if refused:
                outcome["infra"] = f"codex: requests refused or held ({len(refused)}): {refused[-1][:160]}"
            with self.bench.lock:
                self.bench.refused = self.bench.refused + 1 if refused else 0
                if self.bench.refused >= 6:
                    self.bench.halted.setdefault(self.harness, outcome["infra"])
        # An agent out of quota or logged out spoils every run after it: say so and stop.
        error = outcome.get("api_error") or ""
        if outcome.get("infra"):
            pass
        elif AGENT_BLOCKED.search(error):
            outcome["infra"] = f"{self.harness}: {error[:200]}"
            # Only this agent's runs stop: the others go on.
            self.bench.halted.setdefault(self.harness, outcome["infra"])
        elif AGENT_FLAKY.search(error):
            outcome["infra"] = f"{self.harness}: {error[:200]}"
        helper = self.work / "helper-codex"
        if helper.exists():
            # Every helper the run started: tasks start two in one home.
            outcome["helper_input_tokens"] = rollout_metrics(helper)["input_tokens"]
        # Codex installs its plugins and caches in every fresh home (about 60 MB a run); the
        # rollouts and config stay.
        for home in (self.codex_home, helper):
            for junk in ("plugins", "cache", ".tmp"):
                shutil.rmtree(home / junk, ignore_errors=True)
        outcome["reply"] = self.reply[-800:]
        return outcome


def traces(binary, root):
    """Whether `binary` writes a REX_MCP_TRACE: one from before it doesn't, and its runs would
    count no calls and no failures."""
    path = root / f".trace-check-{os.getpid()}.jsonl"
    path.unlink(missing_ok=True)
    rex = Rex(binary, {"REX_MCP_TRACE": str(path)})
    try:
        rex.call("rex_search", {})
    except ToolFailed:
        pass
    finally:
        rex.close()
        rex.proc.wait(timeout=10)
    found = path.exists() and bool(read_jsonl(path))
    path.unlink(missing_ok=True)
    return found


def read_jsonl(path):
    if not path.exists():
        return []
    rows = []
    for line in path.read_text().splitlines():
        try:
            rows.append(json.loads(line))
        except ValueError:
            pass
    return rows


# rex-mcp's own tools in Code Mode, which run the operations rather than being one.
META_TOOLS = ("rex_search", "rex_describe", "rex_call", "rex_execute")


def trace_metrics(trace):
    """What rex-mcp saw: calls, failures by code, and bytes sent back."""
    mcp = [e for e in trace if e.get("layer") == "mcp"]
    ops = [e for e in trace if e.get("layer") == "op"]
    # A `cli` arm's rex calls, less the session-start hook's.
    cli = [e for e in trace if e.get("layer") == "cli" and (e.get("args") or [""])[:1] != ["__internal"]]
    # A rex CLI call that SIGPIPE ended, its output piped to `head`, worked (rex_wrapper.py
    # says so itself now; this reads traces written before it did).
    cli = [dict(e, ok=True) if e.get("code") == "exit -13" and not e.get("message") else e for e in cli]
    failures = [e for e in ops + cli if not e.get("ok")]
    # A tool call fails when an operation in it does: count the operation, once, and the call
    # only when nothing in it failed, as with a script error, bad arguments, or a result too
    # large to send back.
    for e in mcp:
        if not e.get("ok"):
            # Times are whole milliseconds: a call that took less than one can end in the next.
            end, start = e.get("ts", 0), e.get("ts", 0) - e.get("ms", 0) - 2
            if not any(not o.get("ok") and start <= o.get("ts", 0) <= end for o in ops):
                failures.append(e)
    mcp += cli
    return {
        "calls": len(mcp),
        "ops": len(ops),
        "failures": len(failures),
        "undeclared": sum(1 for e in failures if e.get("declared") is False),
        "codes": dict(collections.Counter(e.get("code") for e in failures)),
        "failed": [
            {"name": e.get("op") or e.get("name"), "code": e.get("code"),
             "message": (e.get("message") or "")[:300], "args": json.dumps(e.get("args"))[:300]}
            for e in failures
        ],
        "text_bytes": sum(e.get("textBytes", 0) for e in mcp),
        "structured_bytes": sum(e.get("structuredBytes", 0) for e in mcp),
        "tools_used": dict(collections.Counter(e.get("op") or e.get("name") for e in (ops or mcp))),
    }


REX_CLI = re.compile(r"""(^|[\s;&|("'`])rex\s+(?!-mcp)[a-z]""")
CLIENT_ERROR = re.compile(
    r"(Script (failed|error)|TypeError|ReferenceError|is not a function|Unknown tool|unknown tool|"
    r"tool .* not found|Uncaught|InputValidationError|No such tool available)"
)
# An agent that can't go on: out of quota, rate limited or logged out.
AGENT_BLOCKED = re.compile(
    r"(usage limit|hit your limit|rate.?limit|quota|credit balance|authentication|unauthori[sz]ed|"
    r"/login|oauth token|invalid api key|\b401\b|\b429\b)",
    re.IGNORECASE,
)
# A model API failure that isn't the agent's doing, and may not happen again.
AGENT_FLAKY = re.compile(r"(API Error|overloaded|internal server error|\b5\d\d\b)", re.IGNORECASE)


def stop_processes_under(path, marker):
    """Stops what a run left running, such as the app-server daemon Codex's TUI starts from its
    home and leaves behind when it exits (a helper agent's): the processes whose environment
    the run gave them, with HOME or CODEX_HOME in its directory (agy's and Codex's homes) or the
    run's REX_BENCH_RUN marker (what the agent started itself). A process that only names the
    directory, such as your `tail -f` of its events, isn't the run's and is left alone.

    Reads /proc: where there is none, as on macOS, whose `ps` doesn't show other processes'
    environments, nothing is stopped and this returns None."""
    if not Path("/proc/self/environ").exists():
        return None
    root = str(path).rstrip("/") + "/"
    owned = (
        b"\0HOME=" + root.encode(),
        b"\0CODEX_HOME=" + root.encode(),
        b"\0REX_BENCH_RUN=" + marker.encode() + b"\0",
    )

    def left():
        found = []
        for pid in filter(str.isdigit, os.listdir("/proc")):
            if int(pid) == os.getpid():
                continue
            try:
                environ = b"\0" + Path(f"/proc/{pid}/environ").read_bytes() + b"\0"
            except OSError:
                continue
            if any(mark in environ for mark in owned):
                found.append(int(pid))
        return found

    stopped = 0
    for sig in (signal.SIGTERM, signal.SIGKILL):
        pids = left()
        for pid in pids:
            try:
                os.kill(pid, sig)
                stopped += sig == signal.SIGTERM
            except ProcessLookupError:
                pass
        if pids and sig == signal.SIGTERM:
            time.sleep(1)
    return stopped


def rollout_metrics(codex_home):
    """What the agent's client saw: tokens, requests, tool scripts, and errors in them."""
    paths = sorted((codex_home / "sessions").glob("**/rollout-*.jsonl"))
    # Each rollout reports its own running total: its last is its total, and a home's total is
    # the sum of its rollouts' (a task can start two helpers in one home).
    totals, peak, requests = [], 0, 0
    calls, rex_calls, client_errors, cli = 0, 0, [], []
    inputs, context = {}, {}
    # How long the first model response took: OpenAI can hold an account's requests for
    # minutes without an error.
    started, first_response = None, None
    for path in paths:
        total = {}
        for row in read_jsonl(path):
            payload = row.get("payload") or {}
            if row.get("type") == "turn_context" and not context:
                context = payload
            kind = payload.get("type")
            stamp = row.get("timestamp")
            if kind == "task_started" and stamp and not started:
                started = stamp
            if kind == "token_count" and payload.get("info") and stamp and not first_response:
                first_response = stamp
            if kind == "token_count" and payload.get("info"):
                info = payload["info"]
                total = info.get("total_token_usage") or total
                last = (info.get("last_token_usage") or {}).get("input_tokens", 0)
                peak = max(peak, last)
                requests += 1
            elif kind in ("custom_tool_call", "function_call"):
                calls += 1
                text = payload.get("input") or payload.get("arguments") or ""
                text = text if isinstance(text, str) else json.dumps(text)
                inputs[payload.get("call_id")] = text
                if "rex" in text:
                    rex_calls += 1
                for m in REX_CLI.finditer(text):
                    cli.append(text[max(0, m.start() - 40): m.end() + 80])
            elif kind in ("custom_tool_call_output", "function_call_output"):
                text = payload.get("output")
                if not isinstance(text, str):
                    text = json.dumps(text)
                source = inputs.get(payload.get("call_id"), "")
                if "rex" in source and CLIENT_ERROR.search(text[:4000]):
                    found = CLIENT_ERROR.search(text)
                    client_errors.append(text[max(0, found.start() - 200): found.end() + 300])
        totals.append(total)
    return {
        "input_tokens": sum(t.get("input_tokens", 0) for t in totals),
        "cached_tokens": sum(t.get("cached_input_tokens", 0) for t in totals),
        "output_tokens": sum(t.get("output_tokens", 0) for t in totals),
        "peak_context": peak,
        "requests": requests,
        "client_calls": calls,
        "client_rex_calls": rex_calls,
        "client_errors": len(client_errors),
        "client_error_samples": client_errors[:5],
        "rex_cli": cli[:5],
        "model": context.get("model"),
        "effort": context.get("effort"),
        "first_response_seconds": seconds_between(started, first_response),
    }


def seconds_between(start, end):
    """Seconds between two ISO timestamps, or None when either is missing."""
    if not start or not end:
        return None
    parse = lambda t: datetime.datetime.fromisoformat(t.replace("Z", "+00:00"))
    return round((parse(end) - parse(start)).total_seconds(), 1)


def codex_tier(tier):
    """Codex's service tier: left out for the standard one, which Codex takes when none is set."""
    return [] if tier == "standard" else ["-c", f'service_tier="{tier}"']


def write_agy_reply(work):
    """reply.txt, as Codex writes it: the agent's last message."""
    for event in reversed(read_jsonl(work / "events.jsonl")):
        if event.get("event") == "result":
            (work / "reply.txt").write_text((event.get("result") or {}).get("response") or "")
            return


def agy_metrics(work):
    """What agy saw, from its stream-json events: tokens, requests, tool calls, errors.

    Each model response step reports its usage; its input is the uncached and cache-read
    tokens together, as Codex's input_tokens counts cached ones. agy calls an MCP tool through
    its own call_mcp_tool and runs commands with run_command.
    """
    per_request, cached, output = [], 0, 0
    calls, rex_calls, client_errors, cli = 0, 0, [], []
    init, result = {}, {}
    for event in read_jsonl(work / "events.jsonl"):
        kind = event.get("event")
        if kind == "init":
            init = event.get("init") or {}
        elif kind == "result":
            result = event.get("result") or {}
        elif kind == "step_update":
            step = event.get("step_update") or {}
            if step.get("state") != "DONE":
                continue
            if step.get("step_type") == "agent_response" and step.get("usage"):
                u = step["usage"]
                per_request.append((u.get("input_tokens") or 0) + (u.get("cache_read_tokens") or 0))
                cached += u.get("cache_read_tokens") or 0
                output += u.get("output_tokens") or 0
            elif step.get("step_type") == "tool":
                calls += 1
                info = step.get("tool_info") or {}
                params = info.get("parameters") or {}
                name = info.get("name") or step.get("tool_name") or ""
                text = (params.get("CommandLine") if name == "run_command" else json.dumps(params)) or ""
                out = info.get("output")
                out = out if isinstance(out, str) else json.dumps(out)
                if (name == "call_mcp_tool" and params.get("ServerName") == "rex") or "rex" in text:
                    rex_calls += 1
                    if CLIENT_ERROR.search(out[:4000]):
                        found = CLIENT_ERROR.search(out)
                        client_errors.append(out[max(0, found.start() - 200): found.end() + 300])
                if name == "run_command":
                    for m in REX_CLI.finditer(text):
                        cli.append(text[max(0, m.start() - 40): m.end() + 80])
    total = result.get("usage") or {}
    metrics = {
        "input_tokens": sum(per_request),
        "cached_tokens": cached,
        "output_tokens": output,
        "peak_context": max(per_request, default=0),
        "requests": len(per_request),
        "client_calls": calls,
        "client_rex_calls": rex_calls,
        "client_errors": len(client_errors),
        "client_error_samples": client_errors[:5],
        "rex_cli": cli[:5],
        "turns": result.get("num_turns"),
        # The result's own totals, to check the per-request sums against.
        "result_input_tokens": (total.get("input_tokens") or 0) + (total.get("cache_read_tokens") or 0),
    }
    if not init:
        err = (work / "stderr.txt").read_text()[-300:] if (work / "stderr.txt").exists() else ""
        metrics["api_error"] = "agy didn't start: " + err
    elif result.get("status") != "SUCCESS":
        metrics["api_error"] = f"{result.get('status')}: {str(result.get('response') or result.get('error'))[:300]}"
    return metrics


def claude_events(work):
    return read_jsonl(work / "events.jsonl")


def write_claude_reply(work):
    """reply.txt, as Codex writes it: the agent's last message."""
    for event in reversed(claude_events(work)):
        if event.get("type") == "result":
            (work / "reply.txt").write_text(event.get("result") or "")
            return


def claude_metrics(work):
    """What Claude Code saw, from its stream-json events: tokens, requests, tool calls, errors.

    Each request's input is its uncached, cache-written and cache-read tokens together, as
    Codex's input_tokens counts cached ones. Subagents' requests count too.
    """
    usage, tool_inputs = {}, {}
    calls, rex_calls, client_errors, cli = 0, 0, [], []
    init, result, results, hooks = {}, {}, [], []
    for event in claude_events(work):
        kind = event.get("type")
        if kind == "system" and event.get("subtype") == "init":
            init = event
        elif kind == "system" and event.get("subtype") == "hook_response":
            hooks.append((event.get("output") or "")[:160])
        elif kind == "result":
            # One per turn: a background command that finishes after the reply starts another.
            result = event
            results.append(event)
        elif kind == "assistant":
            message = event.get("message") or {}
            got = message.get("usage") or {}
            seen = usage.setdefault(message.get("id") or id(message), {})
            for key in ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens", "output_tokens"):
                seen[key] = max(seen.get(key, 0), got.get(key) or 0)
            for block in message.get("content") or []:
                if block.get("type") != "tool_use":
                    continue
                calls += 1
                name, given = block.get("name", ""), block.get("input") or {}
                text = given.get("command") if name == "Bash" else json.dumps(given)
                text = text or ""
                tool_inputs[block.get("id")] = name + " " + text
                if name.startswith("mcp__rex__") or "rex" in text:
                    rex_calls += 1
                if name == "Bash":
                    for m in REX_CLI.finditer(text):
                        cli.append(text[max(0, m.start() - 40): m.end() + 80])
        elif kind == "user":
            for block in (event.get("message") or {}).get("content") or []:
                if not isinstance(block, dict) or block.get("type") != "tool_result":
                    continue
                content = block.get("content")
                if isinstance(content, list):
                    content = "".join(c.get("text", "") for c in content if isinstance(c, dict))
                text = content if isinstance(content, str) else json.dumps(content)
                source = tool_inputs.get(block.get("tool_use_id"), "")
                if "rex" in source and CLIENT_ERROR.search(text[:4000]):
                    found = CLIENT_ERROR.search(text)
                    client_errors.append(text[max(0, found.start() - 200): found.end() + 300])
    per_request = [
        u["input_tokens"] + u["cache_creation_input_tokens"] + u["cache_read_input_tokens"]
        for u in usage.values()
    ]
    out = {
        "input_tokens": sum(per_request),
        "cached_tokens": sum(u["cache_read_input_tokens"] for u in usage.values()),
        "output_tokens": sum(u["output_tokens"] for u in usage.values()),
        "peak_context": max(per_request, default=0),
        "requests": len(per_request),
        "client_calls": calls,
        "client_rex_calls": rex_calls,
        "client_errors": len(client_errors),
        "client_error_samples": client_errors[:5],
        "rex_cli": cli[:5],
        "model": init.get("model"),
        "agent_version": init.get("claude_code_version"),
        "speed": sorted({(r.get("usage") or {}).get("speed") or "?" for r in results}),
        "fast_mode": init.get("fast_mode_state"),
        "mcp_servers": [f"{s.get('name')}:{s.get('status')}" for s in init.get("mcp_servers") or []],
        "rex_tools": sum(1 for t in init.get("tools") or [] if t.startswith("mcp__rex__")),
        "rex_skill": "rex" in (init.get("skills") or []),
        "hooks": hooks,
        "cost_usd": sum(r.get("total_cost_usd") or 0 for r in results),
        "turns": sum(r.get("num_turns") or 0 for r in results),
        "agent_turns": len(results),
    }
    # The results' own totals, to check the per-request sums against.
    out["result_input_tokens"] = sum(
        (r.get("usage") or {}).get(k) or 0
        for r in results for k in ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens")
    )
    if not init:
        out["api_error"] = "Claude Code didn't start: " + (work / "stderr.txt").read_text()[-300:] \
            if (work / "stderr.txt").exists() else "Claude Code didn't start"
    elif result.get("is_error") or result.get("subtype", "success") != "success":
        out["api_error"] = f"{result.get('subtype')}: {str(result.get('result') or result.get('errors'))[:300]}"
    return out


def mean(values):
    values = [v for v in values if v is not None]
    return round(statistics.mean(values), 3) if values else None


def summarize(results):
    def agg(runs):
        return {
            "runs": len(runs),
            "pass_rate": mean([1.0 if r["passed"] else 0.0 for r in runs]),
            "failures_per_run": mean([r.get("failures", 0) for r in runs]),
            "client_errors_per_run": mean([r.get("client_errors", 0) for r in runs]),
            "undeclared": sum(r.get("undeclared", 0) for r in runs),
            "calls_per_run": mean([r.get("calls", 0) for r in runs]),
            "ops_per_run": mean([r.get("ops", 0) for r in runs]),
            "rex_text_kb_per_run": mean([r.get("text_bytes", 0) / 1024 for r in runs]),
            "input_tokens_per_run": mean([r.get("input_tokens", 0) for r in runs]),
            "peak_context_per_run": mean([r.get("peak_context", 0) for r in runs]),
            "requests_per_run": mean([r.get("requests", 0) for r in runs]),
            "seconds_per_run": mean([r.get("seconds") for r in runs]),
            "rex_cli_runs": sum(1 for r in runs if r.get("rex_cli")),
            "codes": dict(sum((collections.Counter(r.get("codes", {})) for r in runs), collections.Counter())),
        }
    summary = {}
    results = [r for r in results if not r.get("infra")]
    # In the bench's arm order: the first arm of each agent is what its others are compared with.
    for arm in sorted({r["arm"] for r in results}, key=lambda a: min(r.get("arm_index", 99) for r in results if r["arm"] == a)):
        runs = [r for r in results if r["arm"] == arm]
        summary[arm] = agg(runs)
        summary[arm]["tasks"] = {
            task: agg([r for r in runs if r["task"] == task])
            for task in sorted({r["task"] for r in runs})
        }
    return summary


def print_summary(summary, results):
    # As in summarize and the report: runs an outside cause spoiled are left out.
    results = [r for r in results if not r.get("infra")]
    cols = ["runs", "pass_rate", "failures_per_run", "client_errors_per_run", "calls_per_run",
            "rex_text_kb_per_run", "input_tokens_per_run", "peak_context_per_run", "seconds_per_run"]
    short = ["runs", "pass", "fail/run", "cerr/run", "calls", "rexKB", "in_tok", "peak", "secs"]
    print("\n" + "arm/task".ljust(22) + "".join(s.rjust(10) for s in short))
    for arm, s in summary.items():
        print(arm.ljust(22) + "".join(str(s[c]).rjust(10) for c in cols))
        for task, t in s["tasks"].items():
            print(("  " + task).ljust(22) + "".join(str(t[c]).rjust(10) for c in cols))
        print(f"  codes: {s['codes']}  undeclared: {s['undeclared']}  rex CLI runs: {s['rex_cli_runs']}")
    arms = list(summary)
    if len(arms) >= 2:
        # Runs of the same task and index are paired: the difference cancels the task mix.
        by_key = {}
        for r in results:
            by_key.setdefault((r["task"], r["index"]), {})[r["arm"]] = r
        # Each arm against the first arm of its own agent.
        harness = {r["arm"]: r.get("harness", "codex") for r in results}
        bases = {}
        for arm in arms:
            bases.setdefault(harness.get(arm), arm)
        for arm in arms:
            base = bases[harness.get(arm)]
            if arm == base:
                continue
            pairs = [v for v in by_key.values() if base in v and arm in v]
            if len(pairs) < 2:
                continue
            print(f"\n{arm} vs {base}, {len(pairs)} paired runs:")
            for key, label in (("input_tokens", "input tokens"), ("peak_context", "peak context"),
                               ("requests", "requests"), ("failures", "failed calls"), ("calls", "calls")):
                diffs = [p[arm].get(key, 0) - p[base].get(key, 0) for p in pairs]
                mean_base = statistics.mean(p[base].get(key, 0) for p in pairs)
                se = statistics.stdev(diffs) / len(diffs) ** 0.5
                # Against a zero baseline a relative change is undefined: the difference says it.
                pct = f"{100 * statistics.mean(diffs) / mean_base:+6.1f}%" if mean_base else "   n/a"
                print(f"  {label:13} {statistics.mean(diffs):+10.1f} ± {se:8.1f} (SE)  {pct}")
    groups = collections.Counter()
    for r in results:
        for f in r.get("failed", []):
            groups[(r["arm"], f["name"], f["code"], re.sub(r"[0-9a-f-]{8,}", "…", f["message"])[:140])] += 1
    if groups:
        print("\nFailed calls, most common first:")
        for (arm, name, code, message), n in groups.most_common(40):
            print(f"  {n:3} {arm} {name} {code}: {message}")


ARM_FORMS = "NAME=[claude:|codex:|agy:][tools:|codemode:|bare:]BINARY or NAME=[claude:|codex:|agy:]cli"


def parse_arm(spec):
    """NAME=[agent:][mode:]BINARY, or NAME=[agent:]cli: the agent defaults to codex, and the
    mode to what `rex-mcp setup` picks for it; bare is the MCP server with no guidance."""
    name, _, rest = spec.partition("=")
    harness, kind, mode = "codex", "mcp", None
    head, sep, tail = rest.partition(":")
    if sep and head in ("claude", "codex", "agy"):
        harness, rest = head, tail
    head, sep, tail = rest.partition(":")
    if sep and head in ("tools", "codemode"):
        mode, rest = head, tail
    elif sep and head == "bare":
        kind, rest = "bare", tail
    binary = None
    if rest == "cli" and mode is None and kind == "mcp":
        kind = "cli"
    else:
        binary = str(Path(rest).resolve())
    if not name or (binary is not None and not os.access(binary, os.X_OK)):
        sys.exit(f"bench: --arm {spec}: expected {ARM_FORMS}")
    if kind == "bare" and harness != "codex":
        sys.exit(f"bench: --arm {spec}: a bare arm is Codex only")
    return name, harness, kind, mode, binary


class Bench:
    def __init__(self, args):
        self.args = args
        self.real_home = Path.home()
        self.root = (args.out or Path(tempfile.mkdtemp(prefix="rex-"))).resolve()
        if self.root == self.real_home.resolve():
            sys.exit("bench: pick a work directory that isn't your home")
        self.root.mkdir(parents=True, exist_ok=True)
        self.homes, self.binaries, self.kinds, self.harness, self.modes = {}, {}, {}, {}, {}
        self.halted = {}
        self.lock = threading.Lock()
        # Codex runs in a row whose requests OpenAI refused (rate limits).
        self.refused = 0
        # This bench's own: its runs' labels end with it, and their ports are taken here.
        self.namespace = secrets.token_hex(2)
        self.ports = set()
        self.host_sessions, self.host_lock = {}, threading.Lock()
        self.real_rex = shutil.which("rex") or ""
        # Each bench sets up its arms' homes afresh, even in a work directory used before.
        homes = self.root / "homes" / self.namespace
        for spec in args.arm:
            name, harness, kind, mode, binary = parse_arm(spec)
            if kind == "cli" and not self.real_rex:
                sys.exit("bench: a cli arm needs rex on PATH")
            if binary and not traces(binary, self.root):
                sys.exit(f"bench: --arm {spec}: this rex-mcp writes no REX_MCP_TRACE, so its calls "
                         "and failures can't be counted")
            self.binaries[name], self.kinds[name] = binary, kind
            self.harness[name], self.modes[name] = harness, mode
            self.homes[name] = homes / name
            set_up_home(self.homes[name], harness, kind, mode, binary, self.real_home)
        if not Path("/proc/self/environ").exists():
            print("bench: no /proc here, so what a run leaves running (such as Codex's app-server "
                  "daemons) isn't stopped: look for it when the bench is done", flush=True)
        # Codex is the agent tasks' helper, whatever the arm's agent.
        self.codex = which_agent("codex")
        self.claude = which_agent("claude") if "claude" in self.harness.values() else None
        self.agy = which_agent("agy") if "agy" in self.harness.values() else None
        self.driver = args.driver or next((b for b in self.binaries.values() if b), None)
        if not self.driver:
            sys.exit("bench: pass --driver, a rex-mcp binary to set up sessions with")

    def free_port(self):
        """A local port nothing listens on now, and that no other run of this bench was given:
        below the ranges Linux and macOS take outgoing connections' ports from, so none takes
        it before the run's server binds it."""
        while True:
            port = random.randrange(20000, 32000)
            with self.lock:
                if port in self.ports:
                    continue
                try:
                    with socket.socket() as probe:
                        probe.bind(("127.0.0.1", port))
                except OSError:
                    continue
                self.ports.add(port)
                return port

    def host_session(self, host, rex):
        """The bench's session on another host, for checks and setup; made on first use."""
        with self.host_lock:
            if host not in self.host_sessions:
                made = rex.call("rex_sessions_create", {"host": host, "label": f"rex-bench-{os.getpid()}"})
                self.host_sessions[host] = made.get("sessionId") or made.get("session_id")
            return self.host_sessions[host]

    def close_host_sessions(self):
        if not self.host_sessions:
            return
        rex = Rex(self.driver)
        try:
            for host, session in self.host_sessions.items():
                try:
                    rex.call("rex_sessions_destroy", {"host": host, "sessionId": session})
                except ToolFailed:
                    pass
        finally:
            rex.close()

    def jobs(self):
        chosen = [
            t for t in T.TASKS
            if (not self.args.task or t.name in self.args.task)
            and (not self.args.group or t.kind in self.args.group)
        ]
        # Tasks on another host need it up: skip them, saying so, rather than bench the network.
        for host in sorted({t.host for t in chosen if getattr(t, "host", None)}):
            rex = Rex(self.driver)
            try:
                rex.call("rex_sessions_list", {"host": host, "requestTimeoutMs": 8000})
            except ToolFailed as e:
                print(f"bench: skipping the tasks on host {host}, which can't be reached: {str(e)[:120]}", flush=True)
                chosen = [t for t in chosen if getattr(t, "host", None) != host]
            finally:
                rex.close()
        jobs, n = [], 0
        rng = random.Random(self.args.seed)
        words = WORDS[:]
        for index in range(1, self.args.runs + 1):
            for task in chosen:
                for arm in self.binaries:
                    rng.shuffle(words)
                    key = f"{words[0]}-{words[1]}-{n}"
                    jobs.append(Run(self, arm, task, index, key, f"{key}-{self.namespace}"))
                    n += 1
        return jobs

    def run(self):
        jobs = self.jobs()
        print(f"bench: {len(jobs)} runs in {self.root}", flush=True)
        results = []
        out = (self.root / "results.jsonl").open("a")
        try:
            self.run_jobs(jobs, results, out)
        finally:
            self.close_host_sessions()
        summary = summarize(results)
        (self.root / "summary.json").write_text(json.dumps(summary, indent=2))
        print_summary(summary, results)
        R.write(self.root, R.load([self.root / "results.jsonl"]))
        print(f"\nresults.jsonl, runs.csv, summary.json and report.html are in {self.root}")

    def run_jobs(self, jobs, results, out):
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.args.parallel) as pool:
            futures = [pool.submit(job.execute) for job in jobs]
            for future in concurrent.futures.as_completed(futures):
                r = future.result()
                results.append(r)
                out.write(json.dumps(r) + "\n")
                out.flush()
                print(f"  {r['arm']} {r['task']}#{r['index']}: {'pass' if r['passed'] else 'FAIL'}"
                      f" {r.get('seconds', '?')}s fail={r.get('failures')} cerr={r.get('client_errors')}"
                      f" calls={r.get('calls')} in_tok={r.get('input_tokens')}"
                      + (f" driver_error={r['driver_error'][:120]}" if r.get("driver_error") else ""),
                      flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--arm", action="append", required=True, metavar="NAME=BINARY",
                        help="a rex-mcp build to bench, with its setup (NAME=BINARY), in an exposure mode "
                             "(NAME=tools:BINARY or codemode:BINARY), with no guidance (NAME=bare:BINARY), "
                             "or Rex's own CLI skill without MCP (NAME=cli); prefix claude: or agy: to run "
                             "Claude Code or Antigravity rather than Codex. Repeat to compare; each arm is "
                             "compared with the first arm of its agent")
    parser.add_argument("--task", action="append", help="only these tasks (default: all)")
    parser.add_argument("--group", action="append", choices=["local", "remote", "agents", "hard"],
                        help="only the tasks of these groups (default: all)")
    parser.add_argument("--runs", type=int, default=1, help="runs per task and arm")
    parser.add_argument("--parallel", type=int, default=12, help="agents at once")
    parser.add_argument("--timeout", type=int, default=900, help="seconds a run may take")
    parser.add_argument("--model", default="gpt-6.2-sol", help="Codex's model")
    parser.add_argument("--effort", default="medium", help="Codex's reasoning effort")
    parser.add_argument("--tier", default="standard",
                        help="Codex's service tier; standard leaves it to Codex's default")
    parser.add_argument("--helper-effort", default="medium", help="the agent tasks' Codex helper's effort")
    parser.add_argument("--claude-model", help="Claude Code's model (default: its own default)")
    parser.add_argument("--claude-effort", default="medium", help="Claude Code's effort")
    parser.add_argument("--agy-model", help="agy's model (default: its own default)")
    parser.add_argument("--agy-effort", default="medium", help="agy's effort")
    parser.add_argument("--driver", help="rex-mcp binary that sets up sessions (default: the first arm's)")
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--out", type=Path, help="work directory (default: a new temporary one)")
    parser.add_argument("--keep", action="store_true", help="leave each run's Rex session open")
    Bench(parser.parse_args()).run()


if __name__ == "__main__":
    main()
