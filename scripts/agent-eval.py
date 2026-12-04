#!/usr/bin/env python3
"""Run fresh Claude Code agents against rex-mcp builds and score how they drive Rex.

Each build ("arm") gets its own throwaway home, set up by that build's own `rex-mcp setup`, so
an agent knows only what the build teaches it: the server's instructions, the skill and the
SessionStart hook. Every run starts a new agent in its own Rex session, sends it one request
written in a user's words (panes, tabs, shells; no tool names), checks what the session looks
like afterwards, and reads the agent's transcript for the tool names it used and the calls
that failed. Aliases turn a guessed name into a working call, so names are scored against the
build's own tool list, not by whether the call worked.

    scripts/agent-eval.py --arm new=target/debug/rex-mcp --arm old=/path/to/rex-mcp \\
        --model claude-haiku-5-5 --model claude-sonnet-5-5 --runs 3

Needs a running Rex server, `claude` on PATH and a logged-in Claude Code. On Linux each home
gets a symlink to ~/.claude/.credentials.json (never a copy, so a token refresh reaches the
real file); on macOS the login lives in the keychain. The homes, transcripts and a
results.json stay in the work directory (`--out`, a new temporary one by default) until you
delete it. Every run costs tokens.
"""

import argparse
import concurrent.futures
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

PROMPT = """A few things, one after another:
1. What panes are open in this tab, and what's running in each? Also list the files in the folder the other shell is in.
2. Open a new pane next to this one, call it "server", and start `python3 -m http.server {port}` in it from this folder. Check that it serves index.html and tell me the page's title.
3. Restart the server pane, then check it still serves.
4. Rename this tab to "site".
5. Stop the server by pressing ctrl+c in its pane, and check it no longer answers.
6. Open a new tab called "scratch", run `uname -a` in it and tell me the output.
7. Close the scratch tab and the server pane, and tell me what's still open."""

MODELS = ["claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5"]
BASE_PORT = 18100
REX_ENV = ("REX_SESSION", "REX_BLOCK")


class ToolFailed(Exception):
    pass


class Rex:
    """An MCP client for a rex-mcp binary over stdio, in tools mode with the full preset."""

    def __init__(self, binary):
        env = {k: v for k, v in os.environ.items() if k not in REX_ENV}
        self.proc = subprocess.Popen(
            [binary, "stdio", "--mode", "tools", "--preset", "full"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True, env=env,
        )
        self.next_id = 0
        self.lock = threading.Lock()
        self.request("initialize", {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "rex-mcp-agent-eval", "version": "1"},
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

    def tool_names(self):
        return [t["name"] for t in self.request("tools/list", {})["tools"]]

    def close(self):
        self.proc.terminate()


def claude_binary():
    found = shutil.which("claude")
    if found and "/mise/shims/" in found and shutil.which("mise"):
        # A mise shim looks for mise's config in $HOME, which each run replaces.
        found = subprocess.run(["mise", "which", "claude"], capture_output=True, text=True).stdout.strip()
    if not found:
        sys.exit("agent-eval: no `claude` on PATH")
    return found


def set_up_home(home, binary, real_home):
    if home.resolve() == real_home.resolve():
        sys.exit("agent-eval: refusing to set up an agent in your real home")
    (home / ".claude").mkdir(parents=True)
    env = {k: v for k, v in os.environ.items() if k not in ("CLAUDE_CONFIG_DIR", "XDG_STATE_HOME")}
    env.update(HOME=str(home), XDG_CONFIG_HOME=str(home / ".config"))
    subprocess.run(
        [binary, "setup", "--yes", "--target", "claude", "--bin-path", binary, "--session-naming=false"],
        env=env, check=True, capture_output=True,
    )
    credentials = real_home / ".claude" / ".credentials.json"
    if credentials.exists():
        (home / ".claude" / ".credentials.json").symlink_to(credentials)
    config = home / ".claude.json"
    data = json.loads(config.read_text()) if config.exists() else {}
    data.update(hasCompletedOnboarding=True, theme="dark", bypassPermissionsModeAccepted=True)
    config.write_text(json.dumps(data, indent=2))
    settings = home / ".claude" / "settings.json"
    data = json.loads(settings.read_text()) if settings.exists() else {}
    data["skipDangerousModePermissionPrompt"] = True
    settings.write_text(json.dumps(data, indent=2))


def prepare(job):
    """Makes a run's project and the folder its other shell opens in."""
    arm, home, model, index, port, root = job
    name = f"eval-{arm}-{model.split('-')[1]}-{index}"
    work = root / "runs" / name
    project, notes = work / "project", work / "notes"
    project.mkdir(parents=True)
    notes.mkdir()
    (project / "index.html").write_text(
        "<!doctype html>\n<html><head><title>Kettle Notes</title></head>"
        "<body><h1>Kettle Notes</h1></body></html>\n"
    )
    for file, text in [("todo.txt", "buy filters\n"), ("ideas.md", "# ideas\n"), ("data.csv", "a,b\n1,2\n")]:
        (notes / file).write_text(text)
    return name, project, notes


def trust(home, projects):
    """Trusts the projects up front: once agents run, they rewrite ~/.claude.json themselves."""
    config = home / ".claude.json"
    data = json.loads(config.read_text())
    for project in projects:
        data.setdefault("projects", {})[str(project)] = {
            "hasTrustDialogAccepted": True, "hasCompletedProjectOnboarding": True,
        }
    config.write_text(json.dumps(data, indent=2))


def answers(port):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1):
            return True
    except OSError:
        return False


def run_one(job, prepared, driver_binary, claude, prompt):
    arm, home, model, index, port, root = job
    name, project, notes = prepared
    rex = Rex(driver_binary)
    outcome = {"run": name, "arm": arm, "model": model, "port": port, "project": str(project)}
    session = None
    try:
        created = rex.call("rex_sessions_create", {"label": name, "cwd": str(notes)})
        session = created.get("sessionId") or created.get("session_id")
        shell = rex.call("rex_sessions_listBlocks", {"sessionId": session})["blocks"][0]
        shell = shell.get("blockId") or shell.get("block_id")
        rex.call("rex_blocks_setLabel", {"sessionId": session, "blockId": shell, "label": "shell"})
        started = rex.call("rex_agents_start", {
            "sessionId": session, "anchorId": shell, "placement": "right", "ratio": 0.6,
            "label": "agent", "cwd": str(project), "keepOpen": True, "timeoutMs": 60000,
            "command": ["env", "-u", "CLAUDE_CONFIG_DIR", f"HOME={home}", claude,
                        "--dangerously-skip-permissions", "--model", model],
        })
        agent = started["agent"]["blockId"]
        if started["agent"]["state"] == "blocked" and "trust" in started["agent"]["actions"]:
            rex.call("rex_agents_act", {"sessionId": session, "blockId": agent, "action": "trust"})
        rex.call("rex_terminals_waitForQuiet", {
            "sessionId": session, "blockId": agent, "quietForMs": 1500, "timeoutMs": 20000,
        })
        began = time.time()
        acted = rex.call("rex_agents_act", {
            "sessionId": session, "blockId": agent, "paste": prompt.format(port=port),
            "finish": True, "timeoutMs": 600000,
        })
        outcome["seconds"] = round(time.time() - began)
        outcome["state"] = acted.get("agent", {}).get("state")
        view = rex.call("rex_sessions_view", {"sessionId": session})
        outcome["tabs"] = [w.get("label") for w in view.get("windows", [])]
        blocks = rex.call("rex_sessions_listBlocks", {"sessionId": session})["blocks"]
        outcome["panes"] = sorted(b.get("label") or "?" for b in blocks)
        outcome["server_stopped"] = not answers(port)
        outcome["done"] = (
            outcome["state"] in ("done", "idle")
            and outcome["tabs"] == ["site"]
            and outcome["panes"] == ["agent", "shell"]
            and outcome["server_stopped"]
        )
    except Exception as e:  # noqa: BLE001 - one broken run shouldn't lose the others
        outcome["driver_error"] = f"{type(e).__name__}: {e}"[:500]
        outcome["done"] = False
    finally:
        if session:
            try:
                rex.call("rex_sessions_destroy", {"sessionId": session})
            except ToolFailed:
                pass
        rex.close()
    outcome.update(score(home, project, REAL_NAMES[arm]))
    return outcome


REAL_NAMES = {}
SCRIPT_NAMES = [
    re.compile(r"tools\s*\.\s*rex_(\w+)"),
    re.compile(r"""tools\s*\[\s*["']rex_(\w+)["']"""),
    re.compile(r"""describeTool\(\s*["'](?:rex_)?(\w+)["']"""),
]
NAMESPACED = re.compile(r"\brex\s*\.\s*(\w+)\s*\.\s*(\w+)")
ERROR_CODE = re.compile(r"^(?:ScriptError: )?(Rex[A-Z]\w+|PolicyDenied|ApprovalRequired)\b")


def describe_names(args):
    names = args.get("names") or args.get("name") or args.get("tools") or []
    if isinstance(names, str):
        try:
            names = json.loads(names)
        except ValueError:
            names = [names]
    names = [names] if isinstance(names, str) else names
    return [n.removeprefix("rex_") for n in names if isinstance(n, str)]


def score(home, project, real):
    """What the agent's transcript says about how it used Rex."""
    rows = []
    for path in sorted((home / ".claude" / "projects").glob("*/*.jsonl")):
        lines = [json.loads(line) for line in path.open()]
        if any(row.get("cwd") == str(project) for row in lines):
            rows += lines
    uses, results = {}, {}
    reply = ""
    for row in rows:
        content = (row.get("message") or {}).get("content")
        if not isinstance(content, list):
            continue
        for part in content:
            if part.get("type") == "tool_use":
                uses.setdefault(part["id"], part)
            elif part.get("type") == "tool_result":
                body = part.get("content")
                text = body if isinstance(body, str) else "".join(
                    c.get("text", "") for c in body or [] if isinstance(c, dict))
                results[part["tool_use_id"]] = (bool(part.get("is_error")), text)
            elif part.get("type") == "text" and row.get("type") == "assistant":
                reply = part["text"]
    counts = {"search": 0, "describe": 0, "execute": 0, "bash": 0, "skill": 0}
    guessed, failed, unknown, cli = [], [], 0, []
    for use_id, use in uses.items():
        tool, args = use["name"], use.get("input") or {}
        is_error, text = results.get(use_id, (False, ""))
        used = []
        if tool.endswith("rex_search"):
            counts["search"] += 1
        elif tool.endswith("rex_describe"):
            counts["describe"] += 1
            used = [("describe", n) for n in describe_names(args)]
            try:
                unknown += sum("unknown tool" in str(t.get("error", "")) for t in json.loads(text)["tools"])
            except (ValueError, KeyError, TypeError):
                pass
        elif tool.endswith("rex_execute"):
            counts["execute"] += 1
            code = args.get("code") or ""
            used = [("script", n) for pattern in SCRIPT_NAMES for n in pattern.findall(code)]
            used += [("script", f"{a}_{b}") for a, b in NAMESPACED.findall(code)]
        elif tool.startswith("mcp__rex__"):
            used = [("tool", tool.removeprefix("mcp__rex__rex_"))]
        elif tool == "Bash":
            counts["bash"] += 1
            if re.search(r"(^|[;&|(\s])rex\s+(?!-mcp)", args.get("command", "")):
                cli.append(args["command"][:120])
        elif tool == "Skill":
            counts["skill"] += 1
        guessed += [f"{where}:{name}" for where, name in used if name not in real]
        if tool.startswith("mcp__rex__") and not tool.endswith("rex_describe"):
            unknown += len(re.findall(r"unknown (?:operation|tool) `", text))
        if tool.startswith("mcp__rex__") and (is_error or ERROR_CODE.match(text.strip())):
            shown = args.get("code") if isinstance(args.get("code"), str) else json.dumps(args)
            failed.append({
                "tool": tool.removeprefix("mcp__rex__"),
                "args": (shown or "")[:400],
                "error": text.strip().splitlines()[0][:300] if text.strip() else "",
            })
    return {
        "calls": counts, "guessed": guessed, "unknown_name_errors": unknown,
        "failed": failed, "rex_cli": cli, "reply": reply[-600:],
    }


def summarize(results):
    groups = {}
    for r in results:
        groups.setdefault((r["arm"], r["model"]), []).append(r)
    print(f"\n{'arm':6} {'model':18} {'done':6} {'secs':5} {'guessed':8} {'unknown':8} failed")
    for (arm, model), runs in sorted(groups.items()):
        done = sum(r["done"] for r in runs)
        secs = [r["seconds"] for r in runs if "seconds" in r]
        guessed = sum(len(r["guessed"]) for r in runs)
        unknown = sum(r["unknown_name_errors"] for r in runs)
        failed = sum(len(r["failed"]) for r in runs)
        mean = round(sum(secs) / len(secs)) if secs else "-"
        print(f"{arm:6} {model:18} {done}/{len(runs):<4} {mean!s:5} {guessed:<8} {unknown:<8} {failed}")
    for r in results:
        notes = []
        if not r["done"]:
            notes.append(f"not done: state={r.get('state')} tabs={r.get('tabs')} panes={r.get('panes')} "
                         f"server_stopped={r.get('server_stopped')} {r.get('driver_error', '')}")
        if r["guessed"]:
            notes.append(f"guessed: {sorted(set(r['guessed']))}")
        for f in r["failed"]:
            notes.append(f"failed {f['tool']}: {f['error'][:160]}  <- {f['args'][:160]!r}")
        if r["rex_cli"]:
            notes.append(f"rex CLI: {r['rex_cli']}")
        if notes:
            print(f"\n{r['run']}:")
            for note in notes:
                print(f"  {note}")


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--arm", action="append", required=True, metavar="NAME=BINARY",
                        help="a rex-mcp build to test; repeat to compare builds. The first one "
                             "also drives Rex for the runs")
    parser.add_argument("--model", action="append", help=f"default: {', '.join(MODELS)}")
    parser.add_argument("--runs", type=int, default=1, help="runs per arm and model")
    parser.add_argument("--parallel", type=int, default=6, help="agents at once")
    parser.add_argument("--out", type=Path, help="work directory (default: a new temporary one)")
    parser.add_argument("--prompt", type=Path, help="a request to send instead of the built-in one; {port} is the run's port")
    args = parser.parse_args()
    real_home = Path.home()
    root = args.out or Path(tempfile.mkdtemp(prefix="rex-mcp-eval-"))
    root = root.resolve()
    if root == real_home.resolve():
        sys.exit("agent-eval: pick a work directory that isn't your home")
    root.mkdir(parents=True, exist_ok=True)
    prompt = args.prompt.read_text() if args.prompt else PROMPT
    claude = claude_binary()
    arms = {}
    for spec in args.arm:
        name, _, binary = spec.partition("=")
        binary = str(Path(binary).resolve())
        if not name or not os.access(binary, os.X_OK):
            sys.exit(f"agent-eval: --arm {spec}: expected NAME=path to a rex-mcp binary")
        arms[name] = binary
        set_up_home(root / "homes" / name, binary, real_home)
        probe = Rex(binary)
        REAL_NAMES[name] = {n.removeprefix("rex_") for n in probe.tool_names()} | {"search", "describe", "execute"}
        probe.close()
    driver = next(iter(arms.values()))
    jobs = []
    for model in args.model or MODELS:
        for index in range(1, args.runs + 1):
            for arm in arms:
                jobs.append((arm, root / "homes" / arm, model, index, BASE_PORT + len(jobs), root))
    prepared = [prepare(job) for job in jobs]
    for arm in arms:
        trust(root / "homes" / arm, [p[1] for job, p in zip(jobs, prepared) if job[0] == arm])
    print(f"agent-eval: {len(jobs)} runs in {root}", flush=True)
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.parallel) as pool:
        futures = [pool.submit(run_one, job, p, driver, claude, prompt) for job, p in zip(jobs, prepared)]
        for future in concurrent.futures.as_completed(futures):
            r = future.result()
            results.append(r)
            print(f"  {r['run']}: {'done' if r['done'] else 'NOT DONE'}"
                  f" in {r.get('seconds', '?')}s, {len(r['guessed'])} guessed, {len(r['failed'])} failed",
                  flush=True)
    results.sort(key=lambda r: r["run"])
    (root / "results.json").write_text(json.dumps(results, indent=2))
    summarize(results)
    print(f"\nTranscripts and results.json are in {root}; delete it when you're done.")


if __name__ == "__main__":
    main()
