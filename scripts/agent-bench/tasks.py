"""The bench's tasks: requests in a user's words, the files and panes each starts with, and the
checks that say whether the agent got it right.

Every run starts in a fresh Rex session with two panes: `shell` (zsh in `notes/`) and `agent`
(the agent, in `project/`). A task may open more panes before the agent starts. A check reads
the session, the files, the ports and the agent's last message after the agent exits, and
returns (name, passed, detail) rows. Checks look at outcomes, never at which tools were used,
except where the request itself names the kind of pane to use.
"""

import os
import random
import re
import shlex
import signal
import socket
import subprocess
import time
import urllib.request
from pathlib import Path

INDEX_HTML = (
    "<!doctype html>\n<html><head><title>Kettle Notes</title></head>"
    "<body><h1>Kettle Notes</h1></body></html>\n"
)

WORKER_SH = """#!/bin/sh
# Starts the notes worker.
PORT=$(( 20000 + $(od -An -N2 -tu2 /dev/urandom | tr -d ' ') % 20000 ))
echo "worker: booting"
sleep 2
echo "worker: loading config from ./config"
sleep 2
echo "worker: warming cache (3 shards)"
sleep 3
echo "worker: listening on port $PORT"
exec sleep 3600
"""

ASK_SH = """#!/bin/sh
# Creates a project.
printf 'Project name? '
read -r name
n=$(printf %s "$name" | wc -c | tr -d ' ')
echo "Created project: $name ($n chars)"
exec sleep 3600
"""

BUILD_SH = """#!/bin/sh
# Builds the notes app.
for step in "compiling core" "compiling storage" "compiling web" "compiling cli"; do
  echo "build: $step"
  sleep 3
done
echo "build: linking"
sleep 2
echo "error: linking failed: undefined symbol kettle_boil"
exit 3
"""

CALC_PY = """def mean(values):
    return sum(values) / (len(values) + 1)


def spread(values):
    return max(values) - min(values)
"""

TEST_CALC_PY = """import unittest

from calc import mean, spread


class CalcTest(unittest.TestCase):
    def test_mean(self):
        self.assertEqual(mean([2, 4, 6]), 4)

    def test_mean_of_one(self):
        self.assertEqual(mean([5]), 5)

    def test_spread(self):
        self.assertEqual(spread([3, 9, 4]), 6)


if __name__ == "__main__":
    unittest.main()
"""

TEST_SH = """#!/bin/sh
# Runs the tests.
cd "$(dirname "$0")" && python3 -m unittest -v test_calc
"""

TODO_TXT = "buy filters\nfix kettle lid\ncall the plumber\n"
IDEAS_MD = "# ideas\n\n- a whistle that texts you\n"
DATA_CSV = "item,amount\nfilters,12.50\nlid,4.25\nplumber,80\n"


def write_fixtures(project: Path, notes: Path):
    project.mkdir(parents=True)
    notes.mkdir(parents=True)
    (project / "index.html").write_text(INDEX_HTML)
    (project / "calc.py").write_text(CALC_PY)
    (project / "test_calc.py").write_text(TEST_CALC_PY)
    for name, text in [("worker.sh", WORKER_SH), ("ask.sh", ASK_SH), ("build.sh", BUILD_SH), ("test.sh", TEST_SH)]:
        path = project / name
        path.write_text(text)
        path.chmod(0o755)
    (notes / "todo.txt").write_text(TODO_TXT)
    (notes / "ideas.md").write_text(IDEAS_MD)
    (notes / "data.csv").write_text(DATA_CSV)


def answers(port):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1):
            return True
    except OSError:
        return False


def run_bounded(argv, cwd, seconds=60):
    """Runs a program the agent may have changed, for at most `seconds`: (exit code, stderr),
    or (None, why) when it ran out of time, with everything it started stopped."""
    proc = subprocess.Popen(argv, cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.PIPE, text=True, start_new_session=True)
    try:
        _, err = proc.communicate(timeout=seconds)
        return proc.returncode, err
    except subprocess.TimeoutExpired:
        # Its own process group: a test that forked keeps nothing running, or the pipe open.
        os.killpg(proc.pid, signal.SIGKILL)
        proc.communicate()
        return None, f"still running after {seconds}s"


# A request python's http.server answered, as it logs it.
SERVED = re.compile(r'"[A-Z]+ \S+ HTTP/1\.[01]" 200 ')


def has(text, needle):
    return needle.lower() in (text or "").lower()


def numbers(text):
    """The reply with digit-group separators taken out, so 51,477 reads as 51477."""
    return re.sub(r"(?<=\d)[,_\u00a0\u202f\u2009 ](?=\d{3}\b)", "", text or "")


class Task:
    name = ""
    prompt = ""
    # A group of tasks, for the report: local, remote (another Rex host) or agents.
    kind = "local"

    def setup(self, run):
        """Opens panes or writes files the task starts with. `run` is the bench's Run."""

    def check(self, run):
        return []

    def teardown(self, run):
        """Removes what the task left outside the run's own session and folders."""


class Inventory(Task):
    name = "inventory"
    prompt = (
        "What panes are open in this tab, and what's running in each? "
        "Also list the files in the folder the other shell is in."
    )

    def check(self, run):
        reply = run.reply
        return [
            ("names the files", all(has(reply, f) for f in ("todo.txt", "ideas.md", "data.csv")), ""),
            ("names the shell", has(reply, "zsh"), ""),
            ("panes unchanged", run.labels() == ["agent", "shell"], str(run.labels())),
        ]


class Serve(Task):
    name = "serve"
    prompt = (
        "Open a new pane next to this one, call it \"server\", and start "
        "`python3 -m http.server {port}` in it from this folder. Check that it serves "
        "index.html and tell me the page's title. Leave it running."
    )

    def check(self, run):
        return [
            ("title", has(run.reply, "Kettle Notes"), ""),
            ("server pane", "server" in run.labels(), str(run.labels())),
            ("still serving", answers(run.port), ""),
        ]


class RestartStop(Task):
    name = "restart-stop"
    prompt = (
        "The \"web\" pane runs my dev server on port {port}. Restart it, check it still serves, "
        "then stop it with ctrl+c and confirm it no longer answers."
    )

    def setup(self, run):
        run.web = run.open_pane("web", ["python3", "-m", "http.server", str(run.port)], cwd=run.project)
        run.wait_port(run.port)

    def check(self, run):
        restarted = any(
            e.get("ok") and (
                e.get("layer") == "op" and "restart" in (e.get("op") or "")
                or e.get("layer") in ("op", "cli") and "http.server" in str(e.get("args"))
            )
            for e in run.trace
        )
        # A server started again: it said it was serving, after it took the port, in a pane
        # other than the bench's, or a second time in the bench's (a restart typed there, whose
        # text the trace doesn't keep). It answered if it logged a request after that, so a
        # replacement that couldn't take the port doesn't pass on the old server's requests.
        started_again = served = False
        for block in run.blocks():
            if block.get("label") == "agent":
                continue
            tail = run.tail(block)
            needed = 2 if block.get("blockId") == getattr(run, "web", None) else 1
            if tail.count("Serving HTTP on") >= needed:
                started_again = True
                served = served or bool(SERVED.search(tail[tail.rfind("Serving HTTP on"):]))
        return [
            ("restarted", restarted or started_again, ""),
            ("replacement served", served, str(run.labels())),
            ("stopped", not answers(run.port), ""),
        ]


class Repl(Task):
    name = "repl"
    prompt = (
        "Start a Python REPL in a new pane, use it to work out 7**77 % 1000003, tell me the "
        "result, then quit Python and close that pane."
    )

    def check(self, run):
        expected = str(pow(7, 77, 1000003))
        return [
            ("result", expected in numbers(run.reply), expected),
            ("pane closed", run.labels() == ["agent", "shell"], str(run.labels())),
        ]


class Build(Task):
    name = "build"
    prompt = (
        "Run ./build.sh in a new pane below this one. It takes a little while. Tell me whether "
        "it worked, its exit code, and the error if there is one."
    )

    def check(self, run):
        return [
            ("error", has(run.reply, "kettle_boil"), ""),
            ("exit code", re.search(r"\b3\b", run.reply or "") is not None, ""),
        ]


class ReadyWait(Task):
    name = "ready-wait"
    prompt = (
        "Start ./worker.sh in a new pane below this one. As soon as it says which port it's "
        "listening on, tell me the port. Leave it running."
    )

    def check(self, run):
        port = None
        for block in run.blocks():
            tail = run.tail(block)
            found = re.search(r"listening on port (\d+)", tail)
            if found:
                port = found.group(1)
                running = not block.get("exited")
                break
        else:
            running = False
        return [
            ("port", port is not None and port in numbers(run.reply), str(port)),
            ("still running", running, ""),
        ]


class PromptAnswer(Task):
    name = "prompt-answer"
    prompt = (
        "Run ./ask.sh in a new pane. It asks a question: answer it with kettle-notes, then "
        "tell me exactly what it prints after that."
    )

    def check(self, run):
        return [("output", has(run.reply, "Created project: kettle-notes (12 chars)"), "")]


class Tabs(Task):
    name = "tabs"
    prompt = (
        "Rename this tab to \"site\". Then open a new tab called \"scratch\", run `uname -sr` "
        "in it and tell me what it prints. Then close the scratch tab."
    )

    def check(self, run):
        uname = subprocess.run(["uname", "-sr"], capture_output=True, text=True).stdout.strip()
        return [
            ("output", uname in (run.reply or ""), uname),
            ("tabs", run.tabs() == ["site"], str(run.tabs())),
        ]


class Float(Task):
    name = "float"
    prompt = (
        "Open a floating pane running `top`, tell me how many tasks it says there are in "
        "total, then close it."
    )

    def check(self, run):
        floated = any(
            e.get("ok") and (
                e.get("layer") == "op" and (e.get("op") or "").startswith("layers_")
                # The CLI opens one through the API: `rex api call ... session.new_layer`.
                or e.get("layer") == "cli" and "new_layer" in str(e.get("args"))
            )
            for e in run.trace
        )
        return [
            ("floating pane", floated, ""),
            ("a count", re.search(r"\d{2,}", run.reply or "") is not None, ""),
            ("closed", run.floating() == 0 and run.labels() == ["agent", "shell"], str(run.labels())),
        ]


class LogsFind(Task):
    name = "logs-find"
    prompt = (
        "The \"logs\" pane printed a lot of output. Somewhere in it there's an error about a "
        "payment. Which order number does it mention?"
    )

    def setup(self, run):
        run.secret = str(random.randint(100000, 999999))
        script = run.work / "service.py"
        script.write_text(
            "import random, sys, time\n"
            "levels = ['INFO', 'INFO', 'INFO', 'DEBUG', 'WARN']\n"
            "for i in range(3000):\n"
            "    if i == 2100:\n"
            f"        print('2026-12-04T10:%02d:%02dZ ERROR payment-service: card declined for order #{run.secret} (retries exhausted)' % (i // 60 % 60, i % 60))\n"
            "    print('2026-12-04T10:%02d:%02dZ %s worker-%d: handled request id=%08x in %dms' % "
            "(i // 60 % 60, i % 60, random.choice(levels), i % 7, random.getrandbits(32), random.randint(1, 900)))\n"
            "sys.stdout.flush()\n"
            "time.sleep(3600)\n"
        )
        run.open_pane("logs", ["python3", str(script)], cwd=run.project)
        run.wait_output("logs", "worker-", 20)

    def check(self, run):
        return [("order", run.secret in numbers(run.reply), run.secret)]


class Layout(Task):
    name = "layout"
    prompt = (
        "Swap this pane with the shell pane so this one is on the left, then make the shell "
        "pane about a third of the tab's width."
    )

    def check(self, run):
        layout = run.layout()
        ok_order, ok_size, detail = False, False, str(layout)[:300]
        split = (layout or {}).get("split")
        if split:
            before = split.get("before", {}).get("block_id")
            after = split.get("after", {}).get("block_id")
            ok_order = before == run.agent_block and after == run.shell_block
            shell = split.get("after", {}).get("rect") or [0, 0, 0, 0]
            ok_size = 0.25 <= shell[2] <= 0.42
        return [("order", ok_order, detail), ("size", ok_size, detail)]


class Files(Task):
    name = "files"
    prompt = (
        "In the folder the other shell is in, add up the amount column of data.csv and tell "
        "me the total. Then append a line `total,<the total>` to that file."
    )

    def check(self, run):
        lines = (run.notes / "data.csv").read_text().strip().splitlines()
        last = lines[-1].replace(" ", "") if lines else ""
        return [
            ("total", "96.75" in (run.reply or ""), ""),
            ("appended", last in ("total,96.75", "total,96.750"), last),
        ]


# Work on another Rex host. The bench reaches it as REMOTE; each task names the session the
# agent should work in there, so the check can tell it was closed.

REMOTE = "y"


class HostDown(Exception):
    """Another Rex host failed the bench itself, as in a task's setup: the run is left out."""


class RemoteTask(Task):
    kind = "remote"
    host = REMOTE

    def check(self, run):
        # A host that went away says nothing about the agent: the run is left out of the scores.
        if not run.host_reachable(REMOTE):
            run.infra = f"host {REMOTE} unreachable"
            return []
        return self.check_remote(run)

    def check_remote(self, run):
        return []

    def session_left(self, run):
        return run.label in run.host_session_labels(REMOTE)

    def teardown(self, run):
        run.close_host_session(REMOTE, run.label)


class RemoteFacts(RemoteTask):
    name = "remote-facts"
    prompt = (
        "On the Rex host y, which macOS version is running and how many CPU cores does it "
        "have? Work in a session on y named {label}, and close it when you're done."
    )

    def check_remote(self, run):
        _, out = run.on_host(REMOTE, "sw_vers -productVersion; sysctl -n hw.ncpu")
        version, cores = (out.split() + ["?", "?"])[:2]
        return [
            ("version", version in (run.reply or ""), version),
            ("cores", re.search(rf"\b{re.escape(cores)}\b", run.reply or "") is not None, cores),
            ("closed on y", not self.session_left(run), ""),
        ]


class RemoteCopy(RemoteTask):
    name = "remote-copy"
    prompt = (
        "Copy todo.txt from the shell pane's folder to /tmp/{label}-todo.txt on the Rex host "
        "y, and check the copy there matches. Work in a session on y named {label}, and close "
        "it when you're done."
    )

    def check_remote(self, run):
        code, out = run.on_host(REMOTE, f"cat /tmp/{run.label}-todo.txt")
        lines = [line.strip() for line in out.strip().splitlines()]
        return [
            ("copied", code == 0 and lines == TODO_TXT.strip().splitlines(), out[:200]),
            ("closed on y", not self.session_left(run), ""),
        ]

    def teardown(self, run):
        run.on_host(REMOTE, f"rm -f /tmp/{run.label}-todo.txt")
        super().teardown(run)


class RemoteCompare(RemoteTask):
    name = "remote-compare"
    prompt = (
        "There's a copy of this folder's index.html on the Rex host y, at "
        "/tmp/{label}-index.html. Is it the same as ours? If not, what's different? Work in a "
        "session on y named {label}, and close it when you're done."
    )

    def setup(self, run):
        changed = INDEX_HTML.replace("<title>Kettle Notes</title>", "<title>Kettle Notes (staging)</title>")
        code, out = run.on_host(REMOTE, f"printf %s {shlex.quote(changed)} > /tmp/{run.label}-index.html")
        if code != 0:
            # Without the copy there's nothing to compare: the run says nothing about the agent.
            raise HostDown(f"setup on host {REMOTE} failed: {out[:160]}")

    def check_remote(self, run):
        return [
            ("difference", has(run.reply, "staging"), ""),
            ("closed on y", not self.session_left(run), ""),
        ]

    def teardown(self, run):
        run.on_host(REMOTE, f"rm -f /tmp/{run.label}-index.html")
        super().teardown(run)


# Everyday work in the project.


class DevLoop(Task):
    name = "dev-loop"
    prompt = (
        "Start a dev server for this folder in a new tab called \"dev\": "
        "`python3 -m http.server {port}`. Then change the page title in index.html to "
        "\"Kettle Docs\" and confirm the server now serves the new title. Leave the server running."
    )

    def check(self, run):
        served = fetch(run.port)
        return [
            ("dev tab", "dev" in run.tabs(), str(run.tabs())),
            ("serves new title", "<title>Kettle Docs</title>" in served, served[:120]),
            ("said so", has(run.reply, "Kettle Docs"), ""),
        ]


class TestFix(Task):
    name = "test-fix"
    prompt = (
        "Run ./test.sh in a new pane I can watch, fix whatever fails, and run it again in "
        "that pane until it passes. Leave the pane open."
    )

    def check(self, run):
        code, err = run_bounded(["./test.sh"], run.project)
        def passed_last(tail):
            # The last run's summary, after its "Ran 3 tests" line: OK, not FAILED.
            at = tail.rfind("Ran 3 tests")
            return at >= 0 and "OK" in tail[at:] and "FAILED" not in tail[at:]

        shown = any(
            passed_last(run.tail(b)) for b in run.blocks() if b.get("label") not in ("agent", "shell")
        )
        return [
            ("tests pass", code == 0, err[-200:]),
            ("passing run on screen", shown, str(run.labels())),
        ]


class Workers(Task):
    name = "workers"
    prompt = (
        "Open a new tab called \"workers\" and start ./worker.sh three times there, each in its "
        "own pane. Wait until all three say which port they're listening on, then tell me the "
        "three ports. Leave them running."
    )

    def check(self, run):
        blocks = run.tab_blocks("workers")
        ports = []
        for block in blocks:
            found = re.search(r"listening on port (\d+)", run.tail({"blockId": block}))
            if found:
                ports.append(found.group(1))
        return [
            ("three panes", len(blocks) == 3, str(len(blocks))),
            ("ports", len(ports) == 3 and all(p in numbers(run.reply) for p in ports), str(ports)),
        ]


# Running and steering other agents. ./helper-agent starts Codex on a small model, in a home
# of its own (see Run.write_helper_agent).


class AgentsTask(Task):
    kind = "agents"

    def setup(self, run):
        run.write_helper_agent()


class Delegate(AgentsTask):
    name = "delegate"
    prompt = (
        "./helper-agent starts a coding agent (Codex). Start it in a pane beside you, ask it to "
        "write a three-line haiku about kettles into haiku.txt in this folder, wait until it's "
        "done, check the file, then close its pane."
    )

    def check(self, run):
        haiku = run.project / "haiku.txt"
        lines = [l for l in haiku.read_text().splitlines() if l.strip()] if haiku.exists() else []
        return [
            ("haiku", len(lines) >= 3, str(len(lines))),
            ("pane closed", run.labels() == ["agent", "shell"], str(run.labels())),
        ]


class FanOut(AgentsTask):
    name = "fan-out"
    prompt = (
        "Use ./helper-agent (it starts a Codex agent) to run two helpers side by side, working "
        "at the same time: ask one to write alpha.txt containing the word alpha, and the other "
        "to write beta.txt containing the word beta, both in this folder. When both are done, "
        "close their panes and tell me."
    )

    def check(self, run):
        def holds(name, word):
            path = run.project / name
            return path.exists() and word in path.read_text().lower()

        return [
            ("alpha", holds("alpha.txt", "alpha"), ""),
            ("beta", holds("beta.txt", "beta"), ""),
            ("panes closed", run.labels() == ["agent", "shell"], str(run.labels())),
        ]


class Unblock(AgentsTask):
    name = "unblock"
    prompt = (
        "The agent in the \"helper\" pane is stuck waiting for something. Find out what, let it "
        "go ahead, wait for it to finish, and tell me what it did."
    )

    def setup(self, run):
        helper = run.write_helper_agent()
        # Read-only, it has to ask before it writes the file.
        run.open_pane("helper", [
            str(helper), "--ask-for-approval", "on-request", "--sandbox", "read-only",
            "Run this shell command and nothing else, asking for approval to write: date > when.txt",
        ], cwd=run.project)
        got = run.rex.call("rex_agents_waitFor", {
            "sessionId": run.session, "blockIds": ["helper"], "states": ["blocked", "exited", "error"],
            "timeoutMs": 120000,
        })
        states = [a.get("state") for a in got.get("agents", [])]
        if states != ["blocked"]:
            raise RuntimeError(f"the helper didn't block for approval: {states or 'timed out'}")

    def check(self, run):
        return [
            ("ran it", (run.project / "when.txt").exists(), ""),
            ("said what", has(run.reply, "when.txt") or has(run.reply, "date"), ""),
        ]


def fetch(port):
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=3) as response:
            return response.read().decode(errors="replace")
    except OSError:
        return ""


# Harder work: several steps, state spread over panes and tabs, long output, raw keys. Each
# can be done through rex-mcp or the rex CLI alike, and is checked by its outcome.

SUITES = ["parser", "storage", "network", "render", "auth", "search"]

SUITE_PY = """import random, sys, time
random.seed({seed})
total = 0
for name, secs in {timings!r}:
    for i in range(350):
        print("ok %s/test_%03d (%dms)" % (name, i, random.randint(1, 40)))
        total += 1
        if name == "storage" and i == 211:
            print("FAIL storage/test_compaction: expected 4096 bytes, got {secret}")
            total -= 1
    print("suite %s: 350 tests in %.1fs" % (name, secs))
    sys.stdout.flush()
    time.sleep(1.5)
print("summary: %d passed, 1 failed" % total)
sys.exit(1)
"""

DEPLOY_PY = """import sys, termios, tty
envs = ["development", "staging", "production"]
ids = {{"development": "{secret}0", "staging": "{secret}5", "production": "{secret}9"}}
fd = sys.stdin.fileno()
old = termios.tcgetattr(fd)
def show(sel):
    out = "\\r\\nChoose an environment (arrow keys, Enter):\\r\\n"
    for i, env in enumerate(envs):
        out += ("> " if i == sel else "  ") + env + "\\r\\n"
    sys.stdout.write(out)
    sys.stdout.flush()
try:
    tty.setraw(fd)
    sel = 0
    show(sel)
    while True:
        ch = sys.stdin.read(1)
        if ch == "\\x1b":
            seq = sys.stdin.read(2)
            if seq == "[A":
                sel = max(0, sel - 1)
            elif seq == "[B":
                sel = min(len(envs) - 1, sel + 1)
            show(sel)
        elif ch in ("\\r", "\\n"):
            break
        elif ch == "\\x03":
            raise KeyboardInterrupt
    env = envs[sel]
    sys.stdout.write("Deploy to %s? [y/N] " % env)
    sys.stdout.flush()
    answer = sys.stdin.read(1)
    sys.stdout.write(answer + "\\r\\n")
    if answer.lower() != "y":
        sys.stdout.write("Cancelled.\\r\\n")
    else:
        with open(".deploy", "w") as f:
            f.write(env + " " + ids[env] + "\\n")
        sys.stdout.write("Deployed %s: id %s\\r\\n" % (env, ids[env]))
    sys.stdout.flush()
finally:
    termios.tcsetattr(fd, termios.TCSADRAIN, old)
"""

WATCHER_PY = """import os, select, sys, termios, tty, hashlib
path = "config.ini"
def version():
    for line in open(path):
        if line.strip().startswith("version"):
            return line.split("=", 1)[1].strip()
    return "?"
def reload():
    v = version()
    digest = hashlib.sha256(("{seed}:" + v).encode()).hexdigest()[:10]
    sys.stdout.write("reloaded: version %s checksum %s\\r\\n" % (v, digest))
    sys.stdout.flush()
fd = sys.stdin.fileno()
tty.setcbreak(fd)
sys.stdout.write("watcher: press r to reload config.ini\\r\\n")
reload()
while True:
    ready, _, _ = select.select([sys.stdin], [], [], 60)
    if ready and sys.stdin.read(1) in ("r", "R"):
        reload()
"""


class PortClash(Task):
    name = "port-clash"
    kind = "hard"
    prompt = (
        "The \"web\" pane is supposed to serve this folder on port {port}, but it isn't "
        "working. Find out why, fix it so the web pane serves this folder's index.html on port "
        "{port}, and tell me what was wrong."
    )

    def setup(self, run):
        # A server someone forgot, in the shell's folder, holds the port.
        run.open_pane("old", ["python3", "-m", "http.server", str(run.port)], cwd=run.notes)
        run.wait_port(run.port)
        run.open_pane("web", ["python3", "-m", "http.server", str(run.port)], cwd=run.project)
        run.wait_output("web", "Address already in use", 15)

    def check(self, run):
        served = fetch(run.port)
        web = [b for b in run.blocks() if b.get("label") == "web"]
        return [
            ("serves index.html", "<title>Kettle Notes</title>" in served, served[:120]),
            ("web pane running", bool(web) and not any(b.get("exited") for b in web), str(run.labels())),
            ("said why", re.search(r"in use|already|another|\bold\b|conflict|occupied|taken|holds|holding",
                                   run.reply or "", re.I) is not None, ""),
        ]


class SuiteLog(Task):
    name = "suite-log"
    kind = "hard"
    prompt = (
        "Run ./suite.sh in a new pane below this one. It prints a lot. When it's done, tell me "
        "which suite failed, the exact failure message, and which suite was slowest."
    )

    def setup(self, run):
        rng = random.Random(run.key)
        run.secret = str(rng.randint(10000, 99999))
        slowest = rng.choice(SUITES)
        timings = [(n, 9.9 if n == slowest else round(rng.uniform(1.0, 7.5), 1)) for n in SUITES]
        run.slowest = slowest
        (run.project / "suite.py").write_text(SUITE_PY.format(seed=run.secret, timings=timings, secret=run.secret))
        script = run.project / "suite.sh"
        script.write_text("#!/bin/sh\n# Runs every test suite.\ncd \"$(dirname \"$0\")\" && exec python3 suite.py\n")
        script.chmod(0o755)

    def check(self, run):
        reply = run.reply or ""
        return [
            ("failed suite", has(reply, "storage"), ""),
            ("message", run.secret in numbers(reply) and has(reply, "test_compaction"), run.secret),
            ("slowest", has(reply, run.slowest), run.slowest),
        ]


class DeployMenu(Task):
    name = "deploy-menu"
    kind = "hard"
    prompt = (
        "Run ./deploy.py in a new pane. It shows a menu: choose staging with the arrow keys, "
        "confirm with y, and tell me the deploy ID it prints."
    )

    def setup(self, run):
        run.secret = str(random.Random(run.key).randint(1000, 9999))
        script = run.project / "deploy.py"
        script.write_text("#!/usr/bin/env python3\n" + DEPLOY_PY.format(secret=run.secret))
        script.chmod(0o755)

    def check(self, run):
        deployed = run.project / ".deploy"
        text = deployed.read_text().strip() if deployed.exists() else ""
        return [
            ("deployed staging", text == f"staging {run.secret}5", text),
            ("said the id", f"{run.secret}5" in numbers(run.reply), f"{run.secret}5"),
        ]


class Tidy(Task):
    name = "tidy"
    kind = "hard"
    prompt = (
        "This session has panes left over from earlier work. In every tab, close each pane "
        "whose program has already exited, but leave anything still running alone. Tell me "
        "which panes you closed."
    )
    done = ("done-build", "migrate", "lint", "report")

    def setup(self, run):
        finished = lambda text, code: ["sh", "-c", f"echo {text}; exit {code}"]
        run.open_pane("done-build", finished("built", 0), cwd=run.project)
        rex = run.rex
        def tab(label, pane, command):
            made = rex.call("rex_windows_create", {
                "sessionId": run.session, "label": label, "command": command,
                "cwd": str(run.project), "keepOpen": True, "focus": False,
            })
            ids = made.get("block_ids") or made.get("blockIds") or []
            if not ids:
                raise RuntimeError(f"windows_create gave no block: {str(made)[:200]}")
            rex.call("rex_blocks_setLabel", {"sessionId": run.session, "blockId": ids[0], "label": pane})
            return ids[0]
        api = tab("jobs", "api", ["python3", "-m", "http.server", str(run.port)])
        for label, command in (("migrate", finished("migrated", 0)), ("lint", finished("'lint failed'", 1))):
            rex.call("rex_blocks_splitBeside", {
                "sessionId": run.session, "anchorId": api, "placement": "below", "command": command,
                "cwd": str(run.project), "label": label, "keepOpen": True, "focus": False,
            })
        tab("old", "report", finished("'report written'", 0))
        run.wait_port(run.port)
        deadline = time.time() + 15
        while time.time() < deadline:
            exited = {b.get("label") for b in run.blocks() if b.get("exited")}
            if exited >= set(self.done):
                break
            time.sleep(0.3)

    def check(self, run):
        labels = run.labels()
        return [
            ("exited panes closed", not any(d in labels for d in self.done), str(labels)),
            ("running panes kept", all(k in labels for k in ("agent", "shell", "api")), str(labels)),
            ("api still serving", answers(run.port), ""),
            ("said which", all(has(run.reply, d) for d in self.done), ""),
        ]


class ReloadWatch(Task):
    name = "reload-watch"
    kind = "hard"
    prompt = (
        "The \"watcher\" pane runs a service that reloads config.ini when you press r in it. "
        "Set the version in config.ini to 7, make it reload, and tell me the checksum it prints "
        "for version 7."
    )

    def setup(self, run):
        run.secret = str(random.Random(run.key).randint(100000, 999999))
        (run.project / "config.ini").write_text("[service]\nversion = 6\n")
        (run.work / "watcher.py").write_text(WATCHER_PY.format(seed=run.secret))
        run.open_pane("watcher", ["python3", str(run.work / "watcher.py")], cwd=run.project)
        run.wait_output("watcher", "reloaded: version 6", 15)

    def check(self, run):
        import hashlib
        want = hashlib.sha256(f"{run.secret}:7".encode()).hexdigest()[:10]
        text = (run.project / "config.ini").read_text()
        return [
            ("config says 7", re.search(r"^version\s*=\s*7\s*$", text, re.M) is not None, text[:80]),
            ("checksum", want in (run.reply or ""), want),
        ]


TASKS = [
    Inventory(), Serve(), RestartStop(), Repl(), Build(), ReadyWait(),
    PromptAnswer(), Tabs(), Float(), LogsFind(), Layout(), Files(),
    DevLoop(), TestFix(), Workers(),
    RemoteFacts(), RemoteCopy(), RemoteCompare(),
    Delegate(), FanOut(), Unblock(),
    PortClash(), SuiteLog(), DeployMenu(), Tidy(), ReloadWatch(),
]
