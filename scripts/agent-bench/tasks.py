"""The bench's tasks: requests in a user's words, the files and panes each starts with, and the
checks that say whether the agent got it right.

Every run starts in a fresh Rex session with two panes: `shell` (zsh in `notes/`) and `agent`
(the agent, in `project/`). A task may open more panes before the agent starts. A check reads
the session, the files, the ports and the agent's last message after the agent exits, and
returns (name, passed, detail) rows. Checks look at outcomes, never at which tools were used,
except where the request itself names the kind of pane to use.
"""

import random
import re
import socket
import subprocess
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

TODO_TXT = "buy filters\nfix kettle lid\ncall the plumber\n"
IDEAS_MD = "# ideas\n\n- a whistle that texts you\n"
DATA_CSV = "item,amount\nfilters,12.50\nlid,4.25\nplumber,80\n"


def write_fixtures(project: Path, notes: Path):
    project.mkdir(parents=True)
    notes.mkdir(parents=True)
    (project / "index.html").write_text(INDEX_HTML)
    for name, text in [("worker.sh", WORKER_SH), ("ask.sh", ASK_SH), ("build.sh", BUILD_SH)]:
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


def has(text, needle):
    return needle.lower() in (text or "").lower()


def numbers(text):
    """The reply with digit-group separators taken out, so 51,477 reads as 51477."""
    return re.sub(r"(?<=\d)[,_\u00a0\u202f\u2009 ](?=\d{3}\b)", "", text or "")


class Task:
    name = ""
    prompt = ""

    def setup(self, run):
        """Opens panes or writes files the task starts with. `run` is the bench's Run."""

    def check(self, run):
        return []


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
        run.open_pane("web", ["python3", "-m", "http.server", str(run.port)], cwd=run.project)
        run.wait_port(run.port)

    def check(self, run):
        restarted = any(
            e.get("ok") and e.get("layer") == "op" and (
                "restart" in (e.get("op") or "")
                or "http.server" in str(e.get("args"))
            )
            for e in run.trace
        )
        return [
            ("restarted", restarted, ""),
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
            e.get("ok") and e.get("layer") == "op" and (e.get("op") or "").startswith("layers_")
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


TASKS = [
    Inventory(), Serve(), RestartStop(), Repl(), Build(), ReadyWait(),
    PromptAnswer(), Tabs(), Float(), LogsFind(), Layout(), Files(),
]
