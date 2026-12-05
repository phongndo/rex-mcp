#!/usr/bin/env python3
"""Sort a bench's failed Rex calls by cause, per arm, to read beside the score.

The score counts every failed call alike. These causes say whose doing a failure was:

usage     the agent called Rex wrong: a bad argument, flag, command or tool name.
target    the agent named something that isn't there: a pane, session or file.
host      a host couldn't be reached, under a right name or a wrong one.
probe     a check that something is down, which fails when it is: a tunnel to a
          stopped server.
policy    the grant refused the call, or asked for approval.
script    a rex_execute script or rex_call failed with no Rex call failing in it.
relayed   a program's own exit status that a CLI call passed on (counted only by
          bench results from before rex_wrapper.py stopped counting them).
other     anything else.

    scripts/agent-bench/causes.py results.jsonl [more.jsonl ...]
"""

import argparse
import collections
import json
import re
from pathlib import Path

CAUSES = ["usage", "target", "host", "probe", "policy", "script", "relayed", "other"]

USAGE_CODES = {"RexInvalidInput", "RexBadRequest", "RexMethodNotFound", "RexNotSupported"}
TARGET_CODES = {"RexNotFound", "RexSessionNotFound", "RexTerminalExited", "RexConflict"}
HOST_CODES = {
    "RexConnectionError", "RexConnectionLost", "RexHostNotFound", "RexHandshakeError",
    "RexRequestTimeout", "RexClientUnavailable",
}
SCRIPT_CODES = {"ScriptError", "OutOfMemory", "OutOfFuel", "Timeout", "EngineError"}
CLI_HOST = re.compile(r"could not be reached|connecting to Rex server|ssh could not connect", re.I)
CLI_USAGE = re.compile(
    r"unknown (shorthand )?flag|unknown command|unknown flag|requires? (at least|exactly)|accepts \d|"
    r"invalid argument|required flag|flag needs an argument|Usage:",
    re.I,
)
CLI_TARGET = re.compile(r"not found|no such|does not exist|matches several", re.I)
RELAYED = re.compile(r"^Error: (exit status \d+|wait timed out\b)")


def classify(failure):
    code = failure.get("code") or ""
    message = failure.get("message") or ""
    if code == "RexTunnelFailed":
        return "probe"
    if code in ("PolicyDenied", "ApprovalRequired"):
        return "policy"
    if code in USAGE_CODES:
        return "usage"
    if code in TARGET_CODES:
        return "target"
    if code in HOST_CODES:
        return "host"
    if code in SCRIPT_CODES:
        return "script"
    if code.startswith("exit "):
        # A rex CLI call: its exit status and what it printed.
        if RELAYED.match(message):
            return "relayed"
        if CLI_HOST.search(message):
            return "host"
        if CLI_USAGE.search(message) or code == "exit 2":
            return "usage"
        if CLI_TARGET.search(message):
            return "target"
    return "other"


def tally(runs):
    """Per arm: runs, failed calls per run, and each cause's failed calls per run."""
    arms = {}
    for run in runs:
        if run.get("infra"):
            continue
        arm = arms.setdefault(run["arm"], {"runs": 0, "failures": 0, **{c: 0 for c in CAUSES}})
        arm["runs"] += 1
        arm["failures"] += run.get("failures", 0)
        for failure in run.get("failed", []):
            arm[classify(failure)] += 1
    return arms


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("results", nargs="+", type=Path)
    args = parser.parse_args()
    runs = [json.loads(line) for path in args.results for line in path.read_text().splitlines() if line.strip()]
    arms = tally(runs)
    print("arm".ljust(10) + "runs".rjust(6) + "fail/run".rjust(10) + "".join(c.rjust(9) for c in CAUSES))
    for name, arm in arms.items():
        n = arm["runs"] or 1
        print(name.ljust(10) + str(arm["runs"]).rjust(6) + f"{arm['failures'] / n:10.3f}"
              + "".join(f"{arm[c] / n:9.3f}" for c in CAUSES))
    examples = collections.defaultdict(collections.Counter)
    for run in runs:
        for failure in run.get("failed", []):
            cause = classify(failure)
            if cause in ("usage", "target", "other"):
                text = re.sub(r"[0-9a-f-]{8,}", "…", " ".join((failure.get("message") or "").split())[:110])
                examples[(run["arm"], cause)][f"{failure.get('name')} {failure.get('code')}: {text}"] += 1
    if examples:
        print("\nUsage, target and other failures:")
        for (arm, cause), found in sorted(examples.items()):
            for text, n in found.most_common(6):
                print(f"  {arm:8} {cause:7} {n:3}  {text}")


if __name__ == "__main__":
    main()
