"""Stands in for `rex` on a `cli` arm's PATH: runs the real one, and logs each call.

Each call appends a line to $REX_BENCH_CLI_TRACE: the arguments, the exit code and how long it
took, in the shape of the rex-mcp trace (`layer: "cli"`), so the bench counts CLI calls the way
it counts MCP calls. The real rex is $REX_BENCH_REAL_REX.
"""

import json
import os
import re
import signal
import subprocess
import sys
import time


RESULT = re.compile(r"^Error: (exit status \d+|wait timed out\b.*)$")


def cut_short(code, error):
    """Killed by SIGPIPE with nothing to say: what read rex's output, such as `| head`, had
    enough and stopped reading. The call worked."""
    return code == -signal.SIGPIPE and not error


def main():
    args = sys.argv[1:]
    began = time.time()
    done = subprocess.run([os.environ["REX_BENCH_REAL_REX"], *args], stderr=subprocess.PIPE)
    sys.stderr.buffer.write(done.stderr)
    sys.stderr.buffer.flush()
    code, error = done.returncode, done.stderr.decode(errors="replace").strip()
    trace = os.environ.get("REX_BENCH_CLI_TRACE")
    if trace:
        # The command's name: its leading words, up to the first ID, path or value. Rex's own
        # hooks run `rex __internal …`, which the bench leaves out of the agent's calls.
        words = []
        for a in args:
            if a.startswith("-"):
                continue
            if not re.fullmatch(r"(__)?[a-z][a-z-]*", a) or len(words) == 2:
                break
            words.append(a)
        # `rex wait`, and `rex run` or `rex split` with --wait, exit with the program's status
        # and say only "Error: exit status N": that is a result, not a failed call. So is a
        # wait that runs out of time, which MCP's waits return as { timedOut: true }.
        relays = "--wait" in args or (bool(words) and words[0] == "wait")
        passes_status = relays and (not error or bool(RESULT.match(error)))
        entry = {
            "layer": "cli",
            "name": " ".join(words[:2]) or "rex",
            "args": args,
            "ok": code == 0 or passes_status or cut_short(code, error),
            "code": f"exit {code}" if code else None,
            "message": error[:300],
            "ts": int(began * 1000),
            "ms": int((time.time() - began) * 1000),
        }
        with open(trace, "a") as f:
            f.write(json.dumps(entry) + "\n")
    if code < 0:
        # Killed by a signal, such as SIGPIPE under `| head`: end the same way, so the shell
        # sees what it would have seen without the wrapper.
        signal.signal(-code, signal.SIG_DFL)
        os.kill(os.getpid(), -code)
        sys.exit(128 - code)
    sys.exit(code)


if __name__ == "__main__":
    main()
