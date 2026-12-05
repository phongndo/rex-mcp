"""Runs rex-mcp over stdio with its guidance taken out, for the bench's `bare:` arms.

The client gets no server instructions, and rex_search({}) returns no guide, so all an agent
has to go on is the tools themselves: their names, descriptions and schemas.

    python3 bare_proxy.py /path/to/rex-mcp stdio --mode tools
"""

import json
import subprocess
import sys
import threading


def strip(message):
    result = message.get("result")
    if not isinstance(result, dict):
        return message
    # initialize (and server/discover) carry the server instructions.
    result.pop("instructions", None)
    structured = result.get("structuredContent")
    if isinstance(structured, dict) and "here" in structured and "instructions" in structured:
        structured.pop("instructions")
        for block in result.get("content") or []:
            if block.get("type") != "text":
                continue
            try:
                body = json.loads(block["text"])
            except ValueError:
                continue
            if isinstance(body, dict):
                body.pop("instructions", None)
                block["text"] = json.dumps(body)
    return message


def main():
    child = subprocess.Popen(sys.argv[1:], stdin=subprocess.PIPE, stdout=subprocess.PIPE)

    def forward_requests():
        for line in sys.stdin.buffer:
            child.stdin.write(line)
            child.stdin.flush()
        child.stdin.close()

    threading.Thread(target=forward_requests, daemon=True).start()
    for line in child.stdout:
        try:
            line = (json.dumps(strip(json.loads(line))) + "\n").encode()
        except ValueError:
            pass
        sys.stdout.buffer.write(line)
        sys.stdout.buffer.flush()
    sys.exit(child.wait())


if __name__ == "__main__":
    main()
