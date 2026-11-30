# Tools

rex-mcp exposes Rex operations in two modes.

| Mode | Tools the client sees | Use for |
|---|---|---|
| `codemode` (default) | `rex_search`, `rex_describe`, `rex_execute` | Most clients |
| `tools` | One tool per operation, such as `rex_sessions_list` | Clients that already run their own Code Mode |

Each client sees only the operations its preset allows. `rex_search` and `rex_describe` list them with their schemas and required scopes.

## Schemas and errors

Every operation is defined once in Rust (`crates/rex-mcp-server/src/tools.rs`): an input type, an output type, and the error codes it can fail with. Both modes run on that one definition and use the same handlers and permission checks.

- `rex_describe` and `describeTool(name)` return each operation's `inputSchema`, `outputSchema` and `errors`, a list of `{ code, description }`.
- `describeTool(name)` lists every code the operation can fail with. To keep `rex_describe` small, each of its tools lists only its own codes, and its `sharedErrors` names the groups of codes it shares with other tools: `rexApi` for operations that call Rex, and `common` for all of them. The response lists each group's codes once, in its top-level `sharedErrors`.
- In `tools` mode, `tools/list` carries the input schema, and also `outputSchema` for operations whose results are always small objects, such as the waits. Every tool's `_meta["rex-mcp/errors"]` lists its error codes, and `_meta["rex-mcp/resultSchema"]` holds the result schema when `outputSchema` is left out.
- Operations that wrap one Rex API call return Rex's response unchanged. Their output schema is Rex's own schema for that method, from a snapshot of what Rex's `help.all` reports. It is open to fields a newer Rex adds, which rex-mcp passes through. `rexMethod` (or `rexBlockMethod` for terminal methods) names the method.
- Arguments are camelCase, as the schemas show. Top-level snake_case spellings such as `session_id` are accepted too, so arguments can match the snake_case fields Rex returns.

A failure has a stable code, a readable message and, for some codes, details:

| Where | What you get |
|---|---|
| Code Mode | A thrown `RexToolError`. Switch on `e.code` (also available as `e._tag`). `e.message` is `"<code>: <text>"`. Details are own properties, such as `e.exitCode` or `e.approvalId`. |
| `tools` mode | A result with `isError: true` whose text is `"<code>: <text>"`, and the same tagged object in `_meta["rex-mcp/error"]`. |

```ts
try {
  const r = await tools.rex_terminals_waitForExit({ sessionId, blockId, timeoutMs: 60000 });
  if (r.timedOut) return "still running";
  return r.exit.exitCode === 0 ? "passed" : `failed with ${r.exit.exitCode}`;
} catch (e) {
  if (e.code === "RexConnectionLost") return "lost the connection to Rex; the program may still be running";
  if (e.code === "RexBlockClosed") return "the pane closed";
  throw e;
}
```

A non-zero exit code and a timeout are results, not errors. Common codes:

| Code | Meaning |
|---|---|
| `PolicyDenied` | The grant does not allow the call. |
| `ApprovalRequired` | The grant can ask the user. Details carry `approvalId`. |
| `RexInvalidInput` | Arguments are missing or malformed. The message names the tool and the field. |
| `RexConnectionLost` | The connection to Rex dropped during the call. |
| `RexSessionNotFound`, `RexNotFound` | The session, block or other target does not exist. |
| `RexTerminalExited` | The program exited before `waitForOutput` matched. Details carry `exitCode`. |
| `RexBlockClosed` | The pane closed. |

## Naming targets

`sessionId`, `blockId`, `anchorId` and `windowId` take a full ID (`session:…`, `block:…`, `window:…`), a label, the end of an ID (4 to 32 hex digits), or, for a window, its position such as `2`. Blocks and windows are looked up in the call's session.

- **Before any check:** rex-mcp resolves the name to a full ID before it checks permissions, so the audit log and any approval request record the ID.
- **No match:** fails with `RexSessionNotFound` for a session, or `RexNotFound` for a block or window.
- **Several matches:** fails with `RexInvalidInput`, and the message lists the candidates' IDs.
- **Limited grants:** a grant limited to some sessions matches only the sessions it may use. A label of any other session reads as not found. In a session it may not use, it can't look up block or window names at all. With full IDs, the call can still ask for approval, so an approval always names a fixed target.

## Code Mode

`rex_execute` runs a JavaScript or TypeScript function body. Use `await` at the top level and `return` the result. Inside the script:

- `tools.rex_*` are the Rex operations. Calls are async, so independent calls can run concurrently.
- `rex_search` and `describeTool` look up operations.
- `here` is the caller's `{ sessionId, blockId }` when rex-mcp runs inside a Rex terminal.
- `console.log` output is returned with the result.

```ts
const { sessionId } = here;
const { block_ids: [blockId] } = await tools.rex_blocks_splitBeside({
  sessionId, anchorId: here.blockId, placement: "right",
});
const { markId } = await tools.rex_terminals_writeLine({ sessionId, blockId, text: "cargo test" });
const result = await tools.rex_terminals_waitForOutput({
  sessionId, blockId, since: markId,
  match: { type: "regex", value: "^test result:" }, timeoutMs: 300000,
});
return { result, tail: await tools.rex_terminals_readTail({ sessionId, blockId }) };
```

Operations that wrap a Rex API call return Rex's response as is, with snake_case fields such as `block_ids`.

Scripts run in an embedded engine with a 64 MiB memory limit, an instruction budget, and a deadline. The deadline defaults to 2 minutes and `timeoutMs` can raise it to 10. Scripts can't reach the network or the file system except through Rex operations, and every operation is checked against the caller's permissions.

Long scripts and waits send MCP progress notifications every 15 seconds so clients don't time out.

## Running commands and waiting

`terminals_run` runs a command in a new pane, waits for it to exit, and returns its exit code and the end of its output:

```json
{ "sessionId": "session:…", "script": "cargo test 2>&1", "timeoutMs": 300000 }
```

It returns `{ timedOut, exitCode, output, truncated, blockId, closed }`. Pass `command` (a program and its arguments) or `script` (a line for `sh -c`).

- **Placement:** the pane opens below your own pane without taking focus. Change that with `anchorId`, `placement`, `newWindow` or `focus`.
- **Closing:** the pane is closed once its output is read, unless you pass `keepOpen`.
- **Timeout:** a program still running at `timeoutMs` keeps running. `blockId` names its pane, for `terminals_waitForExit` or `terminals_follow`.
- **Exit codes:** a non-zero code is a result, not an error. A program ended by a signal reports `-1`.

`terminals_run`, `blocks_splitBeside`, `windows_create` and `sessions_create` take the same options for the terminal they start:

| Option | Effect |
|---|---|
| `cwd` | Working directory |
| `command` | A program and its arguments, instead of an interactive shell |
| `shell` | The shell to start or to run `command` through. `"none"` starts `command` directly. |
| `login` | Start a login shell, which reads the profile. On by default. |
| `interactive` | Also read interactive startup files such as `~/.zshrc`, for programs whose PATH is set there |
| `keepOpen` | Keep the terminal open after its program exits |
| `initialInput` | Text to type once the program starts. No newline is added. |
| `pathPrepend` | Directories to put first on PATH |
| `size` | `{ columns, rows }` |

Choosing the program with `command`, `shell` or `pathPrepend`, or typing with `initialInput`, needs `rex:write`, like typing into a terminal. This applies in explicit layouts too. `terminals_run` also needs `rex:layout`.

### Typing and waiting in an existing terminal

`terminals_writeLine` types a line and presses Return. It returns a `markId` for that point in the output. Pass it as `since` to `terminals_waitForOutput` so the wait ignores earlier scrollback and the command you typed. `terminals_mark` creates a mark without typing anything.

| Operation | Returns when |
|---|---|
| `terminals_waitForOutput` | A line matches a substring or regular expression |
| `terminals_waitForQuiet` | The terminal prints nothing for a given time |
| `terminals_waitForExit` | The program in the terminal exits |
| `events_waitFor` | A matching Rex event arrives |

Waits are driven by Rex's output stream, not by polling. Regular expressions use the Rust `regex` crate, which runs in linear time. A wait that runs out of time returns `{ timedOut: true }`, not an error. If the connection to Rex drops during `terminals_waitForExit` or `events_waitFor`, the wait fails with `RexConnectionLost` rather than waiting out its timeout.

`events_waitFor` returns a `cursor` with every result, including a timeout. Pass it back as `after` to get the next matching event, even one that arrived between the two calls:

```ts
let after;
for (;;) {
  const r = await tools.rex_events_waitFor({ sessionId, type: "child_exited", after, timeoutMs: 60000 });
  after = r.cursor;
  if (r.timedOut) continue;
  if (r.gap) console.log("some events may have been missed");
  // handle r.event
}
```

rex-mcp keeps the last 4096 events for each Rex host once a wait has started.

- **When `gap` is true:** events after the cursor may have been lost, because the connection to Rex dropped, rex-mcp restarted, or the cursor is older than the kept events. A timed-out result reports `gap` too, since the next wait starts after the missing events.
- **Filters:** pass the cursor with the same filters it came from.

`terminals_readTail` returns the last lines of a terminal, and `terminals_read` returns its whole screen and scrollback.

## Keys, panes and layout

`terminals_sendKeys` presses keys the way `rex send-key` does, for full-screen programs, prompts and interrupts:

```json
{ "sessionId": "work", "blockId": "editor", "keys": ["esc", ":", "w", "q", "enter"] }
```

- **Key names:** a key is a name such as `enter`, `tab`, `esc`, `up` or `f5`, a character such as `a`, `A` or `?`, or a physical key such as `[KeyQ]`, with modifiers joined by `+`: `ctrl+c`, `shift+tab`, `alt+left`, `cmd+k`.
- **Layout:** characters are read with a US keyboard layout. To type text exactly, use `terminals_write`.
- **Validation:** every key is checked before any is sent, so a typo sends nothing.

| Operation | Does |
|---|---|
| `layers_create` | Opens a floating pane over a window. `bounds` is `[x, y, w, h]` as fractions of the window. |
| `layers_float` | Moves a pane out of the layout into a floating layer |
| `layers_resize`, `layers_setState`, `layers_raise`, `layers_lower` | Move, minimize, restore and restack floating layers |
| `layers_close` | Closes a floating layer and its panes |
| `blocks_move` | Moves a pane, or places a detached one, beside another pane |
| `blocks_swap`, `blocks_detach` | Swap two panes, or take one out of its window while it keeps running |
| `windows_move` | Reorders windows (tabs) |
| `terminals_size`, `terminals_resize` | Read a terminal's size, or ask for one |
| `terminals_clipboardRead` | Reads text a program copied with OSC 52. Rex keeps each copy for about a minute. |

Floating layers are identified by `layerId`, which `sessions_view` lists under each window's `layers`.

`terminals_clipboardRead` needs `rex:files`, like reading a file, because copies can hold secrets. For the same reason, a grant without `rex:files` gets `clipboard_written` and `selection_copied` events from `events_waitFor` without their `text`, replaced by `text_withheld`. Its webhooks don't receive those events at all.

## Following a terminal

`terminals_follow` returns the complete lines a terminal printed since a cursor. Call it without `cursor` to get a starting point. Then pass back the returned `cursor` with `timeoutMs` to wait for more.

- `partial` is the terminal's last line while its program runs, such as a prompt or a progress bar. It is not counted as read. Rex doesn't report where the cursor is, so a finished line that nothing has followed yet is `partial` too: it moves into `lines` once more output arrives or the program exits.
- `alignment: "unaligned"` means the terminal was cleared, or more was printed since the cursor than the read window holds, so some lines were missed. Treat the lines as a fresh start.

Follows and waits on the same terminal share one Rex data connection, so they can run at the same time.

## Files

`terminals_readFile` reads a file from the machine a terminal runs on. Small files are returned inline. For larger files, pass `chunkBytes` (up to 1 MiB) to read in pages:

1. Each page has base64 `content`, its `offset`, `bytesRead` and `done`.
2. While `done` is false, call again with the same target and path, the returned `cursor`, and `offset` set to the previous offset plus `bytesRead`.
3. To stop early, pass the cursor with `closeCursor: true`.

A cursor expires after 60 seconds without a request. Each client can run two transfers at a time.

Reading files and listing directories need the `rex:files` scope.

`terminals_pasteFiles` uploads up to 64 files, 16 MiB in total. Rex stores them and types their paths into the terminal, as if you had dropped them on it. It needs `rex:write`, like typing.

Every result is returned as JSON text. Results up to 64 KiB are also returned as `structuredContent`.

## Dev servers

`tunnels_fetch` sends one HTTP request to a port on the Rex machine through a temporary Rex tunnel:

```json
{ "sessionId": "session:…", "port": 3000, "path": "/health" }
```

It returns the status, headers and body (up to 8 MiB). `targetHost` defaults to `127.0.0.1` on the Rex machine, and redirects are not followed. It needs `rex:write` on the session, so a `sandboxed` client can only use sessions it created.

`tunnels_forward` listens on a loopback port on the rex-mcp machine and forwards it to a port on the Rex machine, like `ssh -L`. It requires an unrestricted grant. List forwards with `tunnels_list` and stop them with `tunnels_close`.

A forward stops when its tunnel pane closes or when rex-mcp loses its connection to Rex, and `tunnels_list` then reports why. Forwards don't survive a restart of rex-mcp. They also keep running after the credential that created them is revoked, until you close them.

## Webhooks

Remote agents that can't hold a connection open can receive Rex events by webhook. `webhooks_subscribe` creates a lease that POSTs matching events to an HTTPS URL. By default it sends process exits, program status changes and closed panes.

Each request carries these headers:

| Header | Value |
|---|---|
| `X-Rex-Event` | The event name |
| `X-Rex-Subscription-Id` | The lease ID |
| `X-Rex-Delivery-Id` | A unique ID for this delivery |
| `X-Rex-Signature-256` | `sha256=` and the hex HMAC-SHA256 of the body, keyed with the lease secret |

Notes on delivery:

- Leases last 15 minutes by default and at most an hour. When a lease or its credential expires, subscribe again.
- Delivery is best effort. `webhooks_list` reports deliveries, failures, dropped events and interruptions.
- Each client can have four requests in flight and 8 MiB of queued events.
- A client only receives events from sessions it is allowed to read.

By default, webhooks can only reach public HTTPS addresses. To allow a private receiver, start the server with `--webhook-allow-hosts`. Plain HTTP needs an explicit `http://hostname` entry. Link-local addresses are always blocked.
