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
- `rex_describe` also takes `names` written as a JSON string, as some clients send arrays, under the names `tools` and `paths`, and as a script writes them (`rex.blocks.close`). A search sent to it (`query` or `namespace`) describes the tools `rex_search` would find, and a script sent to it is refused with a pointer to `rex_execute`, which also reads `script` as its `code`.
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
| `RexTerminalExited` | The terminal's output ended before `waitForOutput` matched, with no exit code. When the program exits with a code first, the wait returns `{ timedOut: false, exit: { exitCode } }` instead. |
| `RexBlockClosed` | The pane closed. |

## Rex's names

Tools use Rex's words, as `rex_<namespace>_<operation>`, where the namespace is what the tool acts on. Operations are camelCase, such as `rex_terminals_waitForOutput`.

| Rex says | You might say | Tools |
|---|---|---|
| session | workspace | `rex_sessions_*`: `view` for its tabs and their panes, `listBlocks` for its panes, `list`, `create` |
| window | tab | `rex_windows_*`: `create`, `close`, `focus`, `setLabel` |
| block | pane | `rex_blocks_*`: `splitBeside`, `close`, `move`, `zoom`, `setLabel` |
| terminal | a pane running a shell or program | `rex_terminals_*`: `run`, `writeLine`, `readTail`, `sendKeys`, and `readFile` and `listDir` for the files on its machine |
| layer | floating pane | `rex_layers_*` |
| label | name, title | `setLabel` renames a session, tab or pane |

The server's instructions, the skill and the SessionStart hook explain these names to agents, and so does the error for a tool name that doesn't exist.

## Naming targets

`sessionId`, `blockId`, `anchorId` and `windowId` take a full ID (`session:…`, `block:…`, `window:…`), a label, the end of an ID (4 to 32 hex digits), or, for a window, its position such as `2`. Blocks and windows are looked up in the call's session.

`sessionId` may be left out of most operations. It then defaults to the session of the block the call names by full ID, or else, on the local host, to the caller's own session (`here`). On another host, or outside Rex, pass it. `rex_sessions_destroy` always needs it.

`terminals_readFile` and `terminals_listDir` may leave out `blockId` too: on the local host, in your own session, they read through your own pane.

Operations also answer to the names agents tend to guess: `panes_*` and `tabs_*` for `blocks_*` and `windows_*`, `blocks_list` for `sessions_listBlocks`, `files_readFile` and `files_listDir` for the terminal file tools, `terminals_split` and `terminals_close` for `blocks_splitBeside` and `blocks_close`, `blocks_restart` for `terminals_restart`, and a few more such as `sessions_new` and `terminals_exec`. A name that is neither gets a "did you mean" that matches its operation in any namespace, so `terminals_splitPane` suggests `blocks_splitBeside`. An alias is checked, logged and approved as the operation it names. Tool lists and `rex_search` show only the operations' own names.

- **Before any check:** rex-mcp resolves the name to a full ID before it checks permissions, so the audit log and any approval request record the ID.
- **No match:** fails with `RexSessionNotFound` for a session, or `RexNotFound` for a block or window.
- **Several matches:** fails with `RexInvalidInput`, and the message lists the candidates' IDs.
- **Limited grants:** a grant limited to some sessions matches only the sessions it may use. A label of any other session reads as not found. In a session it may not use, it can't look up block or window names at all. With full IDs, the call can still ask for approval, so an approval always names a fixed target.

## Code Mode

`rex_execute` runs a JavaScript or TypeScript function body. Use `await` at the top level and `return` the result. Inside the script:

- `tools.rex_*` are the Rex operations. Calls are async, so independent calls can run concurrently. `rex.<namespace>.<op>` is the same call: `rex.terminals.run(args)` is `tools.rex_terminals_run(args)`.
- `rex_search` and `describeTool` look up operations.
- `here` is the caller's `{ sessionId, blockId }` when rex-mcp runs inside a Rex terminal.
- `sleep(ms)`, `setTimeout` and `clearTimeout` pause on the host's clock, up to the script's deadline.
- `console.log` output is returned with the result.
- When a script fails, its error still says what it did: after the error itself, it lists each tool call with the IDs it returned, its error code, or that it was still running, and the last console lines. The same list is in the error's `calls` and `console` fields.

```ts
const { sessionId } = here;
const { blockIds: [blockId] } = await tools.rex_blocks_splitBeside({
  sessionId, anchorId: here.blockId, placement: "right",
});
const { markId } = await tools.rex_terminals_writeLine({ sessionId, blockId, text: "cargo test" });
const result = await tools.rex_terminals_waitForOutput({
  sessionId, blockId, since: markId,
  match: { type: "regex", value: "^test result:" }, timeoutMs: 300000,
});
return { result, tail: await tools.rex_terminals_readTail({ sessionId, blockId }) };
```

Operations that wrap a Rex API call return Rex's response with its snake_case fields, such as `block_ids`, and a camelCase copy of each ID field, such as `blockIds`, at the top level and in the objects of top-level lists. `rex_api_call` returns Rex's response unchanged.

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
- **Timeout:** a program still running at `timeoutMs` (default 60000, at most 600000) keeps running, and the result says `timedOut: true`. Pass more for builds and test runs. `blockId` names its pane, for `terminals_waitForExit` or `terminals_follow`.
- **Exit codes:** a non-zero code is a result, not an error. A program ended by a signal reports `-1`.
- **Pagers and width:** the output is read back from the screen, so the program gets `PAGER`, `GIT_PAGER`, `MANPAGER`, `SYSTEMD_PAGER`, `GH_PAGER` and `BAT_PAGER` set to `cat`, and a 200-column terminal, unless `env` or `size` says otherwise. A login profile that sets `PAGER` still wins over that one. Rex before 1.0.1 ignores `env`.

Every tool that opens a terminal takes `env`: a string sets a variable for the program and `null` removes it.

`terminals_restart` restarts a terminal's program, such as a dev server that crashed or needs to pick up new settings. Rex can't start a pane's program again, so it opens a new terminal in the old one's place, with its label, zoom and focus, and closes the old one. A program that still runs is stopped first, so a server's replacement finds its port free: Rex closes the pane once the program has ended, which it forces after about a second, and an empty placeholder pane holds its place meanwhile. If the new program then can't start, nothing runs in its place, and the error says so. A pane whose program has exited closes only once the new one has opened, so it stays if that fails. A detached terminal is replaced by a detached one.

```json
{ "sessionId": "work", "blockId": "dev", "script": "npm run dev" }
```

- **Command:** pass `command` or `script`, or leave both out to rerun the pane's own. Rex doesn't keep the command a pane was started with, so rex-mcp remembers the panes it starts with a command (from `blocks_splitBeside`, `terminals_run`, `agents_start` and an earlier restart) and reruns that command, with the same options. It remembers them per grant and host, for as long as the server runs. For any other pane it reads the running program's command line from `/proc` on the pane's machine, which needs `rex:files`. Restarting stops the old program even when the new one can't start, so it does this only when the command surely reruns it: on Linux, while the program runs, when the pane runs a program rather than a shell, and when the command line is complete and names the file Rex says was run (a program that rewrites its title, as servers like nginx do, is refused). A program named without a path, or by a relative one, reruns from the full path it was run from, as the new pane's `PATH` or folder might find another. Otherwise the error says why, and you pass the command. It reruns what runs now, in the folder it runs in: a pane started on a script whose shell handed over to its last command, as `sh -c "cd app && npm run dev"` does, reruns that command alone. The environment the program was started with isn't recovered: pass `env` if it matters.
- **Directory:** `cwd` defaults to the old program's working directory. Once that program has exited Rex no longer knows it: the restart then uses the one rex-mcp last saw the program in (from `sessions_listBlocks` with `details`), or the one rex-mcp started the pane in, and otherwise asks you to pass `cwd`.
- **Keeping output:** `keepOpen` defaults to true, so a program that fails again leaves its output to read.
- **Result:** `{ blockId, command, commandFrom, previousBlockId, label, previousExitCode, previousOutput }`, where `command` is what the new pane runs and `commandFrom`, when you passed none, says where it came from: `started` (how rex-mcp started the pane) or `process` (the running program's command line). When the old program had exited, `previousExitCode` and `previousOutput` (its last lines) say why, since they closed with its pane.
- **Partial failure:** if the old pane doesn't close, or the new one can't take its label or zoom, the error names both panes in `blockId` and `previousBlockId`.
- **Permissions:** it closes a pane, so it needs `rex:session:admin`, and it starts a program in a new pane, so it also needs `rex:write` and `rex:layout`.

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

`terminals_waitForOutput` takes its pattern as `match` (or `pattern`): a plain string is text the line must contain, and `{ type: "regex", value, flags }` is a regular expression. `{ type: "substring", value }`, `{ substring }` and `{ regex }` work too.

A pane started on a program closes when the program exits, unless `keepOpen` (or a quick failure) keeps it. For the panes it starts that way, rex-mcp keeps the session's events from before the pane opens, so a `terminals_waitForOutput` or `terminals_waitForExit` that finds the pane gone still resolves to its exit, and `blocks_close` returns `{ already_closed: true }`, whether the pane is named by its ID, the end of its ID, or its label. Rex forgets a closed pane's label, so a label answers only while the pane is the newest rex-mcp opened or renamed with it, and no pane that rex-mcp didn't open or close has closed since, as that one may have had the label: otherwise the error gives the ID to name it by. This holds only for the grant that started the pane, in the session it started it in; for any other the pane is just gone (`RexNotFound`). The terminal `sessions_create` opens is the exception: its events can only be kept once the session exists, so a program that exits before then is just gone. A pane closed while its program still ran, by a user or another client, reports no exit code.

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
- **One key:** `keys` may be a string for a single key, such as `"ctrl+c"`.
- **Validation:** every key is checked before any is sent, so a typo sends nothing.

`sessions_listBlocks` lists a session's panes. With `details: true`, each terminal also says what it runs: its working directory (`cwd`), its foreground `program`, and `exited` with `exit_code` once its program has exited. A terminal whose details couldn't be read has `details_error` instead. Each terminal costs a call to Rex, so the details are only read when asked for. Check them before reusing a pane you didn't open, since a label says nothing about what is running there now.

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

## Agents

An agent is a pane whose program reports what it is doing with OSC 7501, the [Program Status Protocol](https://www.superlogical.com/rex/docs/build/program-status): `idle`, `working`, `done`, `blocked` (waiting for the user, with a `kind` such as `permission` and a `msg`) or `error`. Claude Code, Codex, OpenCode, Pi, fx and Antigravity all report it. rex-mcp adds two states of its own: `none` when the program has reported nothing, and `exited` when it exited, quit back to its shell, or its pane closed.

The agents tools read those reports, so you don't have to read the screen. What differs between programs, such as which keys approve a prompt, comes from [profiles](#agent-profiles), not from code.

| Operation | Does |
|---|---|
| `agents_start` | Opens the agent's program in a new window (or beside `anchorId`) and waits for its first report, or for its screen to settle without one. A question it asks at startup, such as Claude Code's folder trust question, comes back as `blocked`. |
| `agents_act` | Sends input and confirms it took effect: waits for a state (`when`), clears the input line, pastes a prompt and presses Enter, and/or does a named `action` or presses `keys`, then waits for the status to change (`expect`). With `finish`, it also waits for the turn to end. |
| `agents_waitFor` | Returns the agents in one of `states`, waiting for the first to get there, and a `cursor`. |
| `agents_list` | Lists the agents of a session, or of every session the grant may read. |
| `terminals_resumeRecords` | The commands programs reported with OSC 7577 to resume them, such as `claude --resume <id>`. |

```ts
const { sessionId } = here;
const a = await tools.rex_agents_start({ sessionId, cwd: "/work/task-1", command: ["claude"], label: "task-1" });
if (a.agent.state === "blocked" && a.agent.actions.includes("trust")) {
  await tools.rex_agents_act({ sessionId, blockId: "task-1", action: "trust", timeoutMs: 30000 });
}
await tools.rex_agents_act({ sessionId, blockId: "task-1", paste: "Fix the failing test.",
  when: ["idle", "done"], expect: ["working"], timeoutMs: 60000 });
let after;
for (;;) {
  const w = await tools.rex_agents_waitFor({ sessionId, states: ["blocked", "done", "exited"], after, timeoutMs: 600000 });
  after = w.cursor;
  for (const agent of w.agents) {
    if (agent.state === "blocked" && agent.kind === "permission") {
      // agent.msg says what it asks, such as "approve Bash: git commit …".
      await tools.rex_agents_act({ sessionId, blockId: agent.blockId, action: "approve", when: ["blocked"], timeoutMs: 30000 });
    }
  }
  if (w.agents.some(x => x.state === "done")) break;
}
const { lines } = await tools.rex_terminals_readTail({ sessionId, blockId: "task-1", trim: true, maxBytes: 16384 });
```

- **Act, then confirm.** Sending a prompt, approving, denying and interrupting are all `agents_act` with different input. Named actions (`approve`, `deny`, `interrupt`, `trust`, `clear`) use the keys the agent's profile gives, and each agent lists its own in `actions`; `keys` sends any others. `clearInput` empties the input line first, so text left there isn't sent with the prompt. The result says whether the input was `sent` and `confirmed`.
  - **Slash commands.** A slash command such as `/new` often changes no state, so the screen changing confirms it too, within 3 seconds. With `finish`, one that doesn't start working within 2 seconds has finished, and one that does has finished once the agent is back at `idle` or `done`: Claude Code's `/clear` goes to `working`, then `idle`. Pass `expect: []` for any other input that changes no state.
  - **Sending.** Input waits for the screen to be quiet for `settleMs` (300 ms by default), since a program can report `blocked` before its prompt takes keys. Then, holding the pane's input turn, it looks at the agent again: if the prompt it waited for is gone (answered by someone else) or the agent quit, nothing is sent and `sent` is false. A paste goes in as a real paste, so a TUI takes it whole, and Enter follows once it settles. Input to one pane never interleaves with other input to it, from `agents_act`, `terminals_sendKeys`, `terminals_write`, `terminals_writeLine` or `blocks_sendEvent`, and once sending starts it finishes even if the call is cancelled.
  - **Confirming.** Any change of state confirms the input, including a second permission prompt right after the first, and an agent that goes back to where it was (done, working, done). With `expect`, the change has to end in one of its states, and stopping at `blocked`, `error` or `exited` instead ends the wait unconfirmed. An agent that wasn't `working` must change within 15 seconds, or `confirmed` is false and the call returns: the input probably wasn't taken, so look at the screen before sending it again. So does an `expect` state the agent is already in, which nothing can confirm. A known agent that hasn't reported a status yet, such as Codex at its trust question, gets the same 15 seconds for its first report; a plain terminal returns `confirmed: false` at once.
- **Whole turns.** `finish: true` waits until the agent finishes the turn the input started: `done`, or the states its profile names (OpenCode goes back to `idle`). It stops early at `blocked`, `error` or `exited`, with `finished: false`, so a permission prompt never waits out the timeout. Once the turn has finished, it also waits up to 3 seconds for the screen to settle, since a program can report `done` before it has drawn its reply (Claude Code does, while its hooks run), so a reply read right after is whole.
- **Waiting.** Without `after`, `agents_waitFor` returns every watched agent already in one of `states`. With the `cursor` of an earlier result as `after`, it returns only agents whose state changed since (a cursor from `agents_act` knows only that agent, so pass one from `agents_waitFor` when watching several), including between the calls, even if it ended where it started (a whole turn from done to done): the events since the cursor are replayed. A program reporting the same state again doesn't wake it, but a second permission prompt does. Without `sessionId` it watches every session the grant may read. `blockIds` takes block IDs, labels or ID ends; without it, the wait watches every pane that reports a status, including ones that start during the wait; a plain terminal whose program exits isn't one. A pane that moves to another session stops being watched in this one. `gap: true` means changes may have been missed, and the result comes from a fresh look. `previousState` shows the change: `working` then `idle` without `done` usually means it was interrupted.
- **Exits.** An agent whose program exits, quits back to the shell it was started from, or whose pane closes becomes `exited`, with `exitCode` when Rex knows it. Another program taking the foreground, such as an editor the agent opens, isn't an exit, even though the agent's status goes away meanwhile. A pane kept open after its program exits reads as `exited`, with its exit code. A pane that is gone reads as `exited` once. A program that clears its status as it quits, as Claude Code does, reads as `exited` only to a wait that sees it go; a later look shows `none`.
- **Results.** Read the reply from the screen with `terminals_readTail` and `trim: true`, which removes trailing spaces and runs of blank lines, and in the last few lines the borders and empty prompt of the input box, the same way for every program. Box-drawing higher up, such as a table in the reply, stays. Read it after the turn finishes; `truncated: true` says there was more than `maxBytes`. A full-screen program keeps only what fits on its screen, so a reply that scrolled away inside it can't be read back; ask such an agent to write long output to a file. rex-mcp doesn't read programs' own transcript files, whose locations and formats change between versions; for the full conversation, open the session with its `resume` command.
- **Resuming.** `resume` is the command the agent reported for resuming its session, such as `claude --resume <id>` with its directory: the record Rex would resume, or else the agent's own newest report. `trusted` says whether Rex would run it without asking. It can hold a secret, so it needs `rex:files`; other grants get `resumeWithheld`. Older Rex servers, such as 0.1.0-preview.21, have no resume records.
- **Scope.** Each call works on one host. Labels in `blockIds` are resolved to IDs before the call is checked, like `blockId`. For a grant limited to session label prefixes, a session renamed out of them during a wait ends the call with `PolicyDenied`, before any state is returned or input sent.

### Agent profiles

A profile, keyed by the `app` a program reports (or its process name before it reports), gives the keys for its named actions and the states that end a turn. Profiles are data about other programs' keys, so they stay small: rex-mcp ships only keys that were tried, adds no other kinds of program knowledge, and would rather Rex's status protocol carried how to answer a prompt. rex-mcp ships profiles for Claude Code, Codex, OpenCode, Pi and fx, with only keys that were tried. `clear` is `ctrl+u` everywhere. Add or replace profiles in `~/.config/rex-mcp/agents.json` (or `$XDG_CONFIG_HOME/rex-mcp/agents.json`, or the file `$REX_MCP_AGENT_PROFILES` names); one for a program replaces the built-in one:

```json
{
  "my-agent": {
    "names": ["my-agent"],
    "actions": {
      "approve": { "keys": ["y"] },
      "deny": { "keys": ["n"] },
      "interrupt": { "keys": ["ctrl+c"] }
    },
    "finished": ["done", "idle"]
  }
}
```

An action can refuse a prompt it would answer wrongly: Claude Code's `approve` has `"notWhenMsg": "trust this folder"`, since Enter on that question picks "No, exit".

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

A cursor expires after 60 seconds without a request. Each client can run two transfers at a time; a third waits up to 20 seconds for one to finish, then fails with `RexBusy`. An open chunked read holds its slot until its last chunk, `closeCursor`, or the cursor expiring.

Reading files and listing directories need the `rex:files` scope.

`terminals_pasteFiles` uploads up to 64 files, 16 MiB in total. Rex stores them and types their paths into the terminal, as if you had dropped them on it. It needs `rex:write`, like typing.

Every result is returned as JSON text. Results up to 64 KiB are also returned as `structuredContent`.

## Dev servers

`tunnels_fetch` sends one HTTP request to a port on the Rex machine through a temporary Rex tunnel:

```json
{ "sessionId": "session:…", "port": 3000, "path": "/health" }
```

It returns `{ refused: false, status, headers, body }` (the body up to 8 MiB). When nothing is listening on the port, as after a server stops, it returns `{ refused: true, message }` rather than failing, so check `refused` before reading `status`. A server that accepts the connection and closes it without answering is listening, so that fails with `RexTunnelFailed`. `targetHost` defaults to `127.0.0.1` on the Rex machine, and redirects are not followed. It needs `rex:write` on the session, so a `sandboxed` client can only use sessions it created.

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
