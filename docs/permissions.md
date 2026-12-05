# Permissions

Every client of rex-mcp has a grant: a set of scopes, the Rex hosts it may use, and the sessions it may touch. rex-mcp checks the grant before each Rex call. This applies to direct tool calls, to each call `rex_call` runs, to every call a `rex_execute` script makes, and to the events webhooks deliver.

## Scopes

| Scope | Allows |
|---|---|
| `rex:read` | Listing sessions, reading terminals, waiting and following, and subscribing to events |
| `rex:layout` | Creating windows, splitting, floating panes, moving, focusing, resizing and labelling |
| `rex:write` | Typing and pressing keys in terminals, running commands, starting and steering agents, pasting files, and tunnels to dev servers |
| `rex:files` | Reading files, listing directories, reading text copied in terminals (clipboard copies and the text of clipboard and selection events), and reading the commands agents report for resuming their sessions |
| `rex:session:admin` | Creating and destroying sessions, closing panes and windows, and clearing terminals |
| `rex:client` | Controlling connected Rex apps |
| `rex:server:admin` | Stopping or reloading the Rex server, changing its host list, and raw Rex API calls |

## Presets

| Preset | Scopes | Hosts | Sessions |
|---|---|---|---|
| `readonly` | `rex:read` | Local only | All, read only |
| `sandboxed` | `rex:read`, `rex:layout`, `rex:write`, `rex:session:admin` | Local only | Only ones it created |
| `operator` | All except `rex:server:admin` | All | All |
| `full` | All | All | All |

Defaults:

- `rex-mcp stdio` uses `full`, because a local process can already reach your Rex socket.
- `pair`, `connect` and `auth token create` use `sandboxed`.
- Pass `--preset` to choose another, and `--hosts` to allow specific Rex hosts, comma-separated, or `*`. Include `local` in the list to keep the local server: `--preset readonly --hosts local,z` reads both machines. `stdio`, `pair`, `connect` and `auth token create` all take both flags.

A `sandboxed` grant owns the sessions it creates and the panes inside them. It can't see, read or type into anything else. Labels resolve only to sessions it may use, so another session's label reads as not found. Some operations always need an unrestricted grant, because they would reach beyond those sessions. One example is `tunnels_forward`, which opens a port on the server's machine.

## Approvals

Instead of failing, a grant can ask you to allow a call its preset denies. Turn this on with `--approvals` on `pair`, `auth token create` or `stdio`. It is on by default for `connect`.

The denied call then fails with `ApprovalRequired` and an `approvalId`, and the request shows up on the server's machine:

```sh
rex-mcp approvals list
rex-mcp approvals approve <id>              # run that one call once
rex-mcp approvals approve <id> --remember   # and let the grant use that session
rex-mcp approvals deny <id>
```

The agent calls `approvals_wait` with the `approvalId`. If you approve, the original call runs exactly once and its result is returned.

- Only the CLI on the server's machine can approve. No MCP call can approve a request.
- Requests expire after 15 minutes, and each grant can have 8 pending at a time.
- `--remember` lasts until the server restarts.
- `serve` prints each new request to its terminal.

## Audit log

Pass `--audit-log <path>` to `stdio`, `serve` or `connect` to record every decision as JSON lines. Each entry records:

- the time
- the client
- the host
- the operation and its targets
- the outcome: allowed, denied, approval required, or approved
