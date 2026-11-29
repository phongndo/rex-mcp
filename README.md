# rex-mcp

A single-binary Rust [Model Context Protocol](https://modelcontextprotocol.io) server for the [Rex](https://www.superlogical.com/rex/docs) terminal multiplexer.

Designed for **every** AI harness — local coding agents (**Claude Code, Codex, OpenCode, Pi, Antigravity, fx, Muse Code, GitHub Copilot, Zed**) and remote always-on cloud agents (**Grok Bot, OpenAI Dots, Meta Muse, Claude Web, ChatGPT**).

## Highlights

- **Direct Rex protocol engine (`rex-client`):** Native `/api/control`, `/api/data` (`rex.data.terminal.v1` + `rex.data.bytes.v1`) WebSocket client over Unix sockets and TCP/TLS, dynamic `help.all` method discovery, `REX_BLOCK` → `sessionForBlock` resolution, file transfers (`terminals_readFile` / `terminals_pasteFiles`), and multi-host routing via `hosts.list`.
- **Zero-polling waits & live cloud-bot webhooks:** `mark` + `since` output alignment (never false-matches scrollback or echoed commands), push-driven `waitForOutput` (guaranteed ReDoS-safe regexes), `waitForQuiet`, `waitForExit`, bounded `readTail`, MCP progress heartbeats on long waits, and SSRF-hardened HMAC-SHA256 webhooks (`webhooks_subscribe` / `list` / `unsubscribe`) for always-on bots.
- **Dual exposure mode:**
  - `--mode=codemode` *(default)*: exposes `rex_search`, `rex_describe`, and `rex_execute` powered by **`djs`** (Earendil Works' pure `no_std` Rust JS/TS engine) with frozen builtins, uncatchable fuel/memory/deadline budgets, and concurrent `async/await` host calls.
  - `--mode=tools`: exposes the Rex operations directly for harnesses with native Code Mode (Codex, OpenCode, Pi) without double-nesting.
- **Dual transport (`rmcp` v3.12 — MCP `2026-07-28` + `2025-11-25`):**
  - `rex-mcp stdio` for local harnesses, plus `rex-mcp install --target <harness|all>` dry-run/atomic config generator with per-harness env & timeout quirks handled automatically.
  - `rex-mcp serve` for Streamable HTTP + SSE with automatic `--tailscale-serve` / `--tailscale-funnel` lifecycle supervision or any reverse proxy (`--public-url`).
- **Built-in single-user OAuth 2.1 + T3-style pairing (`rex-auth`):** RFC 9728 protected-resource metadata, RFC 8707 audience binding, PKCE `S256`, Dynamic Client Registration & CIMD, 10-minute one-time pairing codes (`rex-mcp pair`), and CLI-minted scoped Bearer tokens (`rex-mcp auth token create`).
- **Agent primitives beyond the CLI:** `terminals_follow` tails output incrementally with a cursor, `tunnels_fetch` sends HTTP to a dev server on the Rex machine, `tunnels_forward` maps it to a local port, and opt-in approvals let a confined agent ask you for one call instead of needing a broader grant.
- **Scoped permissions by default (`rex-policy`):** Remote grants default to `readonly` or `sandboxed` (`owned-only` session confinement), enforced in Rust at the host boundary across direct tool calls, `rex_execute` scripts, and webhook event delivery, with an append-only JSONL audit log.

## Quick Start

### Install into your local harnesses (`stdio`)

```sh
# Preview config snippet for one or all harnesses (dry-run by default)
rex-mcp install --target claude
rex-mcp install --target codex      # automatically selects --mode tools + REX_* env_vars
rex-mcp install --target all

# Merge settings and replace each harness config atomically
rex-mcp install --target all --write
```

Or run directly:

```sh
# Default Code Mode (Claude Code, Antigravity, fx, Copilot, Zed, Muse Code)
rex-mcp stdio

# Native tools mode (Codex, OpenCode, Pi)
rex-mcp stdio --mode tools
```

### Remote & cloud agents (`Grok Bot`, `OpenAI Dots`, `Meta Muse`)

The quickest path is one command. It serves over your tailnet, prints the MCP URL with a QR code of it, and issues a pairing code to enter on the consent page:

```sh
rex-mcp connect                    # tailnet only (Tailscale Serve)
rex-mcp connect --funnel           # public internet (Tailscale Funnel)
```

Or set the pieces up yourself:

```sh
# 1a. Start Streamable HTTP on loopback with automatic Tailscale Serve (tailnet) or Funnel (public HTTPS)
rex-mcp serve --tailscale-serve
rex-mcp serve --tailscale-funnel

# 1b. Or bring your own reverse proxy / TLS terminator
rex-mcp serve --bind 127.0.0.1:7298 --public-url https://my-box.example.com

# 2a. OAuth 2.1 pairing flow (OpenAI Dots / ChatGPT, Meta Muse, Claude, Codex)
rex-mcp pair --preset sandboxed

# 2b. Scoped Bearer token (Grok Bot, scripts, CI)
rex-mcp auth token create --label grok-bot --preset sandboxed --ttl-days 30
```

The daemon and CLI share the same auth store. When using a custom `--auth-store`, pass the same path to both. On upgrade, restart the daemon before writing to the store with the new CLI. Pairing, token creation, and revocation then take effect while the server is running. New OAuth grants have separate ownership even when issued to the same client. Refreshing a new grant preserves its ownership. Older OAuth tokens still work, but their records lack a grant ID. Their first refresh establishes the identity used for subsequent refreshes. Refresh requests must include the issuing `client_id`. Reusing a rotated refresh token revokes its grant. For legacy records that identify only a client, revocation covers all indistinguishable legacy grants for that client and their rotated tokens. Credentials with no recoverable issuing client ID require pairing again when their access token expires.

### Reading large files

`rex_terminals_readFile` returns a small file inline. For larger files, pass `chunkBytes` (up to 1 MiB) with the session, block and path. Each page contains base64 `content`, its byte `offset`, `bytesRead`, and `done`. While `done` is false, call the same tool with the same target and path, the returned `cursor`, and `offset` set to the previous offset plus `bytesRead`. Consume each page before requesting the next. A grant can hold two transfers at a time. A cursor expires after 60 seconds without a new page. Replaying a page keeps the original deadline. To release a cursor early, pass the same target, path, and cursor with `closeCursor: true`.

For both `rex_terminals_readFile` and `rex_execute`, clients can use `structuredContent` when present or parse the JSON in the text result. Results larger than 64 KiB travel once in the text result.

### Following output

`rex_terminals_follow` returns the complete lines a terminal printed since a cursor. Call it once without `cursor` to get a starting point, then pass back the returned `cursor` with `timeoutMs` to wait for more. `partial` holds the current unfinished line, such as a prompt or progress bar. When `alignment` is `unaligned`, the terminal was cleared or scrolled past the read window: treat the lines as a fresh start. Waits on the same terminal share one Rex data connection, so a follow loop can run alongside `waitForOutput` or `waitForQuiet`.

### Reaching dev servers

`rex_tunnels_fetch` sends one HTTP request to a port on the Rex host's machine through a temporary Rex tunnel, for example `{ sessionId, port: 3000, path: "/health" }` after starting a dev server in a terminal. It returns the status, headers, and body. `targetHost` defaults to `127.0.0.1` on that machine, and redirects are not followed. It needs `rex:write` on the session, so a `sandboxed` grant can reach servers only through sessions it created.

`rex_tunnels_forward` listens on a loopback port on the MCP server's machine and forwards it to `targetHost:port` on the Rex machine, like `ssh -L`, so a browser or other tool can use the remote server. It requires an unrestricted grant. List forwards with `rex_tunnels_list` and stop them with `rex_tunnels_close`. A forward stops for good when its tunnel block closes or rex-mcp's connection to Rex drops, because Rex never hands a tunnel back to a new connection. The first connection after that fails, and `tunnels_list` then reports the forward as stopped and why. Forwards don't survive a restart of rex-mcp, and they keep running after the credential that created them is revoked until you close them.

### Approvals

A grant can ask you for a call its policy denies instead of failing. Enable it with `--approvals` on `rex-mcp pair`, `rex-mcp auth token create`, or `rex-mcp stdio`; `rex-mcp connect` enables it by default. A denied call then fails with `ApprovalRequired: {approvalId, ...}` and appears in:

```sh
rex-mcp approvals list
rex-mcp approvals approve apr_4680e3e785b6             # run that one call once
rex-mcp approvals approve apr_4680e3e785b6 --remember  # and let the grant use that session
rex-mcp approvals deny apr_4680e3e785b6
```

The agent calls `rex_approvals_wait({ approvalId, timeoutMs })`, which runs the original call exactly once if you approve it and returns its result. Only the CLI on the server's machine can approve. Requests expire after 15 minutes, each grant can have 8 pending, and `--remember` lasts until the server restarts. `serve` also prints each new request to stderr.

### Receiving events

Webhook leases belong to the grant that created them. A host feed reconnects after interruptions. Delivery is best effort. `rex_webhooks_list` reports successful deliveries, failed POSTs, dropped events and feed interruptions. When the lease or its credential expires, subscribe again with a valid credential. Each grant can send four concurrent POSTs and hold up to 8 MiB of pending delivery bodies. Use `--webhook-allow-hosts` for an explicitly trusted private HTTPS receiver. HTTP requires an explicit `http://hostname` allowlist entry or an explicitly listed loopback destination. Link-local addresses are blocked.

### Inspect environment & connectivity

```sh
rex-mcp doctor
```

## Workspace Layout

| Crate | Responsibility |
|---|---|
| [`rex-client`](crates/rex-client) | Native async Rex API client (`/api/control`, `/api/data`, waits, marks, multi-host pool) |
| [`rex-policy`](crates/rex-policy) | Capability scopes, presets (`readonly`, `sandboxed`, `operator`, `full`), host/session/`owned-only` confinement, audit log |
| [`rex-codemode`](crates/rex-codemode) | Embedded `djs-embed` JS/TS sandbox with `CodeModeEngine` abstraction and strict budgets |
| [`rex-auth`](crates/rex-auth) | Single-user OAuth 2.1 IdP (PKCE, RFC 9728/8707, DCR/CIMD), pairing codes, scoped bearer tokens |
| [`rex-mcp-server`](crates/rex-mcp-server) | `rmcp` v3.12 dual-mode (`codemode`/`tools`) & dual-transport (`stdio`/`http`) MCP server |
| [`rex-mcp`](crates/rex-mcp) | CLI binary (`stdio`, `serve`, `connect`, `install`, `pair`, `auth`, `approvals`, `doctor`) |

See [ARCHITECTURE.md](ARCHITECTURE.md) for the full design specification.

## Development

```sh
cargo test
cargo clippy --workspace --all-targets

# End-to-end tests against your real Rex server (creates and destroys a scratch session)
REX_MCP_LIVE=1 cargo test -p rex-mcp-server --test live_rex -- --ignored
```

## License

MIT
