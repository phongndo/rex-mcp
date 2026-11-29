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
- **Scoped permissions by default (`rex-policy`):** Remote grants default to `readonly` or `sandboxed` (`owned-only` session confinement), enforced in Rust at the host boundary across direct tool calls, `rex_execute` scripts, and webhook event delivery, with an append-only JSONL audit log.

## Quick Start

### Install into your local harnesses (`stdio`)

```sh
# Preview config snippet for one or all harnesses (dry-run by default)
rex-mcp install --target claude
rex-mcp install --target codex      # automatically selects --mode tools + REX_* env_vars
rex-mcp install --target all

# Atomically merge into existing harness configs without clobbering other servers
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
| [`rex-mcp`](crates/rex-mcp) | CLI binary (`stdio`, `serve`, `install`, `pair`, `auth`, `doctor`) |

See [ARCHITECTURE.md](ARCHITECTURE.md) for the full design specification.

## Development

```sh
cargo test
cargo clippy --workspace --all-targets
```

## License

MIT
