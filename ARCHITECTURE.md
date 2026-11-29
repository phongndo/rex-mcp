# rex-mcp Architecture

`rex-mcp` is an open-source, single-binary Rust MCP server for the [Rex](https://www.superlogical.com/rex/docs) terminal multiplexer. It bridges both **local CLI/IDE harnesses** (`stdio`) and **remote always-on cloud agents** (Grok Bot, OpenAI Dots, Meta Muse, Claude Web, ChatGPT over Streamable HTTP) to one or more Rex servers with embedded Code Mode and scoped permissions.

---

## Design Principles

1. **Host-agnostic & self-contained:** Zero external runtime dependencies (no Node, no Python, no C compiler, no external IdP). Runs on macOS and Linux for any Rex user.
2. **Protocol-first compatibility:** Built on [`rmcp`](https://github.com/modelcontextprotocol/rust-sdk) v3.12 implementing **MCP `2026-07-28`** (`server/discover`, stateless Streamable HTTP, progress, cancellation, Tasks) with full **`2025-11-25`** fallback (`initialize`).
3. **Never double-nest Code Mode:** Harnesses without client-side JS Code Mode use `--mode=codemode` (`rex_search`, `rex_describe`, `rex_execute`); harnesses with native Code Mode (Codex, OpenCode, Pi) use `--mode=tools`.
4. **Secure by default for remote access:** Remote Streamable HTTP binds `127.0.0.1` by default, requires OAuth 2.1 (PKCE + RFC 9728/8707) or scoped Bearer tokens, defaults to least-privilege scopes (`readonly` / `sandboxed`), and enforces policy inside Rust at every host call — never trusting sandboxed JS.
5. **Forward-compatible with Rex upgrades:** Negotiates Rex control API revisions dynamically and inspects `help.all` schemas rather than hard-breaking on newer Rex previews.

---

## Crate Architecture

```text
                       ┌──────────────────────┐
                       │       rex-mcp        │  CLI: stdio | serve | pair | auth | doctor
                       └──────────┬───────────┘
                                  │
                       ┌──────────▼───────────┐
                       │    rex-mcp-server    │  rmcp v3.12 (stdio + Streamable HTTP/SSE)
                       │  codemode  │  tools  │  MCP 2026-07-28 + 2025-11-25
                       └─┬────────┬─┴──────┬──┘
                         │        │        │
            ┌────────────▼──┐  ┌──▼──────┐ ┌▼────────────┐
            │ rex-codemode  │  │rex-auth │ │ rex-policy  │
            │  (djs-embed)  │  │OAuth2.1 │ │scopes/audit │
            └───────┬───────┘  │pairing  │ └──────┬──────┘
                    │          └─────────┘        │
                    └─────────────┬───────────────┘
                                  │ (policy-checked dispatch)
                       ┌──────────▼───────────┐
                       │      rex-client      │  /api/control + /api/data + waits + marks
                       │   RexRuntimePool     │  local socket + hosts.list() remote hosts
                       └──────────────────────┘
```

### 1. `rex-client` — Native Async Rex Protocol Client
- **Transport:** `tokio-tungstenite` over Unix domain sockets (handling paths with spaces such as macOS `~/Library/Application Support/rex/server.sock`) and `ws://` / `wss://` (Rustls).
- **Control channel (`rex.control.v1`):** Handshakes with `api_revision` negotiation (`min..=max`), correlates concurrent requests by `id`, maps server error codes to typed `RexError` variants, tracks session attachments lazily (auto-attaching once per session per connection), and distributes server/session/block events to bounded subscribers.
- **Data channels (`rex.data.terminal.v1` + `rex.data.bytes.v1`):**
  - Terminal stream: binary `HELLO`/`WELCOME`/`REJECT`/`RESUME` framing and chunk-safe `ESC _ rex1;<nonce>;<json> ESC \` inline control parser.
  - File transfers validate the half-close and Close `1000` handshake, enforce a cumulative byte limit (`4001` abort), bound message buffers, and time out stalled reads. `terminals_readFile` uses `download_begin`. `terminals_pasteFiles` uses `upload_begin` and sends data in 64 KiB chunks for both single files and batches.
- **High-level primitives (inspired by `dmmulroy/rex-sdk`):**
  - `terminals.mark` + `RexMarkStore` (256-entry per-session LRU keyed by `markId`): captures trailing anchor lines + byte offsets before `writeLine` so `waitForOutput({ since })` never false-matches prior scrollback or the typed command.
  - `terminals.waitForOutput`: zero-polling burst-settled tail reader using Rust's linear-time, ReDoS-safe `regex` crate.
  - `terminals.waitForQuiet` & `terminals.waitForExit`: event/activity-driven waits with explicit `{ timedOut: true } | { timedOut: false, ... }` outcomes.
  - `targets.sessionForBlock`: resolves `REX_BLOCK` → `sessionId` via `target.resolve` for Rex `0.1.0-preview.23`+ where `REX_SESSION` is no longer injected.
  - `RexRuntimePool`: caches one runtime per host (`"local"` default, resolving named hosts via local `hosts.list()`).
  - **Shared activity streams:** Rex allows a client one data connection per block (`REJECT 0x02` "client already holds a data connection for this block"), so every wait on a terminal subscribes to one shared `rex.data.terminal.v1` connection per block. It lingers 3 s after the last waiter so follow loops reuse it, and reopening retries while Rex releases a just-closed connection.
  - `terminals.follow`: incremental reads with a self-contained cursor (byte offset of the next unread line plus FNV-1a fingerprints of the last four lines read). Alignment is by verified offset, then by relocating the fingerprints (a suffix of at least two lines after scrolling), else `unaligned` (a reset). The last line of a live terminal is reported as `partial`, never as read.
  - **Tunnels (`com.superlogical.tunnel.dial`):** `create_dial_tunnel` (`session.new_block`, owned by this client while attached) and `open_tunnel_stream` (`data.connect` with `conn:<uuid>` on `rex.data.bytes.v1`), exposed as a duplex `AsyncRead + AsyncWrite` stream: an empty message is a TCP FIN, Close `1000` after both FINs is success, `1001` means the target refused or reset.

### 2. `rex-codemode` — Embedded `djs-embed` JS/TS Sandbox
- Uses [`earendil-works/djs`](https://github.com/earendil-works/djs) (`djs-embed`) — the same `no_std` Rust JS/TS engine built for Pi's codemode — wrapped behind an internal `CodeModeEngine` trait.
- Compiles the host shim (exposing `tools.rex_*`, `rex_search`, `describeTool`, `here`, and `console`) once into a `Send + Sync` `Image` with frozen builtins.
- Each `rex_execute` script compiles via `Source::typescript_module` (erasing TS types automatically) and executes inside bounded `Limits` (memory cap, instruction fuel, slice quantum, wall-clock deadline).
- Async tool calls suspend the stackless VM (`Step::Wait(Vec<CallId>)`), run concurrently on `tokio` through the policy-checked dispatcher, and feed typed `Data` values back via `vm.resolve`.

### 3. `rex-policy` — Scoped Permissions & Audit Trail
Every operation carries a required `Scope` and target metadata. Policy enforcement runs in Rust before any Rex RPC is dispatched (covering both `--mode=tools` and every host call from `djs` inside `rex_execute`):

- **Scopes:** `rex:read`, `rex:layout`, `rex:write`, `rex:files`, `rex:session:admin`, `rex:client`, `rex:server:admin`.
- **Presets:**
  - `readonly` — `rex:read`, local host only (safest default for inspection).
  - `sandboxed` — `rex:read`, `rex:layout`, `rex:write`, `rex:session:admin`, **confined to `owned-only` sessions/blocks** created by that principal (recommended default for autonomous cloud agents like Grok Bot, OpenAI Dots, Meta Muse).
  - `operator` — full workspace & terminal control across allowed hosts, excluding `rex:server:admin`.
  - `full` — unrestricted (default for local `stdio` where the OS user already owns the Rex socket; explicit opt-in for remote).
- **Resource confinement:**
  - Host allowlist (`local`, named hosts, or `*`).
  - Session selector (`All`, `AllowPrefixes(Vec<String>)`, or `OwnedOnly` tracked per principal).
- **Audit log:** Append-only JSONL recording timestamp, principal/client label, host, operation, target IDs, decision (`allow`/`deny`/`approval_required`/`approved`), and error tag (with optional argument redaction).
- **Approvals (opt-in per grant, `GrantPolicy.approvals`):** a call the policy denies is stored as a pending request (exact operation, host, session, and arguments, at most 16 KiB; at most 8 pending per grant; 15-minute expiry) and fails with `ApprovalRequired: {approvalId, ...}`. Only the owner decides, from the `rex-mcp approvals` CLI on the server's machine; no MCP operation can approve. `approvals_wait` claims an approved request atomically (it becomes `consumed`) and runs the stored call once on a dispatcher that waives only that operation's denial. `--remember` also records the session as owned by the grant until the server restarts.

### 4. `rex-auth` — Single-User OAuth 2.1 + T3-Style Pairing
Inspired by T3 Code's `outside-agents` and `remote-access` design so any user can connect cloud agents safely without deploying an external identity provider:

- **Discovery:** `GET /.well-known/oauth-protected-resource` (RFC 9728) and `GET /.well-known/oauth-authorization-server` (RFC 8414), plus `WWW-Authenticate: Bearer resource_metadata="..."` on `401` and `error="insufficient_scope"` on `403`.
- **Client registration:** Supports both **CIMD** (Client ID Metadata Documents — HTTPS URL `client_id`) and **Dynamic Client Registration** (`POST /oauth/register`) for ChatGPT/Dots, Meta Muse, Claude, and Codex.
- **Authorization flow:** OAuth 2.1 Authorization Code + mandatory PKCE (`S256`) + RFC 8707 `resource` audience binding. Ownership is proven on `/oauth/authorize` via a short-lived one-time pairing code generated locally with `rex-mcp pair`, where the user confirms or narrows the granted preset/scopes.
- **Scoped Bearer tokens:** `rex-mcp auth token create --label <name> --preset <preset> --ttl-days <u64>` mints opaque high-entropy tokens stored as SHA-256 hashes (plaintext shown once), revocable via `rex-mcp auth token revoke <id>`. CLI and HTTP writers serialize updates with a lock and atomically replace the existing JSON store. Readers refresh their indexed snapshot when the file changes.

### 5. `rex-mcp-server` & `rex-mcp` CLI
- **Local harnesses:** `rex-mcp stdio [--mode codemode|tools] [--preset full|...]` and `rex-mcp install --target <claude|codex|opencode|pi|agy|fx|copilot|zed|muse|all> [--write]` (dry-run by default; lossless JSON/JSONC/TOML merging with per-harness quirks like Codex `env_vars` and `fx` `shared: false`).
- **Remote & cloud agents:** `rex-mcp serve [--bind 127.0.0.1:7298] [--public-url https://...] [--tailscale-serve | --tailscale-funnel] [--webhook-allow-hosts ...]` with 15s MCP `notifications/progress` heartbeats on long waits/scripts and SSRF-hardened HMAC-SHA256 event webhook leases (`webhooks_subscribe` / `list` / `unsubscribe`).
- **One-command remote setup:** `rex-mcp connect [--funnel]` runs `serve` over Tailscale Serve (tailnet only; Funnel needs the explicit flag), then prints the MCP URL, a QR code of the URL only, and a one-time pairing code. Grants from it ask for approval by default (`--no-approvals` to deny outright).
- **Tunnels:** `tunnels_fetch` sends one HTTP/1.1 request (hyper `client::conn::http1`, no redirects, capped body) through a temporary dial tunnel whose block is closed by a drop guard, so cancelled calls never leak blocks. `tunnels_forward` listens on `127.0.0.1` on the MCP server's machine and carries each connection with `copy_bidirectional`; it requires unrestricted sessions, and a forward whose block closed, or whose tunnel lost its owner (Rex accepts the stream, then closes it with `4006` once data flows), reports `stopped` in `tunnels_list` after the next connection attempt.
- **Diagnostics:** `rex-mcp doctor` verifies local Rex socket reachability, API revision negotiation, configured Rex hosts, and active auth state.
- **Live tests:** `REX_MCP_LIVE=1 cargo test -p rex-mcp-server --test live_rex -- --ignored` runs follow, concurrent waits, tunnels, and approvals against the real Rex server in a uniquely labelled scratch session that is always destroyed.

---

File downloads use a bounded set of live byte streams. Paged responses carry a cursor bound to the grant, Rex host, session, block, and path. Each webhook host feed decodes session and block envelopes once. Matching leases share queued event bodies, with bounded queues and explicit loss counters. HTTP delivery checks the credential before sending and validates DNS addresses in the connector.

Tailscale exposure uses a foreground route for the bound listener. A parent-lifetime pipe releases the route on process exit. Installer writes stage private files before replacing individual destinations and preserve JSONC comments, local settings, and symlink destinations.

## Implementation Status

- **Phase 1 (Foundation — complete):** Full Cargo workspace, `rex-policy` (scopes, presets, `owned-only` confinement, audit log), `rex-client` (Unix/WS control protocol, `mark`/`since`, `waitForOutput`/`waitForQuiet`/`waitForExit`, `readTail`, `sessionForBlock`, multi-host pool), `rex-codemode` (`djs-embed` async engine), `rex-auth` (OAuth 2.1 + PKCE + pairing + scoped tokens), `rex-mcp-server` (`rmcp` v3.12 dual-mode stdio + HTTP server), and `rex-mcp` CLI.
- **Phase 2 (Hardening & Cloud Ecosystem — complete):** Full `rex.data.bytes.v1` file transfers (`terminals_readFile` / `terminals_pasteFiles`), MCP progress heartbeats on long waits/scripts, SSRF-hardened HMAC-SHA256 webhooks (`webhooks_subscribe` / `list` / `unsubscribe`) with `owned-only` isolation, `rex-mcp install` auto-configurator for 9 harnesses, `--tailscale-serve` / `--tailscale-funnel` supervisor lifecycle, end-to-end HTTP OAuth 2.1 + Streamable HTTP integration tests, and multi-target GitHub Release CI.
- **Phase 3 (Agent primitives):** shared per-block activity streams, `terminals_follow`, `tunnels_fetch` / `tunnels_forward` / `tunnels_list` / `tunnels_close`, Executor-style approvals (`approvals_wait` + `rex-mcp approvals`), `rex-mcp connect`, and live integration tests against a real Rex server.
