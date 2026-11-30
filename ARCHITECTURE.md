# Architecture

rex-mcp turns MCP tool calls into Rex API calls. It checks permissions before each call. It also adds operations that Rex doesn't provide directly, such as waits, follows, tunnels and webhooks.

```text
                 ┌──────────────┐
                 │   rex-mcp    │  CLI: setup, stdio, serve, connect, pair, auth, approvals, doctor
                 └──────┬───────┘
                        │
                 ┌──────▼───────┐
                 │rex-mcp-server│  MCP over stdio or Streamable HTTP; codemode or tools
                 └─┬─────┬────┬─┘
                   │     │    │
     ┌─────────────▼┐ ┌──▼────────┐ ┌▼───────────┐
     │ rex-codemode │ │ rex-auth  │ │ rex-policy │
     │  JS sandbox  │ │ OAuth,    │ │ scopes,    │
     └──────┬───────┘ │ tokens,   │ │ ownership, │
            │         │ approvals │ │ audit      │
            │         └───────────┘ └─────┬──────┘
            └──────────────┬──────────────┘
                           │  permission-checked dispatch
                    ┌──────▼───────┐
                    │  rex-client  │  Rex control and data protocols
                    └──────────────┘
```

## Design principles

- **One binary.** rex-mcp has no runtime dependencies and needs no external identity provider.
- **Permissions are enforced in Rust.** The dispatcher checks every operation before it reaches Rex. Code Mode scripts get no trust of their own.
- **Safe defaults for remote access.** The HTTP server listens on loopback, every request needs a credential, and remote grants start with `readonly` or `sandboxed`.
- **No nested Code Mode.** Clients that already run code get plain tools (`--mode tools`), and other clients get `rex_execute`.
- **Follow Rex as it changes.** The client negotiates the API revision and discovers methods through `help.all`, so it doesn't hard-code a fixed method list.

## Crates

### `rex-client`

An async client for Rex's WebSocket APIs. It connects over the local Unix socket or over `ws://` and `wss://`.

- **Control channel (`rex.control.v1`).** Negotiates the API revision, matches responses to requests, maps errors to typed `RexError` variants, attaches to sessions on demand, and fans server events out to subscribers.
- **Terminal data (`rex.data.terminal.v1`).** Parses Rex's binary framing and inline control sequences, even when they are split across chunks. Rex allows a client one data connection per pane, so all waits and follows on a pane share one connection. It stays open 3 seconds after the last user, so follow loops can reuse it.
- **Byte streams (`rex.data.bytes.v1`).** Carry file downloads and uploads in 64 KiB chunks with cumulative size limits and stall timeouts. They also carry tunnel streams as duplex `AsyncRead + AsyncWrite`.
- **Marks.** A mark records the trailing lines and byte offset of a terminal's output. `waitForOutput` with `since` matches only output after the mark, so it never matches old scrollback or an echoed command. Each session keeps its 256 most recent marks.
- **Follow cursors.** A cursor encodes the byte offset of the next unread line and fingerprints of the last lines read. It holds no server-side state.
  - A read first aligns by offset.
  - If the terminal scrolled, it relocates the fingerprints.
  - Otherwise it reports `unaligned`.
- **Host pool.** Keeps one connection per Rex host and resolves named hosts through the local server's `hosts.list`.

### `rex-policy`

Scopes, presets, host rules and session rules (all, label prefixes, or owned only). Ownership is tracked per grant: a session or pane created by a grant belongs to it. The audit log appends one JSON line per decision. See [Permissions](docs/permissions.md).

### `rex-codemode`

Runs `rex_execute` scripts in [djs](https://github.com/earendil-works/djs), an embedded JavaScript and TypeScript engine written in Rust.

- The host API (`tools.rex_*`, `rex_search`, `describeTool`, `here`, `console`) is compiled once into an image with frozen builtins.
- Each script runs within limits on memory, instructions and wall-clock time.
- When a script awaits a tool call, the VM suspends. The call runs on Tokio through the same permission-checked dispatcher, and its result resumes the VM. Concurrent calls run in parallel.

### `rex-auth`

A single-user OAuth 2.1 authorization server and credential store.

- **Discovery.** Protected resource metadata (RFC 9728) and authorization server metadata (RFC 8414).
- **Registration.** Dynamic client registration and client ID metadata documents.
- **Authorization.** Authorization code with PKCE `S256` and resource indicators (RFC 8707). The consent page asks for a one-time pairing code from `rex-mcp pair`, so only someone at the server's machine can approve a client.
- **Tokens.** Bearer tokens are random and stored as SHA-256 hashes. Refresh tokens rotate, and reuse revokes the grant.
- **Approvals.** The store also holds approval requests.
- **Store.** One JSON file, mode `0600`, shared by the server and the CLI. Writers take a lock and replace the file atomically. Readers reload it when it changes.

### `rex-mcp-server`

The MCP server, built on [`rmcp`](https://github.com/modelcontextprotocol/rust-sdk).

- **Typed tools.** Each operation is a Rust type implementing `RexTool`: a serde/schemars input struct, an output type, the error codes it can return, its scope and its kind. The catalog, the JSON Schemas for inputs and outputs, `rex_describe` and `tools/list` are generated from these types once per process.
- **Errors.** A failure is a `ToolError` with a stable `ErrorCode`, a message and details. It renders as `Code: message`. Code Mode throws it as a `RexToolError`, and Tools mode returns it as an error result with the tagged object in `_meta`.
- **Dispatcher.** Checks a call against the caller's grant on the raw arguments, parses them into the tool's input type, then runs the typed handler on `rex-client`. Code Mode and Tools mode share this path.
- **Transports.** stdio, and Streamable HTTP behind bearer authentication.
- **Progress.** Long waits and scripts send progress notifications every 15 seconds.
- **Files.** Paged reads use cursors bound to the grant, host, session, pane and path. Each grant can run two transfers at a time.
- **Tunnels.**
  - `tunnels_fetch` makes one HTTP/1.1 request through a temporary dial tunnel. A drop guard closes the tunnel's pane, so a cancelled call never leaves one behind.
  - `tunnels_forward` listens on loopback and copies each connection through a new tunnel stream.
- **Webhooks.** Each Rex host gets one event feed, shared by every lease on that host. Queues are bounded per grant, and losses are counted. Requests are signed with HMAC-SHA256. Destinations are checked when the connection is made, so DNS can't point a webhook at a private address.

### `rex-mcp`

The command-line interface.

- **`setup`.** Detects installed agents from their executables and config directories, then merges an MCP server entry into each agent's configuration, or removes it. It handles JSON, JSONC and TOML, keeps comments and unrelated settings, and replaces each file atomically. A symlinked config is updated at its target, so the link survives.
- **`serve --tailscale-serve` / `--tailscale-funnel`.** Holds a foreground Tailscale route tied to the server's lifetime through a pipe, so the route goes away when the process exits.

## Testing

- **Unit tests.** Each crate tests its protocol parsing, policy decisions and store behaviour.
- **Integration tests.** They run the full OAuth flow and Streamable HTTP sessions over real HTTP, along with approvals, session authorization and the Tailscale lifecycle.
- **Live tests.** They run against a real Rex server in a temporary session that is always removed:

  ```sh
  REX_MCP_LIVE=1 cargo test -p rex-mcp-server --test live_rex -- --ignored
  ```
