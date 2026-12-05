# rex-mcp

An [MCP](https://modelcontextprotocol.io) server for the [Rex](https://www.superlogical.com/rex/docs) terminal multiplexer. It lets AI agents open sessions, split panes, run commands, wait for output, move files and reach dev servers in Rex, with permissions you control.

rex-mcp is a single Rust binary. It has no runtime dependencies and runs on macOS and Linux.

## Features

- **Terminal control.** Create sessions, windows and panes, type into terminals, read their output and inspect running programs.
- **Reliable waits.** Wait for a pattern, for quiet, or for a program to exit, without polling. Marks keep waits from matching old scrollback or the command you just typed.
- **Code Mode.** By default, agents run one Rex operation, or several independent ones, with `rex_call`, and write a short TypeScript script that runs several dependent operations in one call, inside a sandbox with memory, time and instruction limits.
- **Local and remote.** Use it over stdio from a local agent, or over HTTPS from a remote one with OAuth 2.1 or scoped tokens. One command exposes it over Tailscale.
- **Permissions.** Each client gets a preset that limits what it can do and which sessions it can touch. A remote agent can ask you to approve a single call instead of needing a broader grant.
- **Files, tunnels and events.** Read and upload files, send HTTP requests to a dev server on the Rex machine, forward ports, and receive events by signed webhook.

## Quick start

```sh
curl -fsSL https://github.com/phongndo/rex-mcp/releases/latest/download/install.sh | sh
```

The script downloads the latest release for your machine and checks its checksum, and with the [GitHub CLI](https://cli.github.com) signed in, its build attestation too. It installs to `~/.local/bin`, then runs `rex-mcp setup`. Setup finds the AI agents you have installed, shows what it will add to each one's config, and asks before writing. If setup can't configure an agent, the script says which one and how to retry, and exits with an error; rex-mcp itself stays installed.

It supports:

- Claude Code
- Claude Desktop
- Codex
- Cursor
- GitHub Copilot
- Gemini CLI
- Antigravity
- OpenCode
- Pi
- fx
- Zed
- Amp
- Muse Code

Restart any agent that was already running, and it can use Rex.

## Other ways to install

| | |
|---|---|
| Homebrew | `brew install phongndo/tap/rex-mcp` |
| mise | `mise use -g github:phongndo/rex-mcp` |
| Nix | `nix profile add github:phongndo/rex-mcp` |

Then run `rex-mcp setup`. Every way installs the same prebuilt release archives, so nothing compiles on your machine. They cover macOS (Apple silicon and Intel) and Linux (x86_64 and arm64, statically linked).

In a NixOS, nix-darwin or Home Manager configuration, add the flake as an input and use its overlay:

```nix
inputs.rex-mcp = {
  url = "github:phongndo/rex-mcp";
  inputs.nixpkgs.follows = "nixpkgs";
};
# …
nixpkgs.overlays = [ inputs.rex-mcp.overlays.default ];
```

`pkgs.rex-mcp` is the latest release's binary, pinned by hash in [`nix/release.json`](nix/release.json), so nothing compiles. The flake covers Apple silicon Macs and Linux.

### Verifying a download

Each release archive comes with a SHA-256 checksum and a [build provenance attestation](https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations) that ties it to the release workflow and the commit it was built from:

```sh
gh attestation verify rex-mcp-v0.1.0-aarch64-apple-darwin.tar.gz --repo phongndo/rex-mcp
```

## Use it from a local agent

```sh
rex-mcp setup                          # every agent it finds, after asking
rex-mcp setup --target claude,codex    # just these
rex-mcp setup --dry-run                # show each agent's config without writing it
rex-mcp setup --prefer-mcp=false       # keep Rex's own skill and hook, and remember that
rex-mcp setup --remove                 # take rex-mcp out again
```

Setup keeps your comments and other settings, and running it again brings out-of-date entries up to date. It also gives Claude Code, Codex, OpenCode and Pi rex-mcp's own `rex` skill and SessionStart hook, in place of the ones `rex skill setup` installs, which steer agents to the `rex` CLI ([details](docs/agents.md#preferring-rex-mcp-over-rexs-own-skill-and-hook)). [Agents](docs/agents.md) also lists where each agent's config lives, how rex-mcp learns which Rex pane it's in, and how to configure other MCP clients by hand.

Any MCP client can also run the server over stdio directly:

```sh
rex-mcp stdio                # Code Mode: rex_search, rex_describe, rex_call, rex_execute
rex-mcp stdio --mode tools   # every operation as its own tool
```

A local stdio server runs as you, so it defaults to the `full` preset. Pass `--preset` to restrict it. `rex-mcp doctor` checks that rex-mcp can reach Rex.

## Use it from a remote agent

On the machine that runs Rex:

```sh
rex-mcp connect             # reachable on your tailnet
rex-mcp connect --funnel    # reachable from the internet
```

`connect` serves rex-mcp through Tailscale. It prints the MCP URL, a QR code of the URL, and a one-time pairing code. Add the URL as a custom MCP connector in your agent, then enter the pairing code on the consent page that opens.

Paired agents get the `sandboxed` preset by default: they can work only in sessions they create. When they need more, they ask, and you decide:

```sh
rex-mcp approvals list
rex-mcp approvals approve <id>
```

To use a reverse proxy instead of Tailscale, issue bearer tokens, or revoke access, see [Remote access](docs/remote-access.md).

## Permission presets

| Preset | Can do | Scope |
|---|---|---|
| `readonly` | Read sessions and terminals | Local Rex host |
| `sandboxed` | Read, arrange, type and manage sessions | Only sessions it creates, local host |
| `operator` | Everything except server administration, including files and Rex apps | All sessions and hosts |
| `full` | Everything | All sessions and hosts |

See [Permissions](docs/permissions.md) for scopes, approvals and the audit log.

## Documentation

- [Agents](docs/agents.md): setting up each agent, and configuring others by hand
- [Tools](docs/tools.md): Code Mode, waiting for output, following terminals, files, tunnels and webhooks
- [Remote access](docs/remote-access.md): serving over HTTPS, pairing, tokens and revocation
- [Permissions](docs/permissions.md): scopes, presets, approvals and auditing
- [Releasing](docs/releasing.md): how a release is built, staged, published and checked

## Development

To build from source instead of installing a release, use `cargo install --locked --git https://github.com/phongndo/rex-mcp rex-mcp`, or `pkgs.rex-mcp-source` from the flake's overlay, which builds with your nixpkgs and needs Rust 1.88 or later.

`nix develop`, or `direnv allow` with [direnv](https://direnv.net), opens a shell with the Rust toolchain, rust-analyzer and cargo-nextest. Without Nix, rustup installs the toolchain from `rust-toolchain.toml`.

```sh
cargo nextest run --workspace     # or cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all
nix fmt                           # Nix files
```

The live tests run against your Rex server in a temporary session that is always removed:

```sh
REX_MCP_LIVE=1 cargo test -p rex-mcp-server --test live_rex -- --ignored
```

## License

[MIT](LICENSE)
