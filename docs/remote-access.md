# Remote access

`rex-mcp serve` runs the MCP server over Streamable HTTP for agents that don't run on your machine. Every request must carry an OAuth access token or a bearer token you issued. The server listens on `127.0.0.1:7298` by default. Put it behind Tailscale or a TLS reverse proxy; don't expose the port directly.

## Quick setup with Tailscale

```sh
rex-mcp connect             # your tailnet only (Tailscale Serve)
rex-mcp connect --funnel    # the public internet (Tailscale Funnel)
```

`connect` starts the server, publishes it through Tailscale, and prints three things:

- the MCP URL
- a QR code of the URL
- a pairing code

Add the URL to your agent as a custom MCP connector. When the agent opens the consent page, enter the pairing code.

The pairing code never leaves your terminal, and the QR code holds only the URL. Grants from `connect` can ask you for approval by default (see [Permissions](permissions.md#approvals)); pass `--no-approvals` to deny calls outright.

The Tailscale route lasts only as long as the server and is removed when it exits. Funnel can use ports 443, 8443 and 10000; choose one with `--tailscale-port`.

## Running the server yourself

```sh
rex-mcp serve --tailscale-serve     # or --tailscale-funnel
rex-mcp serve --public-url https://rex.example.com   # behind your own proxy
```

With your own proxy, forward `https://rex.example.com` to `127.0.0.1:7298`, and pass `--public-url` so OAuth metadata advertises the right address. The MCP endpoint is `<public-url>/mcp`.

## Connecting a client

### OAuth (interactive agents)

Most hosted agents connect with OAuth. On the server's machine, create a pairing code:

```sh
rex-mcp pair --preset sandboxed --label my-agent
```

Then add the MCP URL in the agent. It discovers the authorization server, registers itself, and opens the consent page, where you enter the code. On that page you can grant the preset or narrow it. Codes are single use and expire after 10 minutes.

rex-mcp is its own authorization server and needs no external identity provider. It supports:

- Authorization code with PKCE (`S256`)
- Dynamic client registration and client ID metadata documents
- Resource indicators, so tokens are bound to this server
- Protected resource metadata at `/.well-known/oauth-protected-resource`

Access tokens last an hour. Refresh tokens rotate on use. Reusing an old refresh token revokes the whole grant.

### Bearer tokens (scripts and bots)

```sh
rex-mcp auth token create --label ci --preset sandboxed --ttl-days 30
```

The token is printed once and stored only as a hash. Send it as `Authorization: Bearer <token>`. Pass `--audience <mcp-url>` to bind it to one server, and `--ttl-days 0` for a token that never expires.

## Managing access

```sh
rex-mcp auth token list            # tokens and OAuth grants
rex-mcp auth token revoke <id>     # takes effect immediately
```

The server and the CLI share one auth store. By default it is `$XDG_STATE_HOME/rex-mcp/auth.json`, or `~/.local/state/rex-mcp/auth.json` if `XDG_STATE_HOME` is unset. The store is only readable by you. Pairing, new tokens and revocations take effect while the server runs. If you use `--auth-store`, pass the same path to every command.

Each OAuth grant is its own identity, even when one client is granted twice. Under the `sandboxed` preset, a grant can't see sessions that another grant created.

## Checking the setup

```sh
rex-mcp doctor
```

`doctor` reports:

- the Rex server it reached and the negotiated API revision
- the Rex hosts it can see
- the terminal it is running in
- the state of the auth store
