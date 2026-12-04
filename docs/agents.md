# Agents

`rex-mcp setup` finds the agents installed on your machine and adds rex-mcp to each of them. It shows the changes and asks before writing anything.

```sh
rex-mcp setup                          # every agent it finds
rex-mcp setup --target claude,codex    # just these
rex-mcp setup --dry-run                # show the config each agent would get
rex-mcp setup --remove                 # take rex-mcp out again
```

Setup edits each agent's own config file:

- It keeps your comments, your other servers, and settings you added to the `rex` entry, such as disabled tools.
- It replaces each file atomically.
- If you change a file while setup runs, it stops rather than overwrite your edit.

Running it again updates entries that are out of date.

Configs get the absolute path of the `rex-mcp` on your `PATH`, because apps opened from the Dock don't search your shell's `PATH`. Paths from Homebrew, mise shims and Nix profiles stay valid across upgrades. Pass `--bin-path` to use another command.

## Supported agents

| Agent | `--target` | Config file | Mode |
|---|---|---|---|
| Claude Code | `claude` | `~/.claude.json` | codemode |
| Claude Desktop | `claude-desktop` | `~/Library/Application Support/Claude/claude_desktop_config.json` | codemode |
| Codex (CLI, IDE and app) | `codex` | `~/.codex/config.toml` | tools if Codex Code Mode is on, else codemode |
| Cursor | `cursor` | `~/.cursor/mcp.json` | codemode |
| GitHub Copilot (CLI and VS Code) | `copilot` | `~/.copilot/mcp-config.json` | codemode |
| Gemini CLI | `gemini` | `~/.gemini/settings.json` | codemode |
| Antigravity | `agy` | `~/.gemini/config/mcp_config.json` | codemode |
| OpenCode | `opencode` | `~/.config/opencode/opencode.jsonc` | tools |
| Pi | `pi` | `~/.pi/agent/mcp.json` | tools |
| fx | `fx` | `~/.fx/mcp.json` | codemode |
| Zed | `zed` | `~/.config/zed/settings.json` | codemode |
| Amp | `amp` | `~/.config/amp/settings.json` | codemode |
| Muse Code | `muse` | `~/.config/muse/settings.json` | codemode |

Setup honours `CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `COPILOT_HOME`, `PI_CODING_AGENT_DIR` and `XDG_CONFIG_HOME`. On Linux, Claude Desktop reads `~/.config/Claude/claude_desktop_config.json`.

In **tools** mode the agent sees every Rex operation as its own tool and wraps them in its own Code Mode. In **codemode** mode it gets `rex_search`, `rex_describe` and `rex_execute`. See [Tools](tools.md).

Where an agent has a tool-call timeout setting, setup raises it to at least 10 minutes so long waits finish. Zed caps it at 10 minutes. Claude Desktop, Cursor and Amp have no such setting, so their own limits apply.

## Knowing which pane you're in

Rex sets `REX_SESSION`, `REX_BLOCK` and `REX_SERVER` in each terminal. With them, rex-mcp knows the agent's own pane: `here` in Code Mode, and the default target for many operations.

- **Claude Code, Gemini CLI, Pi, Antigravity and Zed** pass their environment to MCP servers, so nothing extra is needed.
- **Codex, Copilot, fx and Muse** clear it. Cursor and Amp don't document whether they do. For all six, setup passes the three variables through by name, such as `env_vars` for Codex and `${REX_BLOCK:-}` for Copilot, so they always come from the agent's own pane, never the one you ran setup in.
- **On Linux,** Rex's socket is in `XDG_RUNTIME_DIR`, which these agents drop too. Setup passes it to Codex by name, and otherwise rex-mcp looks in `/run/user/<uid>`.
- **Apps opened from the Dock** (Claude Desktop, the Cursor and Zed editors, the Codex app) don't run in a Rex pane. rex-mcp still reaches your local Rex server, but it has no current pane.

If an agent passes a placeholder through unexpanded, rex-mcp treats it as unset.

## Agent notes

- **OpenCode** runs MCP servers from a shared background service, so rex-mcp sees the pane that started the service, not yours. Run `opencode --standalone` inside Rex panes.
- **Codex** runs a thread's MCP servers and shell in a background service. A thread resumed in another pane with `codex resume` can still point rex-mcp and `$REX_BLOCK` at the pane it started in. Start a new session there instead, or run `codex --no-daemon`.
- **Gemini CLI** turns off all MCP servers in folders you haven't trusted. Trust the folder when Gemini asks.
- **fx** expands `${REX_*}` everywhere except in ACP sessions. There, rex-mcp runs without a current pane.
- **Antigravity** loads MCP tools on demand through its tool search.

## Configuring an agent by hand

For an MCP client not listed here, add a stdio server that runs `rex-mcp stdio`. Use the absolute path, and pass the `REX_*` variables if the client clears its environment:

```json
{
  "mcpServers": {
    "rex": {
      "command": "/absolute/path/to/rex-mcp",
      "args": ["stdio"],
      "env": {
        "REX_SESSION": "${REX_SESSION}",
        "REX_BLOCK": "${REX_BLOCK}",
        "REX_SERVER": "${REX_SERVER}"
      }
    }
  }
}
```

Add `"--mode", "tools"` to `args` if the client runs its own Code Mode. `rex-mcp setup --dry-run --target <agent>` prints the exact entry for a supported agent.

For agents that run in the cloud, see [Remote access](remote-access.md).
