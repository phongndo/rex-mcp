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

In **tools** mode the agent sees every Rex operation as its own tool and wraps them in its own Code Mode. In **codemode** mode it gets `rex_search`, `rex_describe`, `rex_call` and `rex_execute`. See [Tools](tools.md).

Where an agent has a tool-call timeout setting, setup raises it to at least 10 minutes so long waits finish. Zed caps it at 10 minutes. Claude Desktop, Cursor and Amp have no such setting, so their own limits apply.

## Knowing which pane you're in

Rex sets `REX_SESSION`, `REX_BLOCK` and `REX_SERVER` in each terminal. With them, rex-mcp knows the agent's own pane: `here` in Code Mode, and the default target for many operations.

- **Claude Code, Gemini CLI, Pi, Antigravity and Zed** pass their environment to MCP servers, so nothing extra is needed.
- **Codex, Copilot, fx and Muse** clear it. Cursor and Amp don't document whether they do. For all six, setup passes the three variables through by name, such as `env_vars` for Codex and `${REX_BLOCK:-}` for Copilot, so they always come from the agent's own pane, never the one you ran setup in.
- **On Linux,** Rex's socket is in `XDG_RUNTIME_DIR`, which these agents drop too. Setup passes it to Codex by name, and otherwise rex-mcp looks in `/run/user/<uid>`.
- **Apps opened from the Dock** (Claude Desktop, the Cursor and Zed editors, the Codex app) don't run in a Rex pane. rex-mcp still reaches your local Rex server, but it has no current pane.

If an agent passes a placeholder through unexpanded, rex-mcp treats it as unset.

## Preferring rex-mcp over Rex's own skill and hook

`rex skill setup` gives Claude Code and Codex a SessionStart hook, and Claude Code, Codex, OpenCode and Pi a `rex` skill. Both teach the `rex` CLI, so an agent that also has rex-mcp is told two ways to do the same work, and often picks the CLI. Setup gives these agents rex-mcp's own hook and skill instead:

```sh
rex-mcp setup                       # add rex-mcp's hook and skill, or refresh them
rex-mcp setup --prefer-mcp=false    # remove them, give Rex's back where they replaced it, and remember
rex-mcp setup --prefer-mcp          # add them again and forget the opt-out
rex-mcp setup --session-naming      # also have agents name their Rex session after their work
```

- **The hook** tells the agent which Rex pane it's in and to use the MCP server, with the `rex` CLI as a fallback. Like Rex's, it never fails. It keeps Rex's choice about naming sessions unless you pass `--session-naming` or `--session-naming=false`.
- **The skill** explains Rex's names (a tab is a window, a pane is a block, files are read through a terminal) and maps the `rex` commands agents know, such as `rex capture` and `rex split`, to the tools that do the same. It's marked as rex-mcp's, so `rex skill setup` leaves it in place.
- **Rex's other copies,** such as an old skill in `~/.codex/skills/rex`, go too. Setup asks Rex's own uninstaller what it would remove, with `rex skill remove --dry-run`, and lists that with its other changes. It asks again just before removing; if Rex then finds more, setup removes nothing and prints the command to run.
- **Left alone:** a `rex` skill that neither Rex nor rex-mcp installed, and any other hook that mentions Rex, including one that runs Rex's hook command among other things. Setup prints a note for each. An agent whose MCP server entry setup can't write gets no hook or skill either.
- **Opting out:** `--prefer-mcp=false` sets up everything else without them. Setup records the choice in `~/.config/rex-mcp/setup.json`, so later runs, including the install script's, leave them out. The choice covers every agent, since Codex, OpenCode and Pi share one skill file.
- **Turning it off** runs `rex skill setup` for the agents where setup replaced Rex's hook or skill, keeping each agent's session-naming choice. A machine that never had Rex's integration doesn't get it.
  - Because of the shared skill, if any of Codex, OpenCode and Pi had Rex's, all three get it back.
  - Turning it off for only some of them leaves the shared skill while another still has rex-mcp's server, and setup says so.
- **If Rex's hook runs too,** because `rex skill setup` ran again or a project's `.claude/settings.json`, `.claude/settings.local.json` or `.codex/hooks.json` has it, rex-mcp's hook tells the agent the MCP server still comes first. Running `rex-mcp setup` again takes back a user-wide hook. Setup doesn't edit repositories: run `rex skill remove --project` in one to undo `rex skill setup --project`.
- **Checking:** `rex-mcp doctor` reports each agent's hook and skill under `agentIntegration`, and `both` when both hooks are installed.
- **Removing rex-mcp** with `rex-mcp setup --remove` takes the hook and skill too, and prints the `rex skill setup` commands that bring back any of Rex's they replaced.
- **Codex** skips a new or changed hook until you approve it with `/hooks`.
- **After upgrading,** run `rex-mcp setup` to refresh the skill file; the hook's text comes from the installed binary. The install script does this for you.

## Agent notes

- **OpenCode** runs MCP servers from a shared background service, so rex-mcp sees the pane that started the service, not yours. Run `opencode --standalone` inside Rex panes.
- **Codex** runs a thread's MCP servers and shell in a background service. A thread resumed in another pane with `codex resume` can still point rex-mcp and `$REX_BLOCK` at the pane it started in. Start a new session there instead, or run `codex --no-daemon`.
- **Gemini CLI** turns off all MCP servers in folders you haven't trusted. Trust the folder when Gemini asks.
- **fx** expands `${REX_*}` everywhere except in ACP sessions. There, rex-mcp runs without a current pane.
- **Antigravity** loads MCP tools on demand through its tool search.

## Testing the guidance with fresh agents

What an agent knows about Rex comes from rex-mcp's instructions, skill and hook, so a change to them is worth trying on agents that know nothing else. `scripts/agent-eval.py` does that for Claude Code:

```sh
scripts/agent-eval.py --arm new=target/debug/rex-mcp --arm base=/path/to/older/rex-mcp --runs 3
```

- **Arms:** each build gets a throwaway home set up by its own `rex-mcp setup`. The first build also drives Rex for the runs. Build an older one in a `git worktree`.
- **Runs:** each run starts a new agent in its own Rex session and sends it one request in a user's words: list this tab's panes, open a server pane, restart it, rename the tab, stop the server with ctrl+c, open and close a tab. A run is done when the agent finished, the tab is renamed, only its own two panes are left and the server no longer answers.
- **Scores:** from each agent's transcript, the tool names it used that its build doesn't have (aliases rescue those silently), errors for unknown names, and every failed Rex call with its arguments. `--model` picks models (Opus, Sonnet and Haiku by default) and `--runs` how many runs each gets.
- **Cost and cleanup:** every run is a real agent and costs tokens. The homes, transcripts and `results.json` stay in the work directory, which the script prints, until you delete it. On Linux each home links to your Claude Code login rather than copying it.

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
