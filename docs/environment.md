---
topic: environment
status: verified
last-updated: 2026-11-24
---

# Environment
Set environment before starting the host process. Never put protected values in aliases. Owners control these settings.

| Variable | Default | Effect |
|---|---|---|
| SIFTFETCH_ENABLED | unset | Exactly 0 disables; cannot override config false to true |
| SIFTFETCH_HOME | ~/.siftfetch | Policy folder; update client deny rules if moved |
| SIFTFETCH_DATA | platform data folder | Artifact/ledger/sightings root |
| SIFTFETCH_RESEARCH_KEY | unset | A shared random 64-digit hexadecimal key enables [collaborative public research](edge-research.md#collaborative-public-research) for trusted processes using the same data folder. |
| SIFTFETCH_DISABLED_SEARCH_ENGINES | unset | Comma-separated engine names to skip before pacing or making requests. For example, `duckduckgo,brave,mojeek,startpage` keeps Yahoo and any configured Brave Search API (`brave_api`). Explicit library requests for excluded engines are refused. |
| SIFTFETCH_DOWNLOAD_DIR | config download_dir, then data folder | Override downloads only |
| SIFTFETCH_CONTACT_ALIAS | config contact_alias/substitute.email | Nonempty environment alias wins; sanity checks still apply |
| SIFTFETCH_ATTENDED | unset | Exactly 1 opts MCP into attended behavior |
| AGENT_HEADLESS | unset | Exactly 1 forces unattended, overriding attended opt-in |
| LOCALAPPDATA | OS supplied | Windows data root: LOCALAPPDATA/siftfetch |
| XDG_DATA_HOME | ~/.local/share | Other platforms: XDG_DATA_HOME/siftfetch |
| SIFTFETCH_PYTHON | unset | Interpreter SiftFetch is installed in. A Claude project-scope `.mcp.json` runs `${SIFTFETCH_PYTHON}`, so set it where Claude Code starts; doctor fails while it is unset or missing |
| CODEX_HOME | ~/.codex | Codex's own variable. User-scope install, doctor and uninstall use its config.toml and hooks.json. Must be absolute; empty means unset |
| CLAUDE_CONFIG_DIR | ~/.claude | Claude Code's own variable. User-scope install, doctor and uninstall use its settings.json. The MCP entry stays in the home .claude.json; confirm it with /mcp. Must be absolute; empty means unset |

The search API key has no variable on purpose: an agent's shell inherits the environment and could print it. It lives only in the policy folder's `search-api.json` ([configuration](configuration.md#search-api-key)). Brave's own examples use `BRAVE_API_KEY`; SiftFetch ignores it.

Project scope ignores CODEX_HOME and CLAUDE_CONFIG_DIR. Set them in the shell that runs `siftfetch` to the same values the client uses, or setup writes files the client never reads.

## Runtime inputs
Do not mutate process environment concurrently with library calls. Hook payload agent_id, Codex turn_id and --deny also force unattended decisions. Hook path expansion recognizes HOME, USERPROFILE and other environment references; these are path inputs, not additional SiftFetch config keys.
