---
topic: codex-hook
status: verified
last-updated: 2026-11-24
---

# Codex hook
Trust the exact hook in /hooks. Registration is not proof of enforcement. Native Claude Read deny rules have no equivalent in this installer; owner must verify sandbox read restrictions.

```powershell
python -m siftfetch install --client codex --scope user
python -m siftfetch install --client codex --scope user --apply
python -m siftfetch doctor --client codex --scope user
```

Project scope is refused for Codex: the hook and server need your interpreter path, and Codex has no uncommitted project layer to hold it. Doctor and uninstall still read project files written by earlier versions.

| Setting | Installed behavior |
|---|---|
| hooks.PreToolUse | In hooks.json: `"<python>" "-I" "-m" "siftfetch.hook" "--deny"`; every argument quoted for Codex's parser |
| web_search | disabled; hosted search bypasses local checks |
| shell_environment_policy.ignore_default_excludes | owner-managed; setup preserves this setting |
| mcp_servers.siftfetch | Python stdio server |

Install targets the home (or CODEX_HOME) .codex/config.toml and .codex/hooks.json and defaults to dry run. Hooks merge as JSON; identical entries are a no-op. A different command running siftfetch.hook is refused with "existing siftfetch hook differs; owner must reconcile it manually", including legacy TOML entries. Doctor accepts hooks.json or [hooks] in config.toml; Codex merges both sources.

TOML edits preserve unrelated bytes, comments and layout. Install changes only the top-level web_search value (or inserts it before the first table), appends an absent MCP table and preserves the owner's shell environment policy. Equal existing servers remain unchanged; differing servers and unsafe dotted-key/inline-table forms require owner reconciliation. The result must parse to the intended merge before writing. Backups precede atomic replacements; concurrent changes abort replacement and retain backups.

## Tool credentials and protected reads

Codex shell environment settings control which variables child tools inherit. SiftFetch checks supported file reads and outbound requests separately. A protected file read may be denied before its contents reach the agent. Arbitrary shell output can still expose values. Validate the registered hook with synthetic data and avoid printing credentials or dumping the environment.

Older SiftFetch installs set `ignore_default_excludes = false`. Codex then filters names containing KEY, SECRET or TOKEN. For Git this can strip `GIT_CONFIG_KEY_0` while retaining the count and paired values. Owners who need inherited tool configuration can set `ignore_default_excludes = true` under `[shell_environment_policy]`. This also permits other credential-bearing variables to reach child processes, subject to the owner's other inheritance rules. Restart Codex and run `git rev-parse --is-inside-work-tree` inside a repository. Preserve the hook and file protections.

## Payload and live limits
Bash/apply_patch carry tool_input.command. Patch source/delete/move paths are checked. turn_id forces deny instead of ask. Codex reports every shell as Bash, so on Windows, where it may run PowerShell or cmd, shell fetches are denied with MCP/get guidance instead of rewritten. Tests cover Codex 0.163 payloads; live trust/startup-failure checks remain owner-run after updates.

Code-mode exec JavaScript is not parsed. Protection needs canonical Bash/apply_patch/MCP events. write_stdin, children and hosted tools have incomplete visibility. Do not weaken guards to make setup pass.

Use install --replace to change a structurally recognized SiftFetch interpreter registration, including legacy TOML hooks. Existing matcher coverage and isolation flags are retained. Restart clients, re-trust the exact hook in `/hooks`, then run doctor. Status remains configured; verification pending. See the [threat model](../threat-model.md) for Codex fail-open errors/timeouts.
