---
topic: cli
status: verified
last-updated: 2026-11-25
---

# Command line
Setup, configure and tighten never loosen policy; the settings window lowers only after a native confirmation. Identity entry belongs in the owner's editor. Owner-run uninstall restores owned client settings after interactive confirmation; the hook denies agent uninstall --apply. This is a speed bump, not authentication. Only `get` uses the network; no command calls models. Use `siftfetch` or `python -m siftfetch`.

| Command | Effect |
|---|---|
| get URL [-o FILE] [-Lsf] [-H HEADER] [-A UA] | Checked web fetch; [shell fetch](shell-fetch.md): JSON, PDF, sidecars, quarantine |
| init | Create absent packaged JSON examples; empty identifiers; never overwrite either format |
| setup | Five-prompt wizard: clients, scope, preset, editor, confirmation; 3 tries per answer; no terminal: exit 2 |
| setup --preset standard/lockdown/custom [--custom ITEMS] --client claude/codex --scope user/project [--apply] | Noninteractive plan; repeat --client for both; tightening/additive only |
| configure [--setting ITEM] [--loosen] [--open-editor] | Redacted policy status and loosening costs; tighten named setting or hand off |
| tighten enabled/guard-lock/secret-files/browser-off | Apply allowlisted tightening |
| tighten shell-deny/shell-reroute/spotlight-on/sightings-on/logins-attended | Raise shell_fetch to reroute or deny, spotlight to paragraph, sightings on, cookies_attended_only true; stronger values stay |
| tighten blocked-domain HOST | Add one validated blocked domain; never prints it |
| install --client claude/codex [--scope user/project] [--replace/--adopt] [--apply] | Compatible installer; dry run by default; default user scope |
| uninstall [--client claude/codex] [--scope user/project] [--apply] | Preview receipt-owned reversions/conflicts; default both clients/user; apply requires typing uninstall; no --yes flag |
| doctor/status [--client claude/codex] [--scope user/project] [--json] | Read-only checks; default both clients/user |
| settings [--project PATH] | Open the [settings window](settings-ui.md) on 127.0.0.1; owner only |
| call | One published JSON call on stdin; see below; owner only |
| benchmark --contribution [--set PATH] [--html PATH] | [Per-part report](contribution-report.md); owner only |
| search-failures [--json] [--recent N] | [Search failure](site-cases.md#review) tally per engine; --recent adds newest rows (query when kept); owner only |
| python -m siftfetch.sightings [options] | Offline [sightings](sightings.md) review |
| python -I -m siftfetch.hook [--deny] | JSON stdin hook |
| python -I -m siftfetch.server | Stdio MCP server |

## Presets and wizard
The wizard detects clients without launching them. Use a stable pipx/uv interpreter. Apply initializes only absent policy stems. Close Claude Code before apply: it rewrites .claude.json.

| Setting | Standard (default) | Lockdown (optional) | Custom |
|---|---|---|---|
| PreToolUse hook | Full matcher coverage | Same | Same |
| MCP server | Added | Same | Same |
| Claude deny rules | Policy Read/Edit (plain, //, ~/); local/global dotenv Read; WebFetch/WebSearch | Same | Same |
| Codex web_search | disabled | disabled | disabled |
| Codex shell_environment_policy.ignore_default_excludes | Owner-managed | Same | Same |
| guard_lock | Off on fresh init; retain existing | On; adds install package and interpreter paths | Keep or enable/add paths |
| secret_file_mode | Keep existing; fresh init strict | strict | Keep or tighten to strict |
| browser_fetch.mode | Keep existing; fresh init off | off | Keep or tighten to off |
| shell_fetch | Keep existing; default reroute | deny | Keep existing |
| Claude Chrome PostToolUse labeling | Add | Same | Same |
| enabled, identities and other keys | Retain existing; fresh init defaults | Same | Same |

Standard routes web content through SiftFetch. Lockdown also guards settings edits, within static hook limits, and refuses shell web commands instead of rerouting them. `strict` is a deprecated alias for `lockdown`.

Custom starts from Standard: `--preset custom --custom guard-lock,paths` (repeatable) or `--preset "custom guard-lock,paths"`. [Items](setup/install.md): guard-lock, paths, secret-files, browser-off; others exit 2. Restart clients, re-trust the hook in Codex `/hooks`, then run doctor.

## Configure and writes
ITEM is any tighten name, blocked-domain, contact-alias or substitute. Identity changes, even the first, use the editor. Loosen prints only the path, key and replacement text. EDITOR selects the detached editor; else notepad (Windows), open (macOS) or xdg-open. No value arguments/stdin.

Tightening validates effective JSON/TOML state and environment effects. Unknown/malformed baselines, unclassified changes and mixed plans refuse before mutation. Config writes validate with validate_policy, back up, keep format/comments and replace atomically. Unsupported TOML layouts need owner editing. Identifiers/exceptions remain create-only through init.

## Install and receipt
Targets: Claude user .claude/settings.json plus .claude.json; Claude project .claude/settings.local.json plus .mcp.json, which runs `${SIFTFETCH_PYTHON}` so shared files name no user path ([Claude hook](setup/claude-hook.md)); Codex user .codex/config.toml plus .codex/hooks.json. Codex project scope exits 2: it has no uncommitted project layer. User scope follows CODEX_HOME/CLAUDE_CONFIG_DIR ([environment](environment.md)). Unrelated entries remain. `--replace` recognizes commands running siftfetch.hook/server structurally and preserves existing matcher coverage; without it, differing entries refuse.

Install apply adds the "SiftFetch Settings" shortcut; uninstalling the last recorded app removes it.

Changed files get .siftfetch-backup-UUID backups. Links/junctions refuse. Codex TOML retains comments/layout; unsafe forms refuse. Snapshot drift aborts with exit 2; replacement is atomic per file.

The policy-folder install-manifest.json records ownership, hashes and prior managed scalars/absence. Pre-existing entries stay unowned unless adopted. Intent precedes writes. Uninstall preserves user changes, reports conflicts, restores prior scalars/absence and removes hooks last. Interrupted journals are never replayed. Policy/data files stay untouched. A second prompt offers to delete manifest-listed backups (they may hold client tokens); default keep. No whole-file restoration occurs.

Without a receipt, uninstall recognizes SiftFetch hooks/servers; uncertain denies/scalars remain.

`install --adopt` previews hand-wired module commands (optional -I, hook --deny) or siftfetch-hook/server executables. Add --apply for backups and ownership. Matchers/events retain coverage; unknown arguments/options or mixed handlers refuse. Only exact canonical denies become owned; others remain and are reported. Run doctor; uninstall removes adopted registrations.

## Settings window and published call
A level is a set of policy values; client entries are the same at every level. The [window](settings-ui.md) raises each value below the chosen level and keeps each value above it; `setup` changes only what its preset names and leaves looser values, such as `shell_fetch` off, as they are. The hook denies agents `call` and every way to start the window ([hook](hook.md)), with `management_command`.

`call` reads one JSON object of at most 64 KiB, `{"op": "status", "args": {}, "api": [1, 0]}`, with exactly these keys: `op` is `capabilities` or `status`, `args` is empty and `api` has major 1 (a newer minor is accepted). It prints the [library reply](library-api.md#published-calls) as one JSON line and exits 0. Any other request, duplicate key, NaN or extra argument prints `{"ok": false, "error": "bad-request"}` and exits 2. A failure inside SiftFetch prints nothing and exits 1.

## Doctor and exits
Doctor retains policy_status and checks (status, check, detail). It checks package imports, policy sanity, directories, hook coverage/interpreters, whether Claude's shell parses the hook command, MCP (including an unset SIFTFETCH_PYTHON), user paths in shared project files, native web denial and journal state. Reports remain **configured; verification pending**. Files cannot prove trust/restart. INFO names [gaps by design](threat-model.md) and missing launchers (`launchers`). Logged search failures add per-engine attempts, failures and last failure time to INFO. See [live checks](setup/troubleshooting.md).

| Exit | Meaning |
|---|---|
| 0 | Completed/dry run/cancelled; doctor structural checks passed; live verification still pending |
| 1 | Doctor/status found a failed check; `call` failed inside SiftFetch |
| 2 | Invalid usage, refused transition, conflict/malformed state, unsafe path or I/O failure |
