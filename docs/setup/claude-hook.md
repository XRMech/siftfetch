---
topic: claude-hook
status: verified
last-updated: 2026-11-24
---

# Claude hook
Review dry run before --apply. Close Claude Code before --apply: it rewrites ~/.claude.json while running. Keep both hooks and native deny rules. Never disclose identifiers to configure the guard.

```powershell
python -m siftfetch install --client claude --scope project
python -m siftfetch install --client claude --scope project --apply
python -m siftfetch doctor --client claude --scope project
```

User scope targets home .claude/settings.json (or settings.json under CLAUDE_CONFIG_DIR) and .claude.json; under CLAUDE_CONFIG_DIR setup warns that the MCP entry stays in the home .claude.json. Project scope writes no user-specific path to shared files: hooks and deny rules go to the personal .claude/settings.local.json (at the git root off Windows; do not commit it), and .mcp.json runs `${SIFTFETCH_PYTHON}`, which Claude Code expands. Set SIFTFETCH_PYTHON to SiftFetch's interpreter where Claude Code starts; doctor fails while it is unset, and when a shared project file names your interpreter, policy folder or home. Existing unrelated entries remain; changes are backed up.

On Windows the hook command names the interpreter as a bare path (its 8.3 short form when the path has spaces), which Git Bash and PowerShell both run; Claude Code uses PowerShell when Git Bash is absent. A path with no such form stays quoted, runs only with Git Bash, and setup warns. Doctor fails a quoted hook command when Git Bash is not found; `install --apply --replace` rewrites it.

Identical hook entries are a no-op. A differing entry running siftfetch.hook is refused unless install --replace is selected. Replacement recognizes hook/server module invocations structurally, retains matcher coverage and isolation flags, and replaces the interpreter. Unrecognized entries require owner reconciliation.

Immediately before atomic replacement, install re-reads the target bytes. A concurrent change aborts that file with "settings changed during install; close the client and retry", keeps its backup and exits 2. Earlier file changes may remain; installation is not transactional. User-scope install dry runs and setup previews print the close-client reminder.

| Entry | Purpose |
|---|---|
| PreToolUse matcher | WebFetch/WebSearch/Bash/PowerShell/Edit/Write/MultiEdit/NotebookEdit/apply_patch/MCP |
| command | Absolute Python, -I -m siftfetch.hook (-I keeps the working folder off the import path); bare path on Windows |
| onFailure=block | Claude Code 2.1.295+ blocks startup failures/crashes/timeouts |
| PostToolUse | Label Chrome page responses and mark Claude Code's processed native WebFetch result |
| permissions.deny | Policy-folder Read/Edit as written, //-anchored absolute and ~/ home-relative (inside home only); local/global dotenv Read patterns |

Restart and perform owner live checks. Regenerate deny paths when policy moves. Standard and optional Lockdown both deny native WebFetch/WebSearch and include PreToolUse plus Chrome PostToolUse labeling. Lockdown also enables guard_lock. Registration remains configured; verification pending. [Hook limits](../hook.md) apply; shell inspection is static.

For Claude Code clients supporting `updatedToolOutput`, the WebFetch post-hook returns a marked replacement in the tool's `result` field. A fixed reminder identifies the source. The scan covers the text Claude passes to the hook; upstream fetching and any summarization have already happened. An unfamiliar response shape gets an explicit unscanned reminder. Standard installation still denies native WebFetch. Hosted [Codex search](codex-hook.md) has no local tool hook event.

WebFetch returns the marked processed text by default, up to 30,000 characters. Ask Claude to preserve Markdown headings in the native fetch prompt when requesting a structured view. End that prompt with `SiftFetch view: outline` for a list of headings or `SiftFetch section: Installation` for a section and its subsections. The grade includes the scanned text outside the selected view. Missing headings produce a diagnostic. These choices apply to the processed text available to the hook.
