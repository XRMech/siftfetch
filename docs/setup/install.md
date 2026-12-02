---
topic: install
status: verified
last-updated: 2026-11-24
---

# Install
Use Python 3.11+. This repository is standalone; no other host infrastructure is needed. Never enter personal data through an agent.

For stable hook interpreter paths, prefer `pipx install "siftfetch[pdf] @ git+https://github.com/XRMech/siftfetch"` or `uv tool install "siftfetch[pdf] @ git+https://github.com/XRMech/siftfetch"`; a local checkout path works the same way. SiftFetch is not yet on PyPI. Run `siftfetch setup` for the five-prompt wizard, or the installed Python's `-m siftfetch setup`. Setup refuses temporary interpreters; avoid ephemeral uvx/cache environments.

```powershell
siftfetch setup --preset standard --client claude --client codex --scope user
siftfetch setup --preset standard --client claude --client codex --scope user --apply
```

Review the plan before applying. Restart clients, re-trust the hook in Codex `/hooks`, then run `siftfetch doctor`. Registration remains configured; verification pending. To change protections, set up or remove an app without typing commands, open the [settings window](../settings-ui.md) one of three ways: the "SiftFetch Settings" shortcut in the Start Menu (Windows), ~/Applications (macOS) or the applications menu (Linux), which the install or the window's Add the shortcut creates; in a checkout, double-click `SiftFetch Settings.cmd` (Windows) or `SiftFetch Settings.command` (macOS, Linux); or double-click the `siftfetch-settings` program in the environment's `Scripts` (Windows) or `bin` folder. Installing the Python package is the only terminal step.

`--scope project` is Claude Code only: hooks and deny rules go to the personal `.claude/settings.local.json` (do not commit it) and `.mcp.json` runs `${SIFTFETCH_PYTHON}`, so set that variable ([Claude hook](claude-hook.md)). Codex project scope exits 2. Developer checkout workflow:

```powershell
python -m venv .venv
.venv/Scripts/python.exe -m pip install -e ".[test]"
.venv/Scripts/python.exe -m pytest -q
.venv/Scripts/python.exe -m siftfetch init
```

POSIX uses .venv/bin/python. Installation requires package access; tests do not. Python tomllib handles TOML without added dependencies. Detector patterns, PSL and init templates are packaged. CI verifies Windows, macOS and Linux with Python 3.11 to 3.13; live client hooks are owner-verified on Windows.

| Extra | Purpose |
|---|---|
| test | pytest |
| pdf | pypdf text extraction for [shell fetch](../shell-fetch.md) PDFs |
| images | Pillow image handling for [web images](../web-images.md) |
| windows-ocr | Windows OCR for [MCP images](../mcp-images.md) |
| claude | Claude Agent SDK for a [Claude conversation](../claude-conversation.md) host |
| browser | Playwright real-browser reads |
| logins | browser-cookie3 login extraction |

Owner configures [policy files](policy-files.md), reviews install dry run, then applies. Init's empty identifiers cannot protect values not listed. Optional browser installation is owner-run; browser reads default off.

## Choosing a level
Setup never loosens policy. Standard is the default; Lockdown adds the items below and sets shell_fetch to deny, so recognized shell web commands are refused instead of rerouted. Client entries are the same at every level. A custom preset adds only the items you name, for example `siftfetch setup --preset custom --custom guard-lock,paths --client claude --scope user`. An unknown item exits 2 and names the valid ones.

| Custom item | Tightens |
|---|---|
| guard-lock | Turns guard_lock on: the hook refuses agent edits of guard settings, within static hook limits |
| paths | Turns guard_lock on and adds the install package and interpreter folders to its paths |
| secret-files | secret_file_mode strict |
| browser-off | browser_fetch.mode off |

Two example config files show the ends of the range. Copy one by hand in your own editor; setup does not apply them. `examples/config.locked-down.example.json` sets strict secret files, browser reads off, shell web commands denied, guard_lock on with paths, attended-only cookies and no cookie origins or local endpoints. `examples/config.relaxed.example.json` sets standard secret files, guard_lock off, browser reads `on-wall`, a cookie origin and a loopback endpoint. Replace the placeholder alias and guard path. Moving to the relaxed file loosens policy, so only the owner may do it.
