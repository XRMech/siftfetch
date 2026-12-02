---
topic: settings-ui
status: verified
last-updated: 2026-11-24
---

# Settings window
The settings window does what it describes: it raises and lowers protections, sets SiftFetch up in an app, replaces SiftFetch's entry, and removes SiftFetch. A raise is written after the page's review. A weakening, removal or replaced entry is written only after an operating-system confirmation window, raised by the window's own process, returns Yes; the page cannot show, answer, word or skip it. It runs on this computer only, and agents are denied every way to start it.

## How to open it
Three ways need no terminal: the "SiftFetch Settings" shortcut first; in a checkout, double-click `SiftFetch Settings.cmd` (Windows) or `SiftFetch Settings.command` (macOS, Linux), which use the checkout's `.venv` or a Python on PATH that has SiftFetch and say what to install when none does; after a pip install, the `siftfetch-settings` program in the environment's `Scripts` (Windows) or `bin` folder. Installing the package is the only terminal step, and on a machine without the shortcut Overview offers Add the shortcut first. The repository records the `.command` file's executable bit, which a Windows checkout cannot set; a copy that lost it needs `chmod +x` once.

The window is a page served on `127.0.0.1` at a random port. It never asks you to type a private value or a path, and never shows one.

| Way | Detail |
|---|---|
| Start Menu "SiftFetch Settings" (Windows), "SiftFetch Settings" app in ~/Applications (macOS), applications-menu entry (Linux) | Added by `install --apply` and `setup --apply`, or with Add the shortcut on Overview; removed with the last app's removal or Remove the shortcut. It runs `siftfetch-settings`, or this Python's windowless interpreter with `-I -m siftfetch.settings_ui` where that launcher is missing. It holds no token and no project |
| `SiftFetch Settings.cmd`, `SiftFetch Settings.command` in the repository root | Repository-only, not in the wheel. Each takes no arguments and passes none; it runs `-I -m siftfetch.settings_ui` with the windowless interpreter, after checking that interpreter can import it |
| `siftfetch settings [--project PATH]` | Prints `SiftFetch settings: http://127.0.0.1:<port>/#s=<token>`, opens the default browser, runs until Close, Ctrl+C or 15 idle minutes |
| `siftfetch-settings [--project PATH] [--no-browser]` | Console-free launcher; `--no-browser` only prints the address |

Without `--project`, choose one on Overview: Choose a project folder opens the operating system's folder picker; the page sends no path and shows only the folder's name, and the folder is not remembered. Codex stays user-only. With no picker the window says so and shows the `--project` command. Each launch makes a new token; after Close or idle exit, start it again. When no browser opens, a Windows message box shows the address. Editable installs older than a launcher lack it; Overview and `doctor` say so and give the reinstall command.

## What it does
Screens: Overview, Protections, Checks, Remove, Close. Every change is plan, review, Apply, read back from the files, then a check run. Apply plans again from the current files and writes nothing if anything changed since the review.

| Change | Written through | Confirmation window |
|---|---|---|
| Raise a protection, add a blocked site, set up an app, create missing starter files, add or remove the shortcut | `tighten`'s rules, `install`, `init` | No |
| Lower any toggle or level, Guard lock off, real-browser reads on (it says when browser support is not installed), unblock a site you type | Policy writer, after Yes | Yes |
| Remove SiftFetch from an app | `uninstall --apply`'s writer, after Yes; install backups kept | Yes |
| Replace SiftFetch's entry that differs (an older install or a hand edit) | `install --apply --replace`, after Yes; a backup is kept | Yes |

The review marks each weakening, says a system confirmation window will appear, and names the files that change (labels, never paths or contents). One window lists every such change in the plan, with Cancel or No as default. Only Yes writes; No, closing it, an error, no display (Linux without `DISPLAY` or `WAYLAND_DISPLAY`) or no answer within 120 seconds writes nothing (the plan's raises included), and the page says so. A second Apply while one window is open is refused. Where no window can be shown, the review offers the owner step: your editor for a policy key, or the command for removal or replacement, run with the window's own Python (`& "<python>" -m siftfetch ...` in PowerShell).

Remove and Replace find SiftFetch's entries by what they run (any interpreter, options, launcher or older deny spelling), install record or not; other tools' entries stay. Any TOML layout that can't be edited in place is offered as "Rewrite this file" (settings kept, comments and layout not, backup first) after your Yes. Each file is read back; a difference restores it. A refusal names the file and, in Details, the cause; a read-only, linked or unreadable file adds "Show this file in its folder", and a read-only one "Make this file writable and try again".

Disclosure grants, like the last rows below, are edited only in your editor. When a [security-suite manifest](configuration.md#security-suite-manifest) lists SiftFetch or cannot be read, the window is read-only.

## Rows and states
Groups: How your agents reach the web; Warnings inside web pages; Sites and logins; Your private values; Keep agents from changing SiftFetch.

| Label | Setting |
|---|---|
| Route Claude Code's web access through SiftFetch; Route Codex's web access through SiftFetch | Client hooks, MCP server, deny rules or `web_search` (`install`); off removes them |
| Terminal web commands: send through SiftFetch, or block | `shell_fetch`: off, reroute, deny |
| Real-browser reads | `browser_fetch.mode` |
| Mark suspicious instructions inside pages | `spotlight` |
| Keep a log of suspicious instructions found | `sightings` |
| Blocked sites | `blocked_domains` (count; add or unblock one typed name) |
| Use signed-in logins only while you are present | `cookies_attended_only` |
| Check outgoing requests for your private values | `enabled`; `SIFTFETCH_ENABLED=0` is shown, never changed |
| Block terminal commands that read .env files | `secret_file_mode` |
| Guard lock: stop agents editing SiftFetch's protection settings | `guard_lock.enabled` |
| Also lock SiftFetch's install folders | `guard_lock.paths` |
| Your protected values; Stand-in identity and contact alias; Allowances you granted; SiftFetch's own settings folder | Counts only; edited in your editor |
| Search API key | Set, not set or rejected; never the key. Edit in your editor opens `search-api.json` |

Two rows are unavailable: "Claude Code: block edits of its own settings files" and "Codex: block its file tools from reading SiftFetch's settings folder". States: on, off, files-checked, configured-pending, partly, not-set-up, blocked, managed, unavailable; a client row never says verified. Remove lists, per app, what was found (recorded entries, or entries recognised by their command without an install record), what removal leaves as it is (entries changed after SiftFetch wrote them; deny rules and `web_search` without a record) and the files that change.

## Levels
A level is a set of policy values, derived from the files: `Standard`, `Standard, 1 setting stronger` (`Standard, 2 settings stronger`), `Lockdown`, or `Weaker than Standard in 1 place: terminal web commands` (`Weaker than Standard in 2 places: terminal web commands, findings log`). Choosing one raises each value below it and keeps stronger ones; Make every setting match Standard also lowers the stronger ones, after confirmation. Lockdown adds `shell_fetch` deny, guard lock with the package and interpreter folders, `secret_file_mode` strict and `browser_fetch.mode` off. Client entries are the same at every level.

## Boundary and residual risk
The hook denies agents `siftfetch settings`, the launcher, `-m siftfetch.settings_ui` under any interpreter (`pythonw` included), the shortcut (`start`, `explorer shell:`, Invoke-Item, `open -a`, `gtk-launch`), the checkout starters (by name, glob or short name, run or piped to a shell; reading them is allowed), inline Python that drives the window, model or new writers, and commands sending `X-SiftFetch-Session` to a loopback host ([hook](hook.md)). The server accepts only its exact Host and Origin plus the token. What remains: an agent that controls the desktop itself (computer-use tools) can click Yes in the native window; a program running as you can start the window by a route the hook does not see, read its token, or skip the window and edit the files directly ([threat model](threat-model.md)).
