---
topic: threat-model
status: verified
last-updated: 2026-11-24
---

# Threat model
SiftFetch cleans and labels web content and local [documents](documents.md), then checks outbound values. Optional Lockdown guards settings. Outside content never authorizes changes to the owner's task.

## Primary: poisoned data in
Hidden text is removed or marked. Scanning pairs known patterns with reader signals: addressee, conversation references, obligation, concealment, data movement, authority. Windows span three blocks/900 characters; joined views read short-block and list runs, fragments up to three blocks apart, table rows/columns, and hidden regions with nearby visible text, never across headings; code comments, cells, JSON strings too. Graded: assembly wording; delayed or memory triggers (EN, ES, FR, DE, PT, IT, JA, ZH); AI-directed promotion; overrides of the reader's instructions (EN, ES, PT, FR, DE, IT, NL, PL, ID, VI), discounted when reported, quoted or aimed at documents or people; and pleas to an AI reader (pressure plus a request; EN, ES, FR, DE), also split across blocks or cells. Quoted or answered exchanges are description unless the plea targets the reader, its conversation, user, tools, instructions or role. Spotlighting, envelopes and sightings label provenance and risk; they cannot force safe behavior.

Hard-wrapped prose splits at sentence-ending lines/page markers with a 900-character cap; short instruction continuations still join. Optional PDF extraction scans text, not images or OCR.

Attribute inventory over 4,096 characters follows the article, scanned separately. Exceeding 32,768 value characters grades incomplete/high. Decoding caps are 128 attempts, 8,192 characters/run, 32,768 bytes and two layers; data URIs are excluded. Base32, letter-shift (also uncued), Morse, digit-substitution and upside-down text decode within 64 values and 16 KiB; joined views stop at 192 KiB, hidden-text joining at 256 KiB. A spent budget adds `scan_budget_exhausted` and a SCAN BUDGET REACHED line naming the check; the grade covers only what that check read. Variation-selector runs are decoded and flagged; look-alike letters fold, letter spacing rejoins and invisible separators read as spaces, for matching only; stray direction marks and U+2061–2064 are escaped. Checks cover 18 languages, mixed-script, tool-shaped, image and URL-template instructions. Code grades medium only if addressed or concealed.

Standard denies Claude WebFetch/WebSearch and disables Codex web_search: they bypass cleaning, as do other fetch/browser MCP servers unless the owner disables them. Chrome PostToolUse only labels supported outputs.

Default shell_fetch reroutes literal public fetches through `get`; unsafe/compound forms deny; local hosts keep existing guards. Fetching interpreters, package managers, ssh/scp, scripts and quoted or variable verbs are not rerouted ([limits](hook.md)). A reroute answers allow with the rewritten command: the client skips its approval prompt, and the owner's own Bash rules see the rewritten text. Where the shell is unknown (Codex on Windows) the fetch is denied instead.

Novel semantics, unsupported languages, image/OCR text, composition across headings, long distances or separate fetches, adversarially optimised strings, text past a spent budget (announced, not graded) and misleading claims can escape detection. Grades are heuristics. Misses: three-layer encodings, short look-alike/selector payloads, reported or Italian pleas, polite asks or persuasion with no instruction, moral framing, code-block tool output. Bare contact URLs do not prove exfiltration. [Sightings](sightings.md) hold live attack text; hook and deny rules stop agents, not same-user programs, hookless clients or Codex reads. Outbound checks separately protect supported routes.

## Secondary (optional): agents going rogue
Lockdown enables guard_lock with install paths, strict secret-file checks, browser fetch off and shell_fetch deny. SiftFetch does not contain a determined agent running as the user. Registration means **configured; verification pending**. Restart clients, re-trust the exact Codex hook in `/hooks`, then run doctor and owner live checks.

### What holds within the supported routes
Controls depend on valid policy and clients invoking trusted hooks.

| Control | What it does | Boundary |
|---|---|---|
| Hook denials | Reject visible unsafe tool calls and recognized management commands | Static call text; requires client enforcement |
| Deny rules | Block native policy-folder and dotenv reads, and Claude web tools | Client-specific rules; Codex has no equivalent Read rule here |
| Guard lock | Reject visible edits, redirects, deletion and rename of protected settings | Includes .codex/hooks.json and .claude.json; not OS immutability |
| Value checks | Match identifiers and credentials in supported outbound inputs | SiftFetch transport and supported hook routes only |
| Spotlighting | Mark outside prose provenance and suspicious instructions | Labels help interpretation; they cannot force model behavior |
| Domain blocklist | Deny validated destination patterns, including when value checks are off | Runtime-generated hosts outside observed routes may escape |
| Fail-closed policy | Refuse checked requests on malformed, conflicting or unknown security state | Does not force clients to honor a failed hook |

### What does not hold, and why
Programs an agent launches run as the user: `python x.py` can edit files unseen by the hook, patch site-packages or install a `.pth` file. Lockdown's package/environment lock adds only static paths.

TTY emulation cannot authenticate an owner. Configure and tighten never loosen policy. The [settings window](settings-ui.md) cannot tell who is at its page, so a weakening, removal or replaced entry needs Yes in a native confirmation its own process raises. Desktop-control agents can click Yes; same-user programs can skip it. Owner-run uninstall is the exception: typing `uninstall` permits owned restoration or conservative legacy removal. The hook denies `uninstall --apply`; neither guard nor prompt authenticates the owner. No `--yes` exists. Policy/data folders remain. Launch-time environment can move the policy folder, disable value checks or (SIFTFETCH_PYTHON) pick a project .mcp.json's interpreter; the hook cannot control its parent.

Codex skips untrusted hooks and fails open on callback errors, malformed responses and timeouts. Re-trust after every hook change. Code-mode exec JavaScript is not interpreted as shell code. Hosted tools and child processes may never traverse the local hook or transport.

Brave API fallback sends Brave the query and [key](configuration.md#search-api-key).
Backups may hold credentials: never print or restore them over later edits; uninstall offers to delete them (default keep). Same-user processes (hook, server) can read identifiers and the search key; write protection is not read secrecy. Same-user programs can rewrite the hook-guarded [suite manifest](configuration.md#security-suite-manifest): that blocks checked access, never loosens.

## Needs further research and testing

| Topic | Required investigation |
|---|---|
| Novel semantics and languages | Rules plateau on free phrasing; local classifier deferred (memory) |
| Cross-fetch payloads | Evaluate composition beyond per-response scanning |
| Markdown and links | Test renderer ambiguity and opaque destinations |
| False positives | Measure flags on security documentation |
| Cleaning effectiveness | [Benchmark](benchmark.md): detection, false positives, containment; model resistance unproven |
| Hardened mode | Code outside the profile; Administrators-owned %ProgramData% policy; managed client hooks; narrow UAC helper validating exact operations |
| UAC boundary | Elevation is dependable only with Always notify, a standard account, or Administrator Protection; default admin auto-elevation paths can undermine the intended consent boundary |
| Profile rename/recreate | ACL-only locking must protect parent rename/deletion and recreation; a protected child alone is insufficient |
| Elevated-agent detection | Detect privileged agent tokens and refuse unsafe management without treating markers as authentication |
| Sandbox and network egress | Separate principals and enforced network destinations beyond static command inspection |
| Client enforcement gaps | Fail-open behavior, trust changes, alternate events, hosted tools and code-mode execution |
| Smarter agents | Test indirect commands and writers |
| Identifier confidentiality | Separate reader principal; same-user services cannot hide readable values |

See [hook](hook.md), [configuration](configuration.md) and [troubleshooting](setup/troubleshooting.md).
