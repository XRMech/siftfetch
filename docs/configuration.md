---
topic: configuration
status: verified
last-updated: 2026-11-24
---

# Configuration
Only the owner loosens policy or enters identities. The CLI/library can apply validated tightening changes. Malformed JSON/TOML, unknown security keys, conflicting security declarations or unsafe substitutes fail closed with policy_unavailable, even when enabled=false. Identifiers remain required.

## Config keys
Use config.json or config.toml. TOML wins for non-security settings after both files parse/validate. Differing security declarations are rejected conservatively, even if one seems stricter. Prefer one format; doctor warns about shadowed JSON.

| Key | Default | Meaning |
|---|---|---|
| enabled | true | Egress value checks; environment can disable |
| blocked_domains | [] | Hosts or leading *. patterns; PSL-aware suffix match; public-suffix-only patterns refused |
| contact_alias | unset | Compatibility alias for substitute.email |
| substitute | {} | Approved identity fields, never protected values |
| substitute.name | unset | Approved name |
| substitute.email | unset | Contact email; must agree with contact_alias if both set |
| substitute.phone | unset | Approved phone |
| substitute.postal_address | unset | Approved postal address |
| substitute.organization | unset | Approved organization |
| secret_file_mode | strict | strict/standard/off shell dotenv protection |
| shell_fetch | reroute | reroute/deny/off; recognized public shell fetches rewrite, deny, or retain old checks; independent of enabled; shown by policy_status/doctor |
| cookie_origins | [] | Exact origins allowed owner logins |
| cookies_attended_only | true | Require attended login use |
| local_endpoints | [] | Explicit local origins |
| local_endpoints.scheme | required | http/https |
| local_endpoints.host | required | Nonempty host |
| local_endpoints.port | required | Integer 1-65535 |
| local_endpoints.service, local_endpoints.allowed_ops | absent | Legacy metadata, not additional enforcement |
| mcp_local_tools | [] | Owner-trusted local MCP names/server wildcards |
| guard_lock | false | Boolean or table |
| guard_lock.enabled | true in table | Lock guard settings |
| guard_lock.paths | [] | Additional locked paths |
| browser_fetch | {} | Optional real-browser settings |
| browser_fetch.mode | off | off/on-wall/always-for-listed |
| browser_fetch.window | offscreen | offscreen/minimized/visible |
| browser_fetch.browser | msedge | msedge/chrome |
| browser_fetch.max_per_minute | 6 | Integer 1-60 |
| browser_fetch.sites | [] | Hosts for always-for-listed |
| download_dir | data folder | Download root; environment overrides |
| sightings | on | Independent on/off recording switch |
| failed_sites | off | Set to on to keep local site-only counts of terminal fetch failures and explicit missing-evidence reports, and the [search failure log](site-cases.md#review) of engine outcomes without query text |
| case_study_sites | off | Set to on to keep local site counts and [dated research excerpts](research-cases.md) from eligible detector matches or explicit reports; with failed_sites also on, the search failure log keeps query text that passes the excerpt privacy screen |
| sightings_max_bytes | 20971520 | Positive size of one day's [sightings](sightings.md) file; past it that day's rows are compact, with no text. Days older than 62 are dropped; 1 GiB in all is the emergency limit |
| spotlight | paragraph | paragraph/words/off |

With browser_fetch.mode on, a bot wall opens a window for you ([bot walls](request-pacing.md#bot-walls)). Invalid browser option values use conservative defaults. An unknown key in any policy file fails closed, and the error and doctor name it. Keys starting with `_` or `$` (comments, `$schema`) and `version` are ignored. Other malformed security fields reject policy. Domains normalize case, IDN/punycode and IP literals. A host covers its subdomains, including with *. prefix. Domain blocks remain active when value checks are disabled.

## Contact addresses for public APIs
Some research APIs ask for a contact address (an `email` or `mailto` parameter, a `mailto:` in the User-Agent, a From header). A request carrying the owner's protected address is refused before it connects; the refusal names where the value was (the `email` query parameter, for example), never the value, and points to the stand-in alias from `get_substitute(kind="email")`. With no alias set it says so: set `substitute.email` (or "Stand-in identity and contact alias" in the settings window) to an address you control, since some APIs reject reserved domains. Known contact-API hosts only change the wording; they allow nothing. An address echoed in a response is shown to the agent as `[PROTECTED VALUE]`. Pages that ask the reader for personal or contact details carry a PRIVACY line with the same rule.

## Search API key
Search is free-only by default. MCP's `allow_paid_fallback=true` permits Brave API after free engines miss. Set your Brave key (api-dashboard.search.brave.com) in the policy folder's `search-api.json` via Settings → Search API key:

```json
{"version": 1, "providers": {"brave_api": {"key": "your Brave Search API key"}}}
```

The key is a protected value allowed only in the `X-Subscription-Token` header to `https://api.search.brave.com/res/v1/web/search`; anywhere else (host, header, parameter, body, query, shell command) it is refused, and owner grants cannot widen that. `policy_status` shows `config.search_api.brave_api.key` as `set`/`unset`, plus `state` (`key_rejected`, `quota_exhausted`, `rate_limited`) and a `detail` such as "search API key rejected". A rejected key is skipped until the file changes; a malformed file fails closed. No environment variable holds the key: agent shells can read the environment.

## JSON and TOML examples
Only synthetic identities appear here. Missing substitute fields are omitted by get_substitute. No real alias ships. Load-time matching rejects protected values and recognized credentials in any substitute, including environment aliases. Doctor prints sanity/counts without values.

```json
{"enabled": true, "blocked_domains": ["blocked.example"],
 "substitute": {"name": "Alex Example", "email": "alias@example.invalid"}}
```

```toml
enabled = true
blocked_domains = ["blocked.example"]
[substitute]
name = "Alex Example"
email = "alias@example.invalid"
```

Reserved email domains are excluded from automatic contact headers. See [environment](environment.md) for precedence and [policy files](setup/policy-files.md) for identifier/grant schemas. Invalid recognized grants are ignored with a count warning; unknown grant keys fail closed.

## Managed tightening
See [CLI presets](cli.md); Lockdown sets shell_fetch to deny. `tighten` raises only: shell_fetch off < reroute < deny, spotlight off to paragraph or words, sightings to on, cookies_attended_only to true; any lowering, unknown value or wrong type refuses. The [settings window](settings-ui.md) writes only through these rules. It compares validated effective state, including both formats and environment switches. It refuses mixed or unknown transitions. Atomic config replacements retain other keys, format and TOML comments, with backups; unsupported TOML forms require an editor. Matching JSON/TOML files are updated together; a partial I/O failure can require owner repair. Identifiers/exceptions are create-only through init and otherwise editor-only.

`install-manifest.json` is a separately validated versioned receipt in the policy folder. It stores client edit hashes, prior managed scalars, ownership and pending/completed intent, never policy values or whole client documents. Policy loaders and policy_fingerprint ignore it. Interrupted intent is reported, never replayed. Backups may contain client tokens.

## Security-suite manifest
`~/.agent-security-suite/manifest.json` (`%USERPROFILE%\.agent-security-suite\manifest.json` on Windows; no environment variable moves it) says whether a security suite manages SiftFetch's settings. Absent, SiftFetch reads its own policy folder. A manifest that lists SiftFetch, is newer than this version understands, or is malformed (unreadable, over 1 MiB, a link, duplicate keys, wrong types) makes SiftFetch refuse checked web access with policy_unavailable and the settings window read-only; it never falls back to looser settings. The hook gives the manifest's folder the policy folder's protection: shell commands that name it (reads included), redirects into it, deletes, renames, links and edit-tool or patch writes are denied with policy_protected, and guard lock adds the folder to its locked paths. A program running as you can still create, change or delete the file, so it can block checked web access; it cannot loosen any setting through it.
