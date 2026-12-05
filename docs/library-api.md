---
topic: library-api
status: verified
last-updated: 2026-11-24
---

# Library API
Use labeled/enveloped output for model context. Never expose `fetch_url_raw` output directly. This library imports no MCP SDK; errors raise unless wrapped with `guarded`.

## Public functions
Import from `siftfetch.tools`. Existing positional parameters and return shapes remain supported. Calls are synchronous and blocking; async hosts should use worker threads. Policy cache access is locked; do not mutate process environment concurrently.

| Function signature | Result |
|---|---|
| `policy_status()` | Redacted policy status dictionary; never raises; also available as egress_policy.policy_status() |
| `capabilities()` | `{module, package_version, api_version, operations, deprecated}`; see Published calls below |
| `status()` | `{module, api_version, mode, ready, reasons, settings_source}`; never raises |
| `tighten(changes)` | Config delta dictionary; returns JSON-compatible `{ok, changed_files, message}`; no values echoed |
| `session_kind()` | attended only with explicit opt-in; otherwise unattended |
| `fetch_url_raw(url, browser="none", max_chars=30000, offset=0, mode="content", section=None, extract="auto", show_browser=False, session_kind="unattended")` | `(markdown, raw_body)`, unlabeled |
| `label(text, raw="", *, url="", tool="label", complete=True, spotlight=None)` | `(labeled_text, Scan)`; records sightings |
| `scan_record(scan)` | Grade metadata dictionary |
| `fetch_url_sync(url, browser="none", max_chars=30000, offset=0, mode="content", section=None, extract="auto", show_browser=False, session_kind="unattended", spotlight=None)` | Enveloped Markdown string |
| `search_web_sync(query, max_results=5)` | List of labeled result dictionaries with `engines` and, for an off-topic set, `notice`. `siftfetch.search.search_web` also takes `engines=` (ordered DDGS names, default `DEFAULT_ENGINES`) and `merge=True` to top up a short set ([search quality](api/results.md#search-quality)) |
| `fetch_and_save_sync(url, name, browser="none", overwrite=False, max_chars=0, session_kind="unattended")` | Save/existing/quarantine dictionary; refused (nothing saved) for binary bodies and PDFs without text |
| `guard_text_sync(text, source, *, kind="text", max_chars=30000, offset=0)` | Document-enveloped labeled string for text you already hold; `kind="html"` is also cleaned; bad options raise `ValueError` |
| `guard_document_sync(path, *, max_chars=30000, offset=0)` | Document-enveloped labeled string for a local file, or one `[DOCUMENT REFUSED: ...]` line |
| `download_sync(url, expect, max_bytes, staging_dir=None)` | Download/quarantine metadata; root override supported |
| `list_sessions_sync(kind=None)` | Browser login availability; never opens cookie stores |
| `get_substitute(kind=None)` | Approved fields dictionary; absent fields omitted |
| `network_failure(exc, operation, url="")` | One-line network_error string |
| `guarded(call, operation, url="")` | Call result or network-error string |

See [parameters](api/parameters.md) and [result shapes](api/results.md). `EgressDenied` carries `.decision`; a policy that cannot load raises it with reason `policy_unavailable` before any request. `guarded` preserves policy denials and non-timeout `DownloadRejected` errors. Save failures raise `SaveError`; invalid options may raise `ValueError`; fetch budgets raise `FetchBudgetExceeded`. A [request pace](request-pacing.md) still full after its short wait raises `siftfetch.pacing.PaceLimited` (in `tools.NETWORK_ERRORS`; `guarded` returns a `pace_limited` line). `search_web_sync` may add `pacing_note` to its first row, and `fetch_and_save_sync` and `download_sync` to their dictionaries. HTTP status errors remain HTTP exceptions.

The two guard calls make no network call. They grade the whole text, then show the part chosen by `max_chars` (0 = no limit) and `offset`; a part says `complete=false`. `guard_document_sync` refuses links and junctions, the policy folder, dotenv names, UNC paths, directories, missing files and files over 25 MiB without reading them, and names only the base name. Text over 2,000,000 characters is refused, never graded in part. Formats, envelope and limits: [untrusted documents](documents.md).

## Published calls
`API_VERSION` is `(1, 0)`; replies give it as `api_version: [1, 0]`. A caller checks `capabilities()` once and needs the same major and at least its minor. `operations` lists `capabilities` and `status`. Both replies are JSON-compatible and hold fixed words, booleans and versions only, never a policy value, path or error text.

`status()` reports `mode` `standalone`, or `blocked` when a product manifest lists SiftFetch or cannot be read; this version never reports `suite`. `settings_source` is `own-file` when standalone, else `none`. `reasons` come from `STATUS_REASONS`, in this order:

| Reason | Meaning | `ready` |
|---|---|---|
| `policy-unreadable` | A policy file is invalid, or status could not be worked out | false |
| `identifiers-missing` | No `identifiers.json` or `identifiers.toml` in the policy folder | false |
| `value-checks-off-by-config` | `enabled` is false in the config | true |
| `value-checks-off-by-environment` | `SIFTFETCH_ENABLED` is `0` | true |
| `suite-manifest-unreadable` | The product manifest cannot be read | false |
| `suite-settings-unsupported` | The manifest lists SiftFetch, or has a newer schema | false |

## Minimal host
`tighten({"guard_lock": true})` in JSON terms enables the lock; in Python use `True`. Allowed changes enable value checks/guard lock, retain or add lock paths/blocked domains, move secret_file_mode toward strict, turn browser_fetch.mode off, raise shell_fetch off < reroute < deny, raise spotlight off to paragraph or words, or set sightings on and cookies_attended_only true. Lists are complete replacement lists and must retain existing members. Nested dictionaries merge. All other changes, malformed baselines and mixed plans return ok=false with editor guidance. Aliases/substitutes never enter this API. No MCP tightening tool is registered. `policy_status()` retains its existing shape.

Install normally, or use `--no-deps` only when the host supplies the declared HTML/search/HTTP dependencies. MCP version conflicts need not affect library imports. Configure policy through [owner setup](setup/policy-files.md), never by copying protected values into application code.

```python
from siftfetch import tools
from siftfetch.egress_policy import EgressDenied

url = "https://example.com/"
try:
    page = tools.guarded(lambda: tools.fetch_url_sync(url), "Fetch", url)
except EgressDenied as exc:
    page = exc.decision.message()
```

## Existing helper exports

### Public HTML snapshots

Use the [Python snapshot API](snapshots.md) for repeat reads, images and navigation. Hosts can give each conversation a [private MCP client](host-flow.md). [Site registers](site-cases.md) support offline review of failed pulls and detection candidates.

### Offline benchmark
`siftfetch.benchmark.run(corpus_dir=None) -> dict` is a public offline measurement API. It uses checkout fixtures by default or a local corpus directory, reads no owner policy and writes no sightings. It returns patterns_version, corpus_hash, metrics and per-case results; malformed inputs raise ValueError, KeyError or TypeError, and unavailable files raise OSError. See [benchmark schema and metrics](benchmark.md).

The module also imports `fetch`, `bot_wall`, `list_available_sessions`, `clean_html`, `alternate_source_urls`, `site_api_urls`, `api_payload_to_markdown`, `json_to_markdown`, `present_markdown`, and dataclass `replace`. Existing imports remain available; prefer defining modules for new integrations. Fetch returns an HTTP response, cleaning helpers strings, URL helpers lists, and bot_wall a boolean. Helpers do not replace labeling and enveloping.

See [policy API](api/policy.md) for matching/scan primitives. Disabling egress skips value checks only; cleaning, labels, spotlight, file protections, destination checks and independent sightings continue.

## Human verification during a search

Call `siftfetch.tools.human_edge_search_sync(query)` for a visible DuckDuckGo HTML search.
It requires enabled browser reads and the Microsoft Edge channel. A detected challenge keeps
the same temporary Edge context open for up to five minutes while the operator verifies.
Only the provider's challenge images and a user-activated navigation POST to its challenge
endpoint receive special handling. Requests still pass the outbound checks. On completion
the call checks the original query and returns the scanned search-page envelope. Closing
the window or timing out during the handoff raises `HumanVerificationIncomplete`. Ordinary
page reads retain their existing behavior. No profile is saved across searches.
