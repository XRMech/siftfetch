---
topic: mcp-tools
status: verified
last-updated: 2026-11-26
---

# MCP tools
Run `python -I -m siftfetch.server` over stdio. MCP delegates to the same library policy. Hosted tools outside this server do not inherit protection. Defaults are unattended.

A Python host that owns conversation dispatch can use a [private MCP flow](host-flow.md) to reuse one capture across calls.

| Tool | Parameters (defaults) | Returns |
|---|---|---|
| fetch_url | url; browser=none, max_chars=30000, offset=0, mode=content, section=None, extract=auto, show_browser=false, spotlight=None | Enveloped Markdown |
| fetch_page_views | url, views (default `["auto"]`), include_sizes=false | Selected views of one public capture, with optional UTF-8 byte counts |
| fetch_page_images | url, operation=inventory, image_number=None, expected_inventory=None | List static images or return local OCR or a description of one selected image. [Image selection and backends](mcp-images.md) |
| navigate_page | url, mode, selections=None, expected_next_url=None | Inspect panels, use the bounded offline viewport or follow a reviewed next-page link. [Navigation options](mcp-navigation.md) |
| search_web | query; max_results=5; allow_paid_fallback=false | Labeled title/URL/snippet records naming their `engines`; an off-topic set adds `notice` ([search quality](api/results.md#search-quality)) |
| fetch_and_save | url, name; browser=none, overwrite=false | Save/existing/quarantine record; refused for binary bodies and PDFs without text |
| download_to_staging | url, expect; max_bytes=50000000 | Download/quarantine metadata |
| list_sessions | none | Browser login availability, no cookie-store read |
| policy_status | none | Read-only redacted status dictionary; never raises |
| get_substitute | kind=None | Approved identity fields; missing fields omitted |
| scan_text | text, source | Text you already hold, escaped, flagged and graded in an untrusted-document envelope |
| scan_document | path; max_chars=30000, offset=0 | A local file's text, hidden parts and metadata, labeled the same way; or one refusal line |

See [parameters](api/parameters.md) and [results](api/results.md) for fields, envelope, risk grades and markers. Async tools move blocking work to worker threads. A fetch_url read that returns part of a page keeps complete=true and adds a GRADE COVERS THIS PART ONLY line: risk grades the returned part only.

Cleaned HTML marks alt/title, accessibility labels, placeholders, data attributes, metadata, SVG titles/descriptions and JSON script text with `[ATTRIBUTE element.name] value [END ATTRIBUTE]`. The inventory precedes body prose through 4,096 rendered characters. Larger inventories follow the article and receive a separate scan. More than 32,768 value characters yields an incomplete, high-risk grade. Values remain untrusted. Hidden titles stay inside hidden-region markers.

Hidden text is removed or marked in every `extract` mode. `full` and `raw` are cleaned text, not page source: each region hidden from readers is marked `[HIDDEN FROM READERS: <reason>] ... [END HIDDEN]`, interface hiding such as menus and dialogs included. Comments, `<template>`, `<noscript>` and hidden regions under three words are removed. `auto` and `readability` may also drop a hidden region with the rest of the boilerplate. The `HIDDEN TEXT` notice counts only the regions shown. The page source is the `source` view of `fetch_page_views`.

## Local documents and text
scan_text and scan_document return `tools.guard_text_sync` and `tools.guard_document_sync` results unchanged; SiftFetch makes no network request of its own. The grade covers the whole input; scan_text shows the first 30,000 characters. `risk=none` means no recognized signals, not verified safe. Paths inside the policy folder, dotenv files, symbolic links and junctions, UNC and device paths, directories, and missing, oversized or unsupported files return one `[DOCUMENT REFUSED: <name>: <reason>]` line naming only the base name. Invalid max_chars or offset values become MCP tool errors. The hook leaves both tools to the server, which applies these refusals itself. Formats and limits: [untrusted documents](documents.md).

## Multiple reading views

Call `fetch_page_views` with up to five distinct choices from `auto`, `readability`, `full`, `raw` and `source`. Source includes decoded HTML as inert, labeled text. Each view uses a 30,000-character presentation limit. Size counts include its full untrusted-content envelope. For sizes alone, pass `views=[]` and `include_sizes=true`.

The result contains `status`, `captured_at` (UTC or null), and `views`, keyed by view name. Each entry carries `content`, `size_bytes` and `truncated`. Requesting `include_sizes` adds a `sizes` dictionary. For an eligible capture, `status=ok` and the size catalog covers every view. If the page is ineligible (`call_only`) or evicted during rendering (`capture_unavailable`), the tool returns the first available cleaned read and any completed views. Size-only requests keep `views` empty. A request for source alone falls back to `auto` in these cases.

The tool releases its flow before returning. [Research groups](edge-research.md) can reuse eligible public HTML for up to 60 seconds. The generic MCP input hook may ask or deny before transport checks the URL and redirects. See [snapshot rules](library-api.md#public-html-snapshots).

## Errors and safety
Network failures become a network_error string. A full [request pace](request-pacing.md), after a wait of a few seconds at most, becomes `<Tool> failed (pace_limited): ...` naming the limit and when to retry. Past half a limit, fetch_url adds a `PACE:` line after `source=` (outside the content); the first search_web row and the fetch_and_save, download_to_staging and fetch_page_views dictionaries add `pacing_note`. HTTP error statuses become an http_error string with the code and its standard name, such as `Fetch failed (http_error): HTTP 404 Not Found.`; the server's reason text is never shown. Policy denials, invalid options and non-timeout download rejections become MCP tool errors. get_substitute fails with policy_unavailable for unsafe substitutes; unknown kind raises ValueError. After a block, retrieve the named substitute rather than identifiers.

Disabling egress skips value checks, while fetch/clean/label/spotlight and independent sightings continue. Every envelope says `SiftFetch egress protection is disabled`. Domain blocks, private-address checks and file protections remain.

The policy checks the query before any engine sees it. Search uses enabled free engines by default. Only set `allow_paid_fallback=true` as a last resort. With a [search API key](configuration.md#search-api-key), Brave's API is tried after the enabled free engines yield no on-topic results. Its rows receive the same grading and labels. DDGS engines connect outside the pinned transport. A query can reach each of DuckDuckGo, Brave, Mojeek, Startpage and Yahoo, one after another, until one returns on-topic results; an engine that blocked (a bot-challenge page counts), rate-limited, timed out or errored is skipped for 10 or 2 minutes. Blocks and rate limits are shared with every SiftFetch process on the machine. When no engine returned rows and one was blocked, the tool returns `Search failed (network_error): rate limited by search provider.` followed by when to try again and that fetch_url still works, instead of an empty list. Search may return a blocked-domain URL as evidence. Following it through fetch_url checks its destination and every redirect.

## Redacted policy status
policy_status returns loaded/error, effective protection and disabling causes, selected formats and shadow warnings, identifier totals by kind/class and public_search count, and exception counts by operation (active/expired/invalid; unrecognized operations grouped as other). It includes safe config settings, collection counts, substitute kinds, download_dir set/unset, and valid contact_alias set/unset with config/env source; invalid aliases are omitted. `search_api` shows each keyed provider's key as set/unset, plus a `state` and `detail` (such as "search API key rejected") while it is being skipped; never the key. Environment entries show set/unset only, except SIFTFETCH_ENABLED may show 0/1. Data/download paths expose exists/writable booleans; absent directories use the nearest existing parent for writability. No labels, identities, origins, prefixes, aliases or path strings appear. Policy errors return loaded=false with file/field text; unexpected errors use a generic message. No files are created.
