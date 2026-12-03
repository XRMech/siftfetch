---
topic: request-pacing
status: verified
last-updated: 2026-12-03
---

# Request pacing
Every SiftFetch process on the machine (each agent session's MCP server, the library, `siftfetch get`, rerouted shell fetches, real-browser reads) shares one pace, so twenty agent sessions cannot send twenty times the requests. The counts live over a sliding minute in `request-pace.json` in the [data folder](setup/data-folder.md).

| Limit (`pacing.` key in [config](configuration.md#config-keys)) | Default | Counts |
|---|---|---|
| search_per_minute | 6 | Searches a minute on one search engine or keyed search API |
| site_per_minute | 12 | Requests a minute to one site (registrable domain) |
| overall_per_minute | 60 | Outbound requests a minute in all |
| keyed_search_per_day | 30 | Keyed search API calls per UTC day; 30 a day stays under a 1,000-a-month allowance |
| max_wait_seconds | 5 | Longest wait for a free slot in one tool call |

## What counts
- A fetch takes a slot for its site and one overall, after the privacy policy passed it and before it is sent. A redirect to a new site is counted for that site but never held.
- Each search engine tried takes a search slot and one overall; a keyed API call is counted once, as a search.
- A real-browser read is one request; the page's own sub-requests are not counted.
- Loopback and `local_endpoints` are never counted.

## When a limit is full
By default, search starts with the least-used available preferred free engine in the shared minute window. Ties use the oldest last request and then the configured engine order. Yahoo remains a fallback. An explicit engine list keeps its order among available engines. If the listed engines are all paced, the one whose slot opens first gets the first chance within the wait budget. Keyed fallback still requires opt-in. Independent page fetches use their destination's site counter.

The call waits for the next free slot, up to `max_wait_seconds` for the whole tool call and never past a request's own deadline, then fails plainly, for example `Fetch failed (pace_limited): SiftFetch's request pace limit is reached: 12 requests to this site in the last minute (limit 12 a minute), counted across every agent session on this machine. Try again in about 20 seconds, with fewer requests.` followed by one line of advice: search first, read outlines and follow the best few leads. The library raises `siftfetch.pacing.PaceLimited`. A full engine is skipped for the next one; a full keyed day prevents an API request. Results past half a limit carry a `PACE:` line or `pacing_note` ([MCP tools](mcp-tools.md#errors-and-safety)).

## Changing the limits
Raise or lower a limit under `pacing` in `config.json` in your editor. Zero, non-integers and out-of-range values fail closed, naming the field. `policy_status` shows `config.pacing` as numbers; no tool or tightening command changes it.

## The state file
It holds timestamps from the last minute per search engine, per site and overall, plus the day's keyed-search count. Sites are registrable domains only, and one holding a protected value is hashed; no URL, path, query or value is stored, and older entries are dropped on every write. Writes take an operating-system lock on `request-pace.lock` and replace the file atomically; links are refused. A missing, corrupt, locked or unwritable file never fails a request: the process counts on its own until the file works again.
