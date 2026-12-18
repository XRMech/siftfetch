---
topic: edge-research
status: verified
last-updated: 2026-12-18
---

# Edge and collaborative research

## Attended document checks

Library readers can opt in with `browser_fetch.read_page(url, edge_document=True, owner_check_seconds=30)`. The default is zero. When an interactive verification control gates the document, SiftFetch reveals the temporary Edge window. Complete the check in that window or close it to skip. The caller must allow time for navigation and the wait. No browser profile or credentials are transferred to subsequent jobs.

Only the exact URL with status 200 can return content. One same-URL reload is permitted during the owner's check. A 403 or 503 HTML response can present a control but cannot supply the returned article. A refusal with Retry-After or an HTTP 429 never opens a verification wait. Existing network policy applies throughout. This synchronous path is separate from the shared research dashboard.

## Collaborative public research

The visible Checks screen refreshes every ten seconds unless a research action has focus. Waiting checks appear first. Refresh manually to see the result after using a control.

Sharing is off by default. Give only trusted SiftFetch processes for the same owner, policy and research group the same random `SIFTFETCH_RESEARCH_KEY` and data folder. Each key is 32 random bytes written as 64 hexadecimal digits. Missing or malformed keys disable collaboration. Keep the key out of prompts and source control. In PowerShell, generate it once in the parent environment before launching the participating processes.

```powershell
$env:SIFTFETCH_RESEARCH_KEY = python -c "import secrets; print(secrets.token_hex(32))"
```

Start the MCP servers and `siftfetch settings` with that environment. A client that filters environment variables must pass the key to its server explicitly. In **Checks → Research activity**, select **Refresh activity**. The eight-character code identifies a process, which may serve multiple agents. The dashboard shows recent site outcomes and current verification windows. **Show Edge tab** selects the waiting tab. Solve the check yourself in Edge or choose **Skip this site for 15 minutes**. When ready, the original process can read that URL again. Its next fetch result also announces waiting cleared pages. Other processes never receive browser content or credentials.

Anonymous direct page reads coordinate by site. Another caller waits up to five seconds, then receives advice to continue elsewhere. HTTP 429 and 503 with Retry-After pause reads for the indicated interval (60 seconds by default for 429). A 401 requests attended sign-in. These controls apply to the initial anonymous page fetch, not manual browser sessions, downloads or search engines.

Repeated exact URLs can reuse direct [public HTML](snapshots.md) up to 1 MiB for at most 60 seconds, shortened by max-age, s-maxage and Age. Cookies, redirects, query strings, browser reads, private responses and signed-in pages are excluded. Results are cleaned and graded again. No flow handle crosses calls. The data folder holds a bounded 8 MiB authenticated **unencrypted** research file per key, including eligible public HTML, hashed URL keys, masked site identifiers, process codes, timing and status. Expired entries are removed on the next group operation. Use a private folder. Losing the key prevents reuse but does not erase the file.

## Discover official sources

Pass `mode="sources"` to `fetch_url` with a canonical public HTTPS URL. This checks policy and lists candidate links locally, without sending the identifier to a provider. Use the DOI resolver for Crossref, OpenAlex and Semantic Scholar candidates, a PubMed article for Europe PMC and XML, or a modern arXiv abstract for PDF and HTML. GitHub repositories, Data.gov datasets and existing site API adapters are also supported. Review one candidate and fetch it separately. The service may require credentials. A metadata result does not establish access to full text.

## Stay signed in for attended Edge research

On Windows, enable browser reads, select Microsoft Edge, and add the publisher's exact HTTPS origin to `cookie_origins` in your [configuration](configuration.md). Merge these settings into your existing config, keeping any other login origins you use.

```json
{
  "browser_fetch": {"mode": "on-wall", "browser": "msedge"},
  "cookie_origins": ["https://publisher.example"]
}
```

Replace the example origin with the one that serves the signed-in paper. For the first sign-in, close any open research window and run this in PowerShell. Edge creates a dedicated profile. Sign in through your library or publisher, open the paper, then close that Edge window.

```powershell
$policy = if ($env:SIFTFETCH_HOME) { $env:SIFTFETCH_HOME } else { "$env:USERPROFILE\.siftfetch" }
& "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe" "--user-data-dir=$policy\edge-research"
```

For an interactive [MCP registration](setup/mcp-server.md), set `SIFTFETCH_ATTENDED=1` and restart the server. `AGENT_HEADLESS=1` forces unattended operation. In an attended session, `list_sessions` shows `edge-research` and the configured HTTPS origins. Call `fetch_url` with `browser="edge-research"` and the paper URL. The equivalent library call is `fetch_url_sync(url, browser="edge-research", session_kind="attended")`.

Each read opens the dedicated profile in visible Edge. Edge keeps the publisher session until it expires. Only requests to the selected HTTPS origin can connect during the read. A publisher that loads its reader or verification widget from another origin may show an incomplete page. Use the manual window for federated sign-in or a cross-site verification step. Close it before starting another research read.
