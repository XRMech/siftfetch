"""Keyed web-search APIs, available as a last resort once the owner sets a key.

Each provider is one function ``(query, max_results, key) -> rows`` that returns
rows in the scraped engines' shape (``title``, ``href``, ``body``) or raises
``ProviderFailure`` with a fixed outcome word. Adding a provider means one
entry in ``egress_policy.SEARCH_API_PROVIDERS`` (where its key may go) and one
function here; ``search.py`` needs no change.

The request goes through ``fetcher.checked_response``: the egress policy checks
the URL (which holds the query) and every header, and connects only to the
address it checked. The key passes that check only because the policy grants
it to the provider's origin, path and header, over HTTPS. Redirects are
refused, so the key never follows one. Nothing here logs, stores or returns the
key, the query or response text; failures carry status codes and class names.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from urllib.parse import urlencode

import httpx

from siftfetch import egress_policy, fetcher
from siftfetch.egress_policy import EgressDenied

# Seconds for the whole call, connection to last byte. A keyed API answers fast;
# a slow one is treated as down when its time budget expires.
API_TIMEOUT = 10.0
# Brave refuses longer queries; sending one would only cost a failed call.
_BRAVE_MAX_CHARS = 600
_BRAVE_MAX_WORDS = 75
_USER_AGENT = "siftfetch"


class ProviderFailure(Exception):
    """A keyed provider gave no rows. ``outcome`` is a fixed word, never response text.

    ``retry_after`` is the provider's own hint in seconds, or None.
    """

    def __init__(self, outcome: str, status: int | None = None, error_class: str | None = None,
                 retry_after: float | None = None):
        super().__init__(outcome)
        self.outcome, self.status, self.error_class, self.retry_after = outcome, status, error_class, retry_after


def _ints(value: str | None) -> list[int]:
    out = []
    for part in (value or "").split(","):
        try:
            out.append(int(part.strip()))
        except ValueError:
            return []
    return out


def _brave_limit(headers: httpx.Headers) -> tuple[str, float | None]:
    """A 429's meaning from Brave's rate-limit headers: a spent monthly quota, or a burst limit.

    ``X-RateLimit-Remaining`` and ``X-RateLimit-Reset`` list one number per window,
    the per-second window first. A spent later window is the monthly quota.
    """
    remaining = _ints(headers.get("x-ratelimit-remaining"))
    reset = _ints(headers.get("x-ratelimit-reset"))
    spent = [i for i, left in enumerate(remaining) if left <= 0]
    waits = [reset[i] for i in spent if i < len(reset)]
    outcome = "quota_exhausted" if any(i > 0 for i in spent) else "rate_limited"
    retry = _ints(headers.get("retry-after"))
    if waits:
        return outcome, float(max(waits))
    return outcome, float(retry[0]) if retry else None


def _brave_key_rejected(status: int, body: bytes) -> bool:
    if status in (401, 403):
        return True
    if status != 422:
        return False
    # A 422 is also a parameter error; only a subscription-token code means the key.
    try:
        error = json.loads(body.decode("utf-8")).get("error") or {}
        code = str(error.get("code", "")).upper()
    except (ValueError, AttributeError, UnicodeDecodeError):
        return False
    return "TOKEN" in code or "SUBSCRIPTION" in code


def brave_search(query: str, max_results: int, key: str) -> list[dict]:
    """Brave Search API web results, in the scraped engines' row shape."""
    if len(query) > _BRAVE_MAX_CHARS or len(query.split()) > _BRAVE_MAX_WORDS:
        raise ProviderFailure("query_too_long")
    target = egress_policy.SEARCH_API_PROVIDERS["brave_api"]
    url = target["origin"] + target["path"] + "?" + urlencode({
        "q": query, "count": max(1, min(max_results, 20)), "result_filter": "web",
        "text_decorations": "false"})
    headers = {"Accept": "application/json", "User-Agent": _USER_AGENT, target["header"]: key}
    body, status, response_headers = _get(url, headers)
    if status == 200:
        try:
            data = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise ProviderFailure("error", status, "invalid_json") from None
        web = data.get("web") if isinstance(data, dict) else None
        results = web.get("results") if isinstance(web, dict) else None
        if not isinstance(results, list):
            return []
        return [{"title": item.get("title", ""), "href": item.get("url"), "body": item.get("description", "")}
                if isinstance(item, dict) else item for item in results]
    if _brave_key_rejected(status, body):
        raise ProviderFailure("key_rejected", status)
    if status == 402:
        raise ProviderFailure("quota_exhausted", status)
    if status == 429:
        outcome, wait = _brave_limit(response_headers)
        raise ProviderFailure(outcome, status, retry_after=wait)
    raise ProviderFailure("error", status, "http_status")


def _get(url: str, headers: dict[str, str]) -> tuple[bytes, int, httpx.Headers]:
    """One checked GET to the provider: (body, status, headers). Raises ProviderFailure."""
    first = []

    def no_redirect(hop: str) -> None:
        # The key header goes only to the URL built here; any redirect ends the call.
        if first and hop != first[0]:
            raise ProviderFailure("error", error_class="redirect")
        first.append(hop)

    deadline = time.monotonic() + API_TIMEOUT
    try:
        with fetcher.checked_response(url, stream=True, timeout=API_TIMEOUT, deadline=deadline,
                                      raise_status=False, request_headers=headers, public_only=True,
                                      validate_hop=no_redirect) as resp:
            if resp.is_redirect:
                raise ProviderFailure("error", resp.status_code, "redirect")
            body = fetcher._read_capped(resp, deadline)
            return body, resp.status_code, resp.headers
    except ProviderFailure:
        raise
    except EgressDenied as exc:
        raise ProviderFailure("refused", error_class=exc.decision.reason_code) from None
    except httpx.TimeoutException as exc:
        raise ProviderFailure("timeout", error_class=type(exc).__name__) from None
    except (httpx.HTTPError, fetcher.FetchBudgetExceeded, OSError) as exc:
        raise ProviderFailure("error", error_class=type(exc).__name__) from None


# Configured last-resort providers, in trial order.
PROVIDERS: dict[str, Callable[[str, int, str], list[dict]]] = {"brave_api": brave_search}
