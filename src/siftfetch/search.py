"""Search enabled DDGS engines. A configured search API is an opt-in last resort."""

import json
import logging
import math
import os
import re
import secrets
import threading
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from math import ceil
from pathlib import Path
from time import monotonic, sleep
from time import time as wall_time
from urllib.parse import urlsplit, urlunsplit

from ddgs import DDGS
from ddgs.engines import ENGINES
from ddgs.exceptions import DDGSException, RatelimitException, TimeoutException

from siftfetch import egress_policy, pacing, saving, search_providers
from siftfetch.domains import normalize_host
from siftfetch.egress_policy import EgressDenied
from siftfetch.injection_scan import safe_metadata

# Full-text web engines in tie-break order. DDGS's own "auto" mode starts with
# Wikipedia and Grokipedia, which return one fuzzy title match for the whole
# query, then races every engine at once. Yahoo stays last: from a blocked or
# rate-limited address it answers with results for the first query word only,
# so the relevance guard usually rejects it and it serves as a flagged last resort.
DEFAULT_ENGINES = ("duckduckgo", "brave", "mojeek", "startpage", "yahoo")
# An engine that failed is skipped for this long. Blocks and rate limits are also
# written to COOLDOWN_FILE in the data folder, so every SiftFetch process on this
# machine skips that engine: each agent session runs its own server process, and
# one more request from any of them keeps the engine's block on this address alive.
COOLDOWN_SECONDS = {"rate_limited": 600.0, "blocked": 600.0, "timeout": 120.0, "error": 120.0,
                    "key_rejected": 3600.0, "quota_exhausted": 3600.0}
COOLDOWN_FILE = "search-cooldowns.json"
_SHARED_OUTCOMES = ("blocked", "rate_limited", "key_rejected", "quota_exhausted")
# Outcomes that mean "searching sooner will not help"; a keyed provider's own hint shortens them.
_RETRY_LATER = ("rate_limited", "blocked", "cooling_down", "quota_exhausted")
# A rejected key stays skipped until the key file changes (its value-free stamp), then is retried.
_rejected_stamps: dict[str, str | None] = {}
# The file holds at most one small entry per engine; anything larger is not ours.
_COOLDOWN_FILE_MAX_BYTES = 16384
# os.replace fails on Windows while another process has the file open; retry briefly, then
# give up and keep the cool-down in this process only. A search never waits longer than this.
_REPLACE_TRIES = 3
_REPLACE_PAUSE = 0.02
ENGINE_TIMEOUT = 10
# Only this much of an engine's last answer is kept, in memory, to classify a zero-row answer.
_CHALLENGE_PREFIX_CHARS = 32768
# Zero rows plus one of these is a bot challenge, not "no results". Matched after every
# whole word of the query is removed, because a genuine results page echoes the query
# (in its title, search box and links): a search for "captcha" must not read as a block.
_CHALLENGE_TITLE = re.compile(
    r"captcha|human verification|(?:verify|confirm) (?:that )?you(?: are|'re) (?:a )?human|are you a (?:human|robot)"
    r"|robot check|unusual traffic|access denied|just a moment|attention required|security check")
_CHALLENGE_BODY = re.compile(
    r"g-recaptcha|recaptcha/api|hcaptcha|h-captcha|cf-turnstile|challenges\.cloudflare\.com"
    r"|/cdn-cgi/challenge-platform|(?:verify|confirm) (?:that )?you(?: are|'re) (?:a )?human|are you a robot"
    r"|not a robot"
    r"|unusual traffic|automated (?:queries|requests|traffic)")
# A script-only challenge (Startpage's robot check) has no title and no form. Every genuine
# results or no-results page carries the search form, so only such a bare page is read for these.
_BARE_CHALLENGE = re.compile(r"challenge|robot|captcha")
_TITLE = re.compile(r"<title[^>]*>(.{0,300}?)</title", re.IGNORECASE | re.DOTALL)
BLOCKED_DETAIL = "search engines rate limited or blocked"
# A row is on-topic when its title and snippet contain this share of the
# query's content words; a set is on-topic when this share of its rows are.
ROW_WORD_SHARE = 0.35
SET_ROW_SHARE = 0.4
OFF_TOPIC_NOTICE = ("Results may be off-topic: no search engine returned results containing most of "
                    "the query's words. Rephrase the query or check each page before relying on it.")

_STOPWORDS = frozenset(
    "about after also and any are because been before being between both but can could did does doing "
    "during each for from had has have having her here hers him his how into its just more most not "
    "now off once only other our ours out over own same she should some such than that the their "
    "theirs them then there these they this those through too under until very was were what when "
    "where which while who whom why will with would you your yours".split())
_OPERATOR = re.compile(r"\S+:\S+")
# engine -> (wall-clock expiry, outcome). Wall clock, because COOLDOWN_FILE shares it between processes.
_cooling: dict[str, tuple[float, str]] = {}
_cooling_lock = threading.Lock()
_log = logging.getLogger(__name__)
_file_warned = False


class SearchBlocked(RatelimitException):
    """No engine returned rows, and at least one blocked, rate-limited or was cooling down.

    ``retry_at`` is the soonest wall-clock time (seconds since the epoch) at which a
    cooling engine will be contacted again, or None when unknown.
    """

    def __init__(self, retry_at: float | None = None):
        super().__init__(BLOCKED_DETAIL)
        self.retry_at = retry_at


@dataclass
class Attempt:
    """One engine's part in one search; holds counts and fixed words only."""
    engine: str
    outcome: str
    status: int | None = None
    results: int = 0
    relevance: float | None = None
    elapsed_ms: int = 0
    error_class: str | None = None
    cause: BaseException | None = field(default=None, repr=False, compare=False)


class _EngineFailure(Exception):
    def __init__(self, outcome: str, status: int | None = None, error_class: str | None = None,
                 cause: BaseException | None = None, retry_after: float | None = None):
        super().__init__(outcome)
        self.outcome, self.status, self.error_class, self.cause = outcome, status, error_class, cause
        self.retry_after = retry_after


def search_web(query: str, max_results: int = 5, *, engines: tuple[str, ...] | None = None,
               merge: bool = False, allow_paid_fallback: bool = False,
               recorder: Callable[[str, list[Attempt], list[dict], int], object] | None = None) -> list[dict]:
    """Search the web after the egress policy approves the query.

    Available engines are tried one at a time until one returns on-topic results.
    Default searches rotate across the least-used preferred free engines. An engine cooling down
    after a block, rate limit, timeout or error is skipped. Blocks and rate
    limits (a bot-challenge page counts as a block) are shared with other
    processes through ``COOLDOWN_FILE`` in the data folder. The policy check
    runs before the first engine sees the query and again before each further
    engine. With ``merge``, a short on-topic set is topped up from the next
    engines, de-duplicated by URL. Each row names its ``engines``; an off-topic
    best set carries ``notice``.

    Args:
        query: Search query string.
        max_results: Maximum number of results to return (1-20).
        engines: Ordered DDGS text engine names and keyed provider names
            (``brave_api``); a keyed provider without a key is skipped.
        merge: Top up a short on-topic set from later engines.
        allow_paid_fallback: Append configured API providers to the default order only
            as a last resort. A short, on-topic free result set is sufficient.
        recorder: Called once with (query, attempts, results, elapsed_ms) after the
            engines ran and before results are returned or failure is raised; not
            called for a refused query. ``tools.search_web_sync`` passes
            ``search_failures.record``. An exception from it is logged, never raised.

    Returns:
        List of dicts with title, url, snippet, engines and optional quality_flags and notice.

    Raises:
        EgressDenied: The outbound policy denied the query.
        ValueError: An engine name is neither an enabled DDGS text engine nor a keyed provider.
        DDGSException: No engine returned rows and one blocked, rate-limited or was cooling down
            (``SearchBlocked``, a RatelimitException, inside it), or every engine failed.
        pacing.PaceLimited: No engine returned rows and at least one was skipped because the
            shared request pace (``pacing``) stayed full past its wait bound. Each engine
            contacted takes one search slot, after the policy check and before the engine runs.
    """
    max_results = max(1, min(max_results, 20))
    order = _engine_order(engines, allow_paid_fallback=allow_paid_fallback)
    _check(query)
    _load_shared_cooldowns()
    if engines is None:
        free = tuple(engine for engine in order if engine not in search_providers.PROVIDERS)
        order = pacing.search_order(free, rotate=True) + tuple(engine for engine in order if engine not in free)
    else:
        order = pacing.search_order(order, rotate=False)
    started = monotonic()
    attempts: list[Attempt] = []
    kept: dict[str, dict] = {}
    best: tuple[float, list[dict], str] | None = None
    paced: list[pacing.PaceLimited] = []
    contacted = 0
    for engine in order:
        if engines is None and kept and engine in search_providers.PROVIDERS:
            break
        if _cooling_down(engine):
            # A rejected key is a setup problem, not a block: it must not make an empty answer read as blocked.
            with _cooling_lock:
                rejected = _cooling.get(engine, (0, ""))[1] == "key_rejected"
            attempts.append(Attempt(engine, "key_rejected" if rejected else "cooling_down"))
            continue
        if contacted:
            _check(query)
        try:
            pacing.search_slot(engine, keyed=engine in search_providers.PROVIDERS)
        except pacing.PaceLimited as limited:
            # A full engine is skipped for the next one; a full overall pace stops the search.
            attempts.append(Attempt(engine, "pace_limited"))
            paced.append(limited)
            if limited.limit == "overall":
                break
            continue
        contacted += 1
        attempt, rows = _try_engine(query, max_results, engine)
        attempts.append(attempt)
        if attempt.outcome != "answered":
            if attempt.outcome == "off_topic" and (best is None or attempt.relevance > best[0]):
                best = (attempt.relevance, rows, engine)
            continue
        for row in rows:
            key = _url_key(row["url"])
            if key in kept:
                kept[key]["engines"].append(engine)
            elif len(kept) < max_results:
                kept[key] = {**row, "engines": [engine]}
        if not merge or len(kept) >= max_results:
            break
    results = list(kept.values())
    if not results and best is not None:
        results = [{**row, "engines": [best[2]], "notice": OFF_TOPIC_NOTICE} for row in best[1]]
    if recorder is not None:
        _record(recorder, query, attempts, results, round((monotonic() - started) * 1000))
    if results:
        _flag_mixed_titles(results)
        return results
    if paced:
        # Like a block, a pace limit outranks "empty": the skipped engines may have answered.
        raise min(paced, key=lambda limited: limited.retry_after)
    _raise_if_all_failed(attempts, _soonest_retry(order))
    return []


def relevance(query: str, rows: list[dict]) -> float:
    """Share of rows whose title and snippet hold enough of the query's content words (0.0-1.0)."""
    words = _content_words(query)
    if not words or not rows:
        return 1.0 if rows else 0.0
    need = max(1, ceil(ROW_WORD_SHARE * len(words)))
    stems = [w if len(w) <= 5 else w[:max(5, len(w) - 3)] for w in words]
    passing = 0
    for row in rows:
        text = f"{row.get('title', '')} {row.get('snippet', '')}".casefold()
        passing += sum(stem in text for stem in stems) >= need
    return round(passing / len(rows), 3)


def _content_words(query: str) -> list[str]:
    tokens = re.findall(r"[^\W_]+", _OPERATOR.sub(" ", query).casefold())
    return list(dict.fromkeys(t for t in tokens if 3 <= len(t) <= 24 and t not in _STOPWORDS))


def _record(recorder, query, attempts, results, elapsed_ms) -> None:
    # Recording is diagnostics: it must never change a result or raise into a search.
    try:
        recorder(query, attempts, results, elapsed_ms)
    except Exception as exc:
        _log.warning("Search failure recorder raised exception=%s", type(exc).__name__)


def _check(query: str) -> None:
    decision = egress_policy.check_search(query)
    if decision.action != "allow":
        raise EgressDenied(decision)


def _keyed() -> tuple[str, ...]:
    """Keyed providers with a key set, in trial order; none when the policy cannot be read."""
    try:
        return tuple(name for name in search_providers.PROVIDERS if egress_policy.search_api_key(name))
    except Exception:
        return ()


def _engine_order(engines: tuple[str, ...] | None, *, allow_paid_fallback: bool = False) -> tuple[str, ...]:
    if engines is None:
        order = DEFAULT_ENGINES + (_keyed() if allow_paid_fallback else ())
    else:
        order = tuple(dict.fromkeys(engines))
    disabled = {name.strip().lower() for name in os.getenv("SIFTFETCH_DISABLED_SEARCH_ENGINES", "").split(",")}
    if engines is None:
        order = tuple(name for name in order if name not in disabled)
        if not order:
            raise ValueError("All configured search engines are disabled")
    unavailable = [name for name in order if name in disabled or
                   (name not in ENGINES["text"] and name not in search_providers.PROVIDERS)]
    if not order or unavailable:
        raise ValueError("Unknown or disabled search engine: " + ", ".join(map(safe_metadata, unavailable)))
    return order


def _key_stamp() -> str | None:
    try:
        return egress_policy.search_api_stamp()
    except Exception:
        return None


def _cooling_down(engine: str) -> bool:
    replaced = engine in search_providers.PROVIDERS and _rejected_stamps.get(engine, "") != _key_stamp()
    with _cooling_lock:
        entry = _cooling.get(engine)
        if entry is not None and (wall_time() >= entry[0] or entry[1] == "key_rejected" and replaced):
            del _cooling[engine]
            entry = None
        return entry is not None


def _cool(engine: str, outcome: str, hint: float | None = None) -> None:
    seconds = COOLDOWN_SECONDS.get(outcome)
    if not seconds:
        return
    if isinstance(hint, (int, float)) and not isinstance(hint, bool) and math.isfinite(hint):
        # The provider's own wait, never shorter than a second nor longer than the outcome's cool-down.
        seconds = min(max(float(hint), 1.0), seconds)
    until = wall_time() + seconds
    stamp = _key_stamp() if outcome == "key_rejected" else None
    with _cooling_lock:
        _cooling[engine] = (until, outcome)
        if outcome == "key_rejected":
            _rejected_stamps[engine] = stamp
    if outcome in _SHARED_OUTCOMES:
        _save_shared_cooldown(engine, until, outcome, stamp)


def keyed_status() -> dict[str, str]:
    """Each keyed provider that is being skipped, and why: a fixed outcome word.

    Read by ``tools.policy_status`` and the settings window, so the owner sees a
    rejected key or a spent quota without the key or any request appearing.
    """
    _load_shared_cooldowns()
    status = {}
    for name in search_providers.PROVIDERS:
        if _cooling_down(name):
            with _cooling_lock:
                entry = _cooling.get(name)
            if entry is not None and entry[1] in ("key_rejected", "quota_exhausted", "rate_limited"):
                status[name] = entry[1]
    return status


def _soonest_retry(order: tuple[str, ...]) -> float | None:
    now = wall_time()
    with _cooling_lock:
        times = [entry[0] for name, entry in _cooling.items()
                 if name in order and entry[0] > now and entry[1] != "key_rejected"]
    return min(times) if times else None


def _cooldown_path() -> Path:
    # Same rule as the other data-folder records: a planted link would send the write elsewhere.
    base = saving.data_dir().absolute()
    for folder in (base, *base.parents):
        if saving.is_link(folder):
            raise OSError("unsafe data folder")
    path = base / COOLDOWN_FILE
    if saving.is_link(path):
        raise OSError("unsafe cool-down file")
    return path


def _read_shared(path: Path, now: float) -> dict[str, dict]:
    """Live, well-formed entries from the cool-down file; {} when it is missing or unusable."""
    try:
        with open(path, "rb") as fh:
            raw = fh.read(_COOLDOWN_FILE_MAX_BYTES + 1)
    except FileNotFoundError:
        return {}
    if len(raw) > _COOLDOWN_FILE_MAX_BYTES:
        return {}
    try:
        data = json.loads(raw.decode("utf-8"))
    except ValueError:
        return {}
    engines = data.get("engines") if isinstance(data, dict) else None
    if not isinstance(engines, dict):
        return {}
    live = {}
    for name, entry in engines.items():
        if (not isinstance(name, str) or name not in ENGINES["text"] and name not in search_providers.PROVIDERS
                or not isinstance(entry, dict)):
            continue
        until, outcome, stamp = entry.get("until"), entry.get("outcome"), entry.get("stamp")
        # An expiry past the outcome's cool-down was not written by this code; trusting it
        # could switch an engine off for good.
        if (outcome in _SHARED_OUTCOMES and isinstance(until, (int, float)) and not isinstance(until, bool)
                and math.isfinite(until) and now < until <= now + COOLDOWN_SECONDS[outcome]):
            live[name] = {"until": float(until), "outcome": outcome}
            if outcome == "key_rejected":
                live[name]["stamp"] = stamp if isinstance(stamp, str) and len(stamp) <= 64 else None
    return live


def _load_shared_cooldowns() -> None:
    """Merge cool-downs other processes wrote; any file problem leaves this process's table as is."""
    now = wall_time()
    try:
        shared = _read_shared(_cooldown_path(), now)
    except Exception as exc:
        _file_warning("read", exc)
        return
    with _cooling_lock:
        for name, entry in shared.items():
            current = _cooling.get(name)
            if current is None or current[0] < entry["until"]:
                _cooling[name] = (entry["until"], entry["outcome"])
                if entry["outcome"] == "key_rejected":
                    _rejected_stamps[name] = entry["stamp"]


def _save_shared_cooldown(engine: str, until: float, outcome: str, stamp: str | None = None) -> None:
    """Best effort: an unwritable, locked or unsafe file keeps the cool-down in this process only."""
    temporary = None
    try:
        path = _cooldown_path()
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        entries = _read_shared(path, wall_time())
        entries[engine] = {"until": round(until, 3), "outcome": outcome,
                           **({"stamp": stamp} if outcome == "key_rejected" else {})}
        payload = json.dumps({"version": 1, "engines": entries}, sort_keys=True).encode("utf-8")
        temporary = path.with_name(f".{COOLDOWN_FILE}.{secrets.token_hex(6)}.tmp")
        fd = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0)
                     | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
        for attempt in range(_REPLACE_TRIES):
            try:
                os.replace(temporary, path)
                temporary = None
                break
            except PermissionError:
                if attempt == _REPLACE_TRIES - 1:
                    raise
                sleep(_REPLACE_PAUSE)
    except Exception as exc:
        _file_warning("write", exc)
    finally:
        if temporary is not None:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass


def _file_warning(action: str, exc: Exception) -> None:
    global _file_warned
    if not _file_warned:
        _file_warned = True
        _log.warning("Could not %s shared search cool-downs exception=%s (further warnings suppressed)",
                     action, type(exc).__name__)


def _try_engine(query: str, max_results: int, engine: str) -> tuple[Attempt, list[dict]]:
    started = monotonic()
    try:
        if engine in search_providers.PROVIDERS:
            raw = _keyed_results(query, max_results, engine)
        else:
            raw = _provider_results(query, max_results, engine)
    except _EngineFailure as failure:
        _cool(engine, failure.outcome, failure.retry_after)
        attempt = Attempt(engine, failure.outcome, failure.status, error_class=failure.error_class,
                          elapsed_ms=round((monotonic() - started) * 1000), cause=failure.cause)
        if failure.outcome == "key_rejected":
            _log.warning("search API key rejected provider=%s status=%s; replace the key in %s",
                         engine, failure.status, egress_policy.SEARCH_API_FILE)
        _log.warning("Search engine failed engine=%s reason=%s status=%s exception=%s elapsed_ms=%d",
                     engine, failure.outcome, failure.status, failure.error_class, attempt.elapsed_ms)
        return attempt, []
    rows = _usable_rows(raw, max_results)
    elapsed = round((monotonic() - started) * 1000)
    if not rows:
        return Attempt(engine, "empty", 200, elapsed_ms=elapsed), []
    score = relevance(query, rows)
    outcome = "answered" if score >= SET_ROW_SHARE else "off_topic"
    return Attempt(engine, outcome, 200, len(rows), score, elapsed), rows


def _usable_rows(raw: list, max_results: int) -> list[dict]:
    results = []
    discarded = Counter()
    for item in raw:
        reason = _discard_reason(item)
        if reason:
            discarded[reason] += 1
            continue
        results.append({"title": item.get("title", ""), "url": item["href"], "snippet": item.get("body", "")})
        if len(results) == max_results:
            break
    for reason, count in discarded.items():
        _log.info("Search rows discarded reason=%s count=%d", reason, count)
    return results


def _url_key(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme.lower(), (parts.hostname or "").lower(), parts.path.rstrip("/"),
                       parts.query, ""))


def _raise_if_all_failed(attempts: list[Attempt], retry_at: float | None = None) -> None:
    """Called only when no engine gave usable rows.

    A block anywhere outranks "empty": a zero-row answer from the engines that still
    answer (often only Yahoo) is no evidence the query has no results.
    """
    outcomes = {a.outcome for a in attempts}
    if not outcomes or outcomes & {"off_topic", "answered"}:
        return
    if outcomes & set(_RETRY_LATER):
        raise DDGSException(SearchBlocked(retry_at))
    if "empty" in outcomes:
        return
    if outcomes == {"timeout"}:
        raise TimeoutException("search timed out")
    last = next((a for a in reversed(attempts) if a.cause is not None), None)
    raise DDGSException("search engines failed") from (last.cause if last else None)


def _discard_reason(item: object) -> str | None:
    if not isinstance(item, dict) or not all(isinstance(item.get(k, ""), str) for k in ("title", "body")):
        return "malformed_row"
    url = item.get("href")
    if not isinstance(url, str) or not url or safe_metadata(url) != url:
        return "invalid_url"
    if any(c.isspace() or not c.isprintable() or c in '\\<>"' for c in url):
        return "invalid_url"
    try:
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname or parts.username is not None or parts.port == 0:
            return "invalid_url"
        host = normalize_host(parts.hostname)
    except ValueError:
        return "invalid_url"
    if (host == "bing.com" or host.endswith(".bing.com")) and parts.path.rstrip("/").lower() == "/aclick":
        return "ad_redirect"
    return None


def _flag_mixed_titles(results: list[dict]) -> None:
    titles = [" ".join(row["title"].casefold().split()) for row in results]
    for row, title in zip(results, titles):
        # Require two distinct, non-overlapping peer titles. Shared hotel
        # names, duplicate rows and nested shorter titles alone are ambiguous.
        matches = {
            peer for other, peer in zip(results, titles)
            if other["url"] != row["url"] and len(peer) >= 12 and peer != title and peer in title
        }
        if any(title.find(a) + len(a) <= title.rfind(b) for a in matches for b in matches if a != b):
            row["quality_flags"] = ["mixed_listing"]


def _keyed_results(query: str, max_results: int, engine: str) -> list[dict]:
    """Run one keyed provider with the owner's key. Raises _EngineFailure with a fixed outcome word.

    The key is read here, at call time, and handed only to the provider function;
    no failure, log line or record carries it or the provider's response text.
    """
    try:
        key = egress_policy.search_api_key(engine)
    except Exception as exc:
        raise _EngineFailure("error", error_class=type(exc).__name__) from None
    if not key:
        raise _EngineFailure("not_configured")
    try:
        # Counted as a search by search_web; its API request is not counted again as a fetch.
        with pacing.counted():
            return search_providers.PROVIDERS[engine](query, max_results, key)
    except search_providers.ProviderFailure as failure:
        raise _EngineFailure(failure.outcome, failure.status, failure.error_class,
                             retry_after=failure.retry_after) from None
    except Exception as exc:
        raise _EngineFailure("error", error_class=type(exc).__name__) from None


def _provider_results(query: str, max_results: int, engine: str) -> list[dict]:
    """Run one DDGS engine. Raises _EngineFailure with a fixed outcome word.

    DDGS turns a non-200 answer into an empty result, which hides blocks and
    rate limits, so the engine's last HTTP status is read from its client.
    Engines also answer 200 with a bot-challenge page, which parses to zero
    rows; a bounded prefix of the last answer is kept in memory to tell that
    apart from a genuine no-results page. It is never logged or stored.
    The engine comes from DDGS itself so its proxy and TLS settings apply.
    DDGS is built without ``api_url``, which keeps its peer-to-peer result
    cache (``ddgs.dht``) off: with it on, queries would also reach other peers.
    """
    instance = DDGS(timeout=ENGINE_TIMEOUT)._get_engines("text", engine)[0]
    statuses = []
    last_page = [""]
    request = instance.http_client.request

    def traced(*args, **kwargs):
        response = request(*args, **kwargs)
        statuses.append(response.status_code)
        try:
            text = response.text
        except Exception:
            text = ""
        last_page[0] = text[:_CHALLENGE_PREFIX_CHARS] if isinstance(text, str) else ""
        return response

    instance.http_client.request = traced
    try:
        rows = instance.search(query)
    except TimeoutException as exc:
        raise _EngineFailure("timeout", error_class=type(exc).__name__, cause=exc) from None
    except RatelimitException as exc:
        raise _EngineFailure("rate_limited", error_class=type(exc).__name__, cause=exc) from None
    except Exception as exc:
        # Raw messages from DDGS can contain the entire request URL, so only the class is kept.
        raise _EngineFailure("error", statuses[-1] if statuses else None, type(exc).__name__, exc) from None
    status = statuses[-1] if statuses else None
    if not rows and status == 429:
        raise _EngineFailure("rate_limited", status)
    if not rows and _is_challenge_page(last_page[0], query):
        raise _EngineFailure("blocked", status, "challenge_page")
    if not rows and status not in (None, 200):
        raise _EngineFailure("blocked", status)
    return [dict(vars(row)) for row in rows or []]


def _is_challenge_page(page: str, query: str) -> bool:
    """True when a zero-row answer is a bot challenge rather than a no-results page.

    ``page`` is the start of the engine's HTML. Every whole word of ``query`` is
    removed first, so a page that only echoes the query never matches.
    """
    if not page:
        return False
    text = page[:_CHALLENGE_PREFIX_CHARS].casefold()
    words = sorted(set(re.findall(r"[^\W_]+", query.casefold())), key=len, reverse=True)
    if words:
        text = re.sub(r"(?<![^\W_])(?:" + "|".join(map(re.escape, words)) + r")(?![^\W_])", " ", text)
    text = re.sub(r"\s+", " ", text)
    title = _TITLE.search(text)
    if title and _CHALLENGE_TITLE.search(title.group(1)) or _CHALLENGE_BODY.search(text):
        return True
    return "<title" not in text and "<form" not in text and bool(_BARE_CHALLENGE.search(text))
