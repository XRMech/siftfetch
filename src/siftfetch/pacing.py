"""One request pace shared by every SiftFetch process on this machine.

Each agent session runs its own SiftFetch server, so a limit kept in one process
would let twenty sessions send twenty times the pace. The counts live in
``STATE_FILE`` in the data folder instead, beside the search cool-down file.

Three sliding one-minute limits, set by the owner in ``config.json`` → ``pacing``
(``egress_policy.pacing_settings``):

- searches on one search engine or keyed provider (``search_per_minute``; each
  engine is a site of its own, so this follows ``site_per_minute`` unless set);
- requests to one site, counted by registrable domain (``site_per_minute``), the
  politeness control;
- every outbound request together (``overall_per_minute``), a safety ceiling only;

plus per-UTC-day and per-UTC-month counts for keyed search providers
(``keyed_search_per_day``, ``keyed_search_per_month``), which match the provider's
API allowance.

When a limit is full the caller waits for the next free slot, up to
``max_wait_seconds`` in total per tool call (``operation``) and never past a
request's own deadline; after that ``PaceLimited`` is raised with a plain message.
Loopback and the owner's ``local_endpoints`` are not counted.

The file holds timestamps, counts, engine names and registrable domains, never a
URL, path, query or value. A domain holding one of the owner's exact protected
values is stored as a hash. Any problem with the file (missing, corrupt, locked,
unwritable, a link) falls back to a count kept in this process; it never raises
into a request.
"""

from __future__ import annotations

import contextlib
import contextvars
import hashlib
import ipaddress
import json
import logging
import math
import os
import re
import secrets
import threading
import time
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from siftfetch import egress_policy, saving
from siftfetch.domains import registrable_domain

STATE_FILE = "request-pace.json"
LOCK_FILE = "request-pace.lock"
WINDOW_SECONDS = 60.0
STEERING = ("Search first, read outlines, and follow the best few leads instead of fetching many pages "
            "at once.")
# One minute of the largest allowed overall limit; anything bigger was not written by this code.
_MAX_FILE_BYTES = 512 * 1024
_MAX_PER_KEY = 3000
# A lock held longer than this by another process means it is stuck; this call counts in-process instead.
_LOCK_WAIT = 0.25
_LOCK_STEP = 0.005
# os.replace fails on Windows while another process has the file open; retried briefly.
_REPLACE_TRIES = 3
_REPLACE_PAUSE = 0.02
# Seconds left before a request's own deadline that waiting may not use: the request still has to run.
_DEADLINE_MARGIN = 5.0
# A short sleep past the oldest entry's expiry, so the next look sees the slot free.
_WAKE_SLACK = 0.02
# Looks per acquisition; each look after a wait sleeps, so this only bounds a lost race against peers.
_MAX_LOOKS = 20
# Timestamps further ahead than this were not written by a clock on this machine.
_FUTURE_SLACK = 5.0
_KEY = re.compile(r"overall|engine:[a-z0-9_]{1,40}|site:(?:sha256:[0-9a-f]{16}|[a-z0-9.:-]{1,253})")
_DAY = re.compile(r"\d{4}-\d{2}-\d{2}")
_MONTH = re.compile(r"\d{4}-\d{2}")

_log = logging.getLogger(__name__)

# What each limit counts, as used in messages: (one, many).
_WHAT = {
    "search_engine": ("search on one search engine", "searches on one search engine"),
    "site": ("request to this site", "requests to this site"),
    "overall": ("web request", "web requests"),
    "keyed_daily": ("keyed search API call", "keyed search API calls"),
    "keyed_monthly": ("keyed search API call", "keyed search API calls"),
}
# The period words for limits that are not per minute: (in a sentence, "limit N ...").
_PERIOD = {"keyed_daily": ("today (UTC)", "a day"), "keyed_monthly": ("this month (UTC)", "a month")}


def _counted_words(kind: str, count: int) -> str:
    return f"{count} {_WHAT[kind][0 if count == 1 else 1]}"


class PaceLimited(RuntimeError):
    """A pace limit is full and the wait for a free slot would pass the bound.

    ``limit`` is ``search_engine``, ``site``, ``overall``, ``keyed_daily`` or ``keyed_monthly``;
    ``count`` the requests in the window; ``allowed`` the limit; ``retry_after``
    seconds until a slot frees (at least 1). The message holds those numbers and
    fixed words only.
    """

    def __init__(self, limit: str, count: int, allowed: int, retry_after: float):
        self.limit, self.count, self.allowed = limit, count, allowed
        self.wait = max(0.0, float(retry_after))
        self.retry_after = max(1.0, self.wait)
        super().__init__(self.message)

    @property
    def message(self) -> str:
        period, per = _PERIOD.get(self.limit, ("in the last minute", "a minute"))
        return (f"SiftFetch's request pace limit is reached: {_counted_words(self.limit, self.count)} {period} "
                f"(limit {self.allowed} {per}), counted across every agent session on this machine. "
                f"Try again in {_when(self.retry_after)}, with fewer requests. {STEERING}")


def _when(seconds: float) -> str:
    seconds = max(1, math.ceil(seconds))
    if seconds < 90:
        return f"about {seconds} seconds"
    minutes = math.ceil(seconds / 60)
    if minutes < 90:
        return f"about {minutes} minutes"
    return f"about {math.ceil(minutes / 60)} hours"


class _Operation:
    """One tool call: the wait it has used and the steering note it earned."""

    __slots__ = ("waited", "note", "share")

    def __init__(self) -> None:
        self.waited = 0.0
        self.note: str | None = None
        self.share = 0.0


_current: contextvars.ContextVar[_Operation | None] = contextvars.ContextVar("siftfetch_pace_operation",
                                                                           default=None)
_counted: contextvars.ContextVar[bool] = contextvars.ContextVar("siftfetch_pace_counted", default=False)


@contextlib.contextmanager
def operation() -> Iterator[_Operation]:
    """Scope one tool call: every request in it shares one wait bound, and ``.note``
    holds a one-line pacing note once the call came within half of a limit.
    Nested scopes reuse the outer one."""
    op = _current.get()
    if op is not None:
        yield op
        return
    op = _Operation()
    token = _current.set(op)
    try:
        yield op
    finally:
        _current.reset(token)


@contextlib.contextmanager
def counted() -> Iterator[None]:
    """Mark requests in this block as already counted by the caller (a keyed search
    provider's API call is counted as a search, not again as a site fetch)."""
    token = _counted.set(True)
    try:
        yield
    finally:
        _counted.reset(token)


def _exempt(url: str, address: str | None = None) -> bool:
    """Loopback and the owner's local endpoints are never paced."""
    try:
        host = (urlsplit(url).hostname or "").lower()
    except ValueError:
        return False
    candidates = [address] if address else [host]
    for candidate in candidates:
        if candidate in ("localhost",) or candidate.endswith(".localhost"):
            return True
        try:
            if ipaddress.ip_address(candidate.split("%", 1)[0]).is_loopback:
                return True
        except ValueError:
            pass
    return egress_policy.destination_allowed(url)


def site_key(url: str) -> str:
    """``site:<registrable domain>``; a domain holding an exact protected value is hashed."""
    try:
        domain = registrable_domain(urlsplit(url).hostname or "")
    except (ValueError, UnicodeError):
        return "site:invalid"
    _, found = egress_policy._mask_protected(domain)
    if found or not re.fullmatch(r"[a-z0-9.:-]{1,253}", domain):
        return "site:sha256:" + hashlib.sha256(domain.encode("utf-8")).hexdigest()[:16]
    return "site:" + domain


def _engine_key(engine: str) -> str:
    name = re.sub(r"[^a-z0-9_]", "_", engine.lower())[:40] or "unknown"
    return "engine:" + name


def _empty(now: float) -> dict:
    return {"events": {}, "day": _today(now), "keyed": {}, "month": _this_month(now), "keyed_month": {}}


def _today(now: float) -> str:
    return datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m-%d")


def _this_month(now: float) -> str:
    return datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m")


def _seconds_to_midnight(now: float) -> float:
    moment = datetime.fromtimestamp(now, timezone.utc)
    return 86400.0 - (moment.hour * 3600 + moment.minute * 60 + moment.second + moment.microsecond / 1e6)


def _seconds_to_next_month(now: float) -> float:
    moment = datetime.fromtimestamp(now, timezone.utc)
    year, month = (moment.year + 1, 1) if moment.month == 12 else (moment.year, moment.month + 1)
    return datetime(year, month, 1, tzinfo=timezone.utc).timestamp() - now


def _prune(state: dict, now: float) -> None:
    """Drop entries that left the window (and any from the future), and a past day's counts."""
    events = state["events"]
    for key in list(events):
        kept = sorted(t for t in events[key] if now - WINDOW_SECONDS < t <= now + _FUTURE_SLACK)
        if kept:
            events[key] = kept[-_MAX_PER_KEY:]
        else:
            del events[key]
    today = _today(now)
    if state.get("day") != today:
        state["day"], state["keyed"] = today, {}
    month = _this_month(now)
    if state.get("month") != month:
        state["month"], state["keyed_month"] = month, {}


def _keyed_counts(raw) -> dict:
    """Keyed-provider counts from the file, well-formed entries only."""
    return {name: count for name, count in raw.items()
            if isinstance(name, str) and re.fullmatch(r"[a-z0-9_]{1,40}", name)
            and type(count) is int and 0 <= count <= 10_000_000}


def _parse(raw: bytes, now: float) -> dict:
    """Well-formed live entries from the file's bytes; an empty state for anything unusable."""
    state = _empty(now)
    if len(raw) > _MAX_FILE_BYTES:
        return state
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return state
    if not isinstance(data, dict) or data.get("version") != 1:
        return state
    events = data.get("events")
    if isinstance(events, dict):
        for key, times in events.items():
            if not isinstance(key, str) or not _KEY.fullmatch(key) or not isinstance(times, list):
                continue
            good = [float(t) for t in times[-_MAX_PER_KEY:]
                    if isinstance(t, (int, float)) and not isinstance(t, bool) and math.isfinite(t)]
            if good:
                state["events"][key] = good
    day, keyed = data.get("day"), data.get("keyed")
    if isinstance(day, str) and _DAY.fullmatch(day) and isinstance(keyed, dict):
        state["day"], state["keyed"] = day, _keyed_counts(keyed)
    month, monthly = data.get("month"), data.get("keyed_month")
    if isinstance(month, str) and _MONTH.fullmatch(month) and isinstance(monthly, dict):
        state["month"], state["keyed_month"] = month, _keyed_counts(monthly)
    _prune(state, now)
    return state


def _serialize(state: dict) -> bytes:
    payload = {"version": 1,
               "events": {key: [round(t, 3) for t in times] for key, times in sorted(state["events"].items())},
               "day": state["day"], "keyed": dict(sorted(state["keyed"].items())),
               "month": state["month"], "keyed_month": dict(sorted(state["keyed_month"].items()))}
    return json.dumps(payload, separators=(",", ":")).encode("utf-8")


class _Look:
    """The result of one look at the counts: slots taken (``counts``), or ``refused``."""

    __slots__ = ("refused", "counts")

    def __init__(self, refused: PaceLimited | None = None, counts: list | None = None):
        self.refused, self.counts = refused, counts or []


def _keyed_limits(keyed: tuple[str, int, int]) -> tuple[tuple[str, str, int, object], ...]:
    """(kind, state field, cap, seconds-until-reset function) for each keyed period."""
    _, per_day, per_month = keyed
    return (("keyed_monthly", "keyed_month", per_month, _seconds_to_next_month),
            ("keyed_daily", "keyed", per_day, _seconds_to_midnight))


def _decide(state: dict, wanted: list[tuple[str, int, str]], keyed: tuple[str, int, int] | None,
            now: float, record_only: bool) -> _Look:
    """Take one slot under every wanted limit, or refuse naming the first full one.

    ``wanted`` holds (key, limit, kind); ``keyed`` is (provider, per day, per month).
    With ``record_only`` nothing is refused.
    """
    events = state["events"]
    if not record_only:
        for key, limit, kind in wanted:
            times = events.get(key, [])
            if len(times) >= limit:
                retry = times[len(times) - limit] + WINDOW_SECONDS - now
                return _Look(PaceLimited(kind, len(times), limit, retry))
        if keyed is not None:
            for kind, field, cap, until_reset in _keyed_limits(keyed):
                used = state[field].get(keyed[0], 0)
                if used >= cap:
                    return _Look(PaceLimited(kind, used, cap, until_reset(now)))
    counts = []
    for key, limit, kind in wanted:
        times = events.setdefault(key, [])
        times.append(now)
        del times[:-_MAX_PER_KEY]
        counts.append((kind, len(times), limit))
    if keyed is not None and not record_only:
        for kind, field, cap, _ in _keyed_limits(keyed):
            state[field][keyed[0]] = state[field].get(keyed[0], 0) + 1
            counts.append((kind, state[field][keyed[0]], cap))
    return _Look(counts=counts)


def _note(counts: list) -> tuple[float, str | None]:
    """The steering line for the fullest limit once it is at half or more."""
    best = max(counts, key=lambda c: c[1] / c[2], default=None)
    if best is None:
        return 0.0, None
    kind, count, limit = best
    share = count / limit
    if limit < 2 or count * 2 < limit:
        return share, None
    period = _PERIOD.get(kind, ("in the last minute",))[0]
    return share, (f"PACE: {count} of {limit} {_WHAT[kind][1]} {period}, across every agent session on "
                   f"this machine; past the limit SiftFetch waits, then refuses. {STEERING}")


class Pacer:
    """The shared limiter. ``clock`` is wall time (shared between processes);
    ``sleep`` and ``monotonic`` are injected so tests never really wait."""

    def __init__(self, *, clock=time.time, sleep=time.sleep, monotonic=time.monotonic,
                 settings=None, base_dir=None):
        self._clock, self._sleep, self._monotonic = clock, sleep, monotonic
        self._settings = settings or egress_policy.pacing_settings
        self._base_dir = base_dir or saving.data_dir
        self._lock = threading.Lock()
        # Per data folder: used only while the shared file cannot be used.
        self._fallback: dict[str, dict] = {}
        self._warned = False

    # --- public ------------------------------------------------------------

    def fetch(self, url: str, address: str | None = None, *, deadline: float | None = None) -> None:
        """Take a site and an overall slot for one fetch of ``url``, waiting up to the bound."""
        if _counted.get() or _exempt(url, address):
            return
        limits = self._limits()
        self._acquire([(site_key(url), limits["site_per_minute"], "site"),
                       ("overall", limits["overall_per_minute"], "overall")], None, limits, deadline)

    def hop(self, url: str, address: str | None = None) -> None:
        """Record a redirect hop to a new site; a hop never waits and is never refused."""
        if _counted.get() or _exempt(url, address):
            return
        limits = self._limits()
        self._look([(site_key(url), limits["site_per_minute"], "site")], None, record_only=True)

    def search(self, engine: str, *, keyed: bool = False) -> None:
        """Take an engine and an overall slot (and a day and a month slot for a keyed provider)."""
        limits = self._limits()
        budget = ((re.sub(r"[^a-z0-9_]", "_", engine.lower())[:40], limits["keyed_search_per_day"],
                   limits["keyed_search_per_month"]) if keyed else None)
        self._acquire([(_engine_key(engine), limits["search_per_minute"], "search_engine"),
                       ("overall", limits["overall_per_minute"], "overall")], budget, limits, None)

    def search_order(self, engines: tuple[str, ...], *, rotate: bool) -> tuple[str, ...]:
        """Prefer available engines using the counts shared by the search-slot checks."""
        if len(engines) < 2:
            return engines
        limits = self._limits()
        with self._lock:
            now = self._clock()
            try:
                # The writer replaces the complete file atomically. This read only
                # suggests an order; every dispatch still reserves its slot under lock.
                state = self._read_file(self._path(), now)
            except Exception as exc:
                self._warn("read", exc)
                state = self._fallback.get(self._fallback_key(), _empty(now))
                _prune(state, now)
                state = {"events": {key: tuple(times) for key, times in state["events"].items()},
                         "keyed": dict(state["keyed"]), "keyed_month": dict(state["keyed_month"])}

        def priority(engine):
            events = state["events"].get(_engine_key(engine), [])
            cap = limits["search_per_minute"]
            ready = events[-cap] + WINDOW_SECONDS if len(events) >= cap else now
            if state["keyed"].get(engine, 0) >= limits["keyed_search_per_day"]:
                ready = max(ready, now + _seconds_to_midnight(now))
            if state["keyed_month"].get(engine, 0) >= limits["keyed_search_per_month"]:
                ready = max(ready, now + _seconds_to_next_month(now))
            if not rotate:
                return (ready,)
            # Yahoo is the quality fallback when a preferred free engine is ready.
            return (ready, engine == "yahoo", len(events), events[-1] if events else 0)

        return tuple(sorted(engines, key=priority))

    # --- internals -----------------------------------------------------------

    def _limits(self) -> dict:
        try:
            return self._settings()
        except Exception:
            return dict(egress_policy.PACING_DEFAULTS)

    def _acquire(self, wanted, keyed, limits, deadline) -> None:
        op = _current.get()
        budget = float(limits["max_wait_seconds"]) - (op.waited if op else 0.0)
        if deadline is not None:
            budget = min(budget, deadline - self._monotonic() - _DEADLINE_MARGIN)
        refused = None
        for _ in range(_MAX_LOOKS):
            look = self._look(wanted, keyed)
            if look.refused is None:
                share, note = _note(look.counts)
                if op is not None and note and share > op.share:
                    op.share, op.note = share, note
                return
            refused = look.refused
            if refused.limit in _PERIOD:
                break
            wait = refused.wait + _WAKE_SLACK
            if wait > budget:
                break
            self._sleep(wait)
            budget -= wait
            if op is not None:
                op.waited += wait
        raise refused

    def _look(self, wanted, keyed, record_only: bool = False) -> _Look:
        with self._lock:
            now = self._clock()
            try:
                path = self._path()
                with _file_lock(path.with_name(LOCK_FILE)):
                    state = self._read_file(path, now)
                    look = _decide(state, wanted, keyed, now, record_only)
                    if look.refused is None:
                        self._write_file(path, state)
                    return look
            except Exception as exc:
                self._warn("use", exc)
                state = self._fallback.setdefault(self._fallback_key(), _empty(now))
                _prune(state, now)
                return _decide(state, wanted, keyed, now, record_only)

    def _fallback_key(self) -> str:
        try:
            return str(Path(self._base_dir()).absolute())
        except Exception:
            return ""

    def _path(self) -> Path:
        # Same rule as the other data-folder records: a planted link would send the write elsewhere.
        base = Path(self._base_dir()).absolute()
        for folder in (base, *base.parents):
            if saving.is_link(folder):
                raise OSError("unsafe data folder")
        base.mkdir(mode=0o700, parents=True, exist_ok=True)
        path = base / STATE_FILE
        for target in (path, base / LOCK_FILE):
            if saving.is_link(target):
                raise OSError("unsafe pace file")
        return path

    @staticmethod
    def _read_file(path: Path, now: float) -> dict:
        try:
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0))
        except FileNotFoundError:
            return _empty(now)
        with os.fdopen(fd, "rb") as fh:
            raw = fh.read(_MAX_FILE_BYTES + 1)
        return _parse(raw, now)

    def _write_file(self, path: Path, state: dict) -> None:
        """Best effort: a failed write is logged once and the request still goes ahead."""
        temporary = None
        try:
            temporary = path.with_name(f".{STATE_FILE}.{secrets.token_hex(6)}.tmp")
            fd = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0)
                         | getattr(os, "O_NOFOLLOW", 0), 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(_serialize(state))
            for attempt in range(_REPLACE_TRIES):
                try:
                    os.replace(temporary, path)
                    temporary = None
                    break
                except PermissionError:
                    if attempt == _REPLACE_TRIES - 1:
                        raise
                    time.sleep(_REPLACE_PAUSE)
        except Exception as exc:
            self._warn("write", exc)
        finally:
            if temporary is not None:
                try:
                    temporary.unlink(missing_ok=True)
                except OSError:
                    pass

    def _warn(self, action: str, exc: Exception) -> None:
        if not self._warned:
            self._warned = True
            _log.warning("Could not %s the shared request pace file exception=%s; counting in this process "
                         "(further warnings suppressed)", action, type(exc).__name__)


@contextlib.contextmanager
def _file_lock(path: Path) -> Iterator[None]:
    """An OS byte lock on ``path``: released by the system if this process dies."""
    fd = os.open(path, os.O_RDWR | os.O_CREAT | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        end = time.monotonic() + _LOCK_WAIT
        while True:
            try:
                _lock_fd(fd)
                break
            except OSError:
                if time.monotonic() >= end:
                    raise
                time.sleep(_LOCK_STEP)
        try:
            yield
        finally:
            _unlock_fd(fd)
    finally:
        os.close(fd)


if os.name == "nt":
    import msvcrt

    def _lock_fd(fd: int) -> None:
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)

    def _unlock_fd(fd: int) -> None:
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
else:
    import fcntl

    def _lock_fd(fd: int) -> None:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def _unlock_fd(fd: int) -> None:
        fcntl.flock(fd, fcntl.LOCK_UN)


_PACER = Pacer()


class FetchPace:
    """Pacing for one logical fetch: the first hop takes the slots, later hops to a
    new site are only recorded."""

    __slots__ = ("_deadline", "_first", "_sites")

    def __init__(self, deadline: float | None = None):
        self._deadline = deadline
        self._first: str | None = None
        self._sites: set[str] | None = None

    def hop(self, url: str, address: str | None) -> None:
        if self._first is None:
            self._first = url
            _PACER.fetch(url, address, deadline=self._deadline)
            return
        if self._sites is None:
            # Worked out only once a redirect happens, so a one-hop fetch pays nothing for it.
            self._sites = {site_key(self._first)}
        key = site_key(url)
        if key not in self._sites:
            self._sites.add(key)
            _PACER.hop(url, address)


def fetch_slot(url: str, address: str | None = None, *, deadline: float | None = None) -> None:
    """Take the slots for one fetch of ``url`` (a real-browser page read, for example)."""
    _PACER.fetch(url, address, deadline=deadline)


def search_slot(engine: str, *, keyed: bool = False) -> None:
    """Take the slots for one search on ``engine``."""
    _PACER.search(engine, keyed=keyed)


def search_order(engines: tuple[str, ...], *, rotate: bool) -> tuple[str, ...]:
    """Order candidates without consuming a request slot."""
    return _PACER.search_order(engines, rotate=rotate)
