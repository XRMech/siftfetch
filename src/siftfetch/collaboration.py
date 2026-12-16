"""Opt-in, same-owner research. Only explicitly cacheable anonymous HTML crosses processes."""
from __future__ import annotations

import contextlib
from contextvars import ContextVar
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import re
import secrets
import threading
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

import httpx

from siftfetch import egress_policy, pacing, saving

_LOCK = threading.Lock()
_PROCESS = secrets.token_hex(4)
_LIMIT = 8 * 1024 * 1024
_WAIT = 5
_CACHE_SECONDS = 60
_FRESH = ContextVar("require_fresh_page", default=False)


@contextlib.contextmanager
def fresh_page(required=True):
    """Revalidate inventories against the origin before a reviewed outbound action."""
    token = _FRESH.set(required or _FRESH.get())
    try:
        yield
    finally:
        _FRESH.reset(token)


def _key():
    value = os.environ.get("SIFTFETCH_RESEARCH_KEY", "")
    return bytes.fromhex(value) if re.fullmatch("[0-9a-fA-F]{64}", value) else None


def enabled():
    return _key() is not None


def _paths(key):
    base = Path(saving.data_dir()).absolute()
    name = "research-" + hashlib.sha256(key).hexdigest()[:24]
    data, lock = base / (name + ".dat"), base / (name + ".lock")
    if any(saving.is_link(p) for p in (data, lock, base, *base.parents)):
        raise OSError("Unsafe research folder")
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    return data, lock


def _load(path, key):
    try:
        with path.open("rb") as stream:
            raw = stream.read(_LIMIT + 1)
    except FileNotFoundError:
        return {}
    if len(raw) > _LIMIT or not hmac.compare_digest(raw[:32], hmac.digest(key, raw[32:], "sha256")):
        raise OSError("Research record failed authentication")
    return json.loads(raw[32:])


def _save(path, key, state):
    while True:
        body = json.dumps(state, ensure_ascii=False).encode()
        if len(body) + 32 <= _LIMIT:
            break
        del state[min(state, key=lambda k: state[k]["until"] if k.startswith("page:") else math.inf)]
    temp = path.with_suffix("." + secrets.token_hex(12))
    fd = os.open(temp, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0), 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(hmac.digest(key, body, "sha256") + body)
        # Windows scanners can briefly hold the previous record open.
        for attempt in range(3):
            try:
                os.replace(temp, path)
                break
            except PermissionError:
                if attempt == 2:
                    raise
                time.sleep(0.02)
    finally:
        temp.unlink(missing_ok=True)


@contextlib.contextmanager
def _transaction():
    key = _key()
    if not key:
        raise OSError("No research group")
    path, lock = _paths(key)
    with _LOCK, pacing._file_lock(lock):
        records = _load(path, key)
        now = time.time()
        current = {k: v for k, v in records.items() if v["until"] > now}
        before = current.copy()
        yield current
        if current != before or len(before) != len(records):
            _save(path, key, current)


def _row(site, status, seconds, **fields):
    now = time.time()
    return dict(site=site, status=status, agent=_PROCESS, at=now, until=now + seconds, **fields)


def _note(state, site, status):
    state["event:" + site + ":" + _PROCESS] = _row(site, status, 900)
    events = [k for k in state if k.startswith("event:")]
    if len(events) > 64:
        del state[min(events, key=lambda k: state[k]["at"])]


def diagnostic(url, status):
    if enabled():
        try:
            with _transaction() as state:
                _note(state, pacing.site_key(url), status)
        except OSError:
            pass


def dashboard():
    if not enabled():
        return {"mode": "off", "rows": []}
    try:
        with _transaction() as state:
            rows = [{k: row[k] for k in ("site", "agent", "status", "at", "until", "id") if k in row}
                    for key, row in state.items() if not key.startswith("page:")]
            return {"mode": "on", "rows": sorted(rows, key=lambda r: -r["at"])}
    except OSError:
        return {"mode": "unavailable", "rows": []}


def control(ticket, action):
    if action not in ("focus", "skip") or not isinstance(ticket, str):
        return False
    try:
        with _transaction() as state:
            for key, row in state.items():
                if row.get("id") == ticket and row["status"] == "waiting" and not row.get("command"):
                    state[key] = dict(row, command=action)
                    return True
    except OSError:
        pass
    return False


def window(site, ticket, status):
    """Only the browser process can consume a command or finish a particular window."""
    if not ticket:
        return None
    key = "window:" + site
    try:
        with _transaction() as state:
            row = state.get(key, {})
            if row.get("id") != ticket:
                return None
            if status == "poll":
                if row.get("command"):
                    state[key] = dict(row, command=None)
                return row.get("command")
            if status == "closed":
                del state[key]
            else:
                ttl = {"waiting": 1810, "ready": 610, "declined": 900, "restricted": 900}
                state[key] = _row(site, status, ttl[status], id=ticket)
    except OSError:
        pass
    return None


def reserve_window(site):
    if not enabled():
        return None
    ticket = secrets.token_hex(16)
    with _transaction() as state:
        key = "window:" + site
        if key in state:
            return state[key]["status"]
        state[key] = _row(site, "opening", 100, id=ticket)
    return ticket


def _delay(headers):
    raw = headers.get("retry-after", "").strip()
    if re.fullmatch("[0-9]{1,10}", raw):
        return max(1, int(raw))
    try:
        return max(1, math.ceil(parsedate_to_datetime(raw).timestamp() - time.time()))
    except (ValueError, TypeError, OverflowError, OSError):
        return 60


def _lifetime(response):
    headers = response.headers
    if headers.get("vary", "").lower().strip() not in ("", "accept-encoding"):
        return 0
    if "expires" in headers or "pragma" in headers:
        return 0
    ttl = _CACHE_SECONDS
    for directive in headers.get("cache-control", "").lower().split(","):
        name, _, value = directive.strip().partition("=")
        if name.strip() in ("max-age", "s-maxage"):
            if not re.fullmatch("[0-9]{1,10}", value):
                return 0
            ttl = min(ttl, int(value))
    age = headers.get("age", "0")
    if not re.fullmatch("[0-9]{1,10}", age):
        return 0
    elapsed = int(age)
    if "date" in headers:
        try:
            issued = parsedate_to_datetime(headers["date"]).timestamp()
        except (ValueError, TypeError, OverflowError, OSError):
            return 0
        elapsed = max(elapsed, time.time() - issued)
    return max(0, ttl - elapsed)


def _cached(url, page):
    response = httpx.Response(200, request=httpx.Request("GET", url), text=page["html"],
                              headers={"content-type": "text/html; charset=utf-8", "cache-control": "public"})
    response.extensions.update(siftfetch_public_direct=True, research_capture=page["stamp"], research_reused=True)
    return response


def _claim(site, page, url, token):
    with _transaction() as state:
        if page in state and not _FRESH.get() and not egress_policy.destination_allowed(url):
            _note(state, site, "reused")
            return _cached(url, state[page])
        window_row = state.get("window:" + site)
        if window_row:
            status = window_row["status"]
            if status in ("declined", "restricted"):
                return "Verification was skipped or access restricted. Use another source."
            return f"Verification belongs to research process {window_row['agent']}. Resume there."
        row = state.get("site:" + site)
        if row:
            if row["status"] == "limited":
                return f"Rate limited. Wait {math.ceil(row['until'] - time.time())} seconds before retrying."
            return False
        state.pop(page, None)
        state["site:" + site] = _row(site, "reading", 180, token=token)
        return True


def _finish(site, token, page, status, capture, delay):
    try:
        with _transaction() as state:
            key = "site:" + site
            if state.get(key, {}).get("token") != token:
                return
            del state[key]
            if delay:
                state[key] = _row(site, "limited", delay)
            else:
                _note(state, site, status)
            if capture:
                state[page] = capture
    except OSError:
        pass


def read(url, fetch):
    """Return a response or a fixed diagnostic. Never replay a browser or redirected read."""
    from siftfetch.fetcher import _access_restricted, bot_wall, eligible_public_html
    decision = egress_policy.check_url(url)
    if decision.action != "allow":
        raise egress_policy.EgressDenied(decision)
    site = pacing.site_key(url)
    page = "page:" + hashlib.sha256(url.encode()).hexdigest()
    token = secrets.token_hex(16)
    deadline = time.monotonic() + _WAIT
    while True:
        try:
            result = _claim(site, page, url, token)
        except OSError:
            return "Research coordination unavailable. Check the research data folder."
        if result is True:
            break
        if result is not False:
            return result
        if time.monotonic() >= deadline:
            return "Another agent is reading this site. Continue elsewhere and try later."
        time.sleep(0.1)
    status, capture, delay = "failed", None, 0
    try:
        try:
            response = fetch(url)
        except httpx.HTTPStatusError as exc:
            code = exc.response.status_code
            if code == 429 or code == 503 and "retry-after" in exc.response.headers:
                delay = _delay(exc.response.headers)
                return f"HTTP {code}. Rate limited or temporarily unavailable. Wait {delay} seconds before retrying."
            if code == 401:
                status = "login"
                return "HTTP 401. Authentication required. Ask the owner for an attended read."
            if code == 403:
                status = "restricted"
            raise
        if "html" not in response.headers.get("content-type", "").lower():
            status = "read"
        elif bot_wall(response.status_code, response.text) or _access_restricted(response.text):
            status = "restricted"
        else:
            status = "read"
            if (eligible_public_html(response) and str(response.url) == url
                    and len(response.content) <= 1024 * 1024 and len(response.text.encode()) <= 1024 * 1024):
                ttl = _lifetime(response)
                if ttl and not egress_policy._mask_protected(response.text)[1]:
                    stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
                    capture = _row(site, "capture", ttl, html=response.text, stamp=stamp)
                    response.extensions["research_capture"] = stamp
        return response
    finally:
        _finish(site, token, page, status, capture, delay)
