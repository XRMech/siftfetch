"""Shared request pacing: limits, waiting, refusal, the state file, settings and every route.

No test waits for real: the pacer gets a fake clock and a sleep that moves it. The
loopback server is an owner-listed local endpoint, which pacing exempts.
"""

import ast
import asyncio
import contextlib
import json
import os
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from siftfetch import (browser_fetch, downloader, egress_policy, fetcher, pacing, pagination, saving, search,
                       search_providers, server, shell_fetch, tools, web_images)

ROOT = Path(__file__).resolve().parents[1]
QUERY = "how retry policies with exponential backoff jitter reduce load"
ON_TOPIC = [{"title": f"Retry policies exponential backoff jitter reduce load {i}", "href": f"https://docs{i}.test/r",
             "body": "Retry policies with exponential backoff and jitter reduce load."} for i in range(3)]
PUBLIC_ADDRESS = "93.184.216.34"
EMAIL = "pat.example@mailhost.test"


class FakeClock:
    """Wall clock for the pacer; ``sleep`` moves it and records each wait."""

    def __init__(self, start=1_800_000_000.0):
        self.now = start
        self.sleeps = []

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds

    def monotonic(self):
        return self.now


def write_policy(home: Path, **config):
    home.mkdir(parents=True, exist_ok=True)
    (home / "identifiers.json").write_text(json.dumps({"version": 1, "values": [
        {"label": "personal_email", "kind": "email", "value": EMAIL, "class": "exact"}]}), encoding="utf-8")
    (home / "config.json").write_text(json.dumps(config), encoding="utf-8")
    egress_policy._cached = None


@pytest.fixture
def home(tmp_path, monkeypatch):
    path = tmp_path / "isolated-policy"
    monkeypatch.setattr(egress_policy, "_cached", None)
    write_policy(path)
    return path


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
def pacer(clock, home, monkeypatch):
    """The module's pacer, replaced by one on the fake clock, using this test's data folder.
    Request deadlines come from the real monotonic clock, so that one stays real."""
    instance = pacing.Pacer(clock=clock, sleep=clock.sleep)
    monkeypatch.setattr(pacing, "_PACER", instance)
    return instance


def limits(home, **pace):
    write_policy(home, pacing=pace)


def state_file() -> Path:
    return saving.data_dir() / pacing.STATE_FILE


def stored() -> dict:
    return json.loads(state_file().read_text(encoding="utf-8"))


class Recorder:
    """Stands in for the module pacer: records each call, raises when told to."""

    def __init__(self, refuse=None):
        self.calls = []
        self.refuse = refuse

    def fetch(self, url, address=None, *, deadline=None):
        self.calls.append(("fetch", url, address))
        if self.refuse:
            raise self.refuse

    def search_order(self, engines, *, rotate):
        return engines

    def hop(self, url, address=None):
        self.calls.append(("hop", url, address))

    def search(self, engine, *, keyed=False):
        self.calls.append(("search", engine, keyed))
        if self.refuse:
            raise self.refuse


def site_full():
    return pacing.PaceLimited("site", 12, 12, 30)


# --- the limiter ---------------------------------------------------------------


def test_should_wait_for_the_next_free_slot_when_a_site_limit_is_full(pacer, clock, home):
    limits(home, site_per_minute=2, max_wait_seconds=5)
    pacer.fetch("https://docs.example.org/a")
    clock.now += 57
    pacer.fetch("https://docs.example.org/b")
    pacer.fetch("https://www.example.org/c")  # same registrable domain, so the same site
    assert len(clock.sleeps) == 1 and 3.0 < clock.sleeps[0] < 3.1
    assert len(stored()["events"]["site:example.org"]) == 2


def test_should_refuse_plainly_when_the_wait_would_pass_the_bound(pacer, clock, home):
    limits(home, site_per_minute=1, max_wait_seconds=5)
    pacer.fetch("https://example.org/a")
    clock.now += 10
    with pytest.raises(pacing.PaceLimited) as caught:
        pacer.fetch("https://example.org/b")
    assert clock.sleeps == []
    refused = caught.value
    assert (refused.limit, refused.count, refused.allowed) == ("site", 1, 1)
    assert 49 < refused.retry_after <= 50
    assert "1 request to this site in the last minute (limit 1 a minute)" in refused.message
    assert "Try again in about 50 seconds" in refused.message and pacing.STEERING in refused.message
    assert "example.org" not in refused.message


def test_should_share_one_wait_bound_across_the_requests_of_one_call(pacer, clock, home):
    limits(home, site_per_minute=1, max_wait_seconds=5)
    pacer.fetch("https://one.example/a")
    clock.now += 2.0
    pacer.fetch("https://two.example/a")
    clock.now += 54.0
    with pacing.operation():
        pacer.fetch("https://one.example/b")  # waits about 4 s of the 5
        with pytest.raises(pacing.PaceLimited):
            pacer.fetch("https://two.example/b")  # its 2 s more would not fit in what is left
    assert len(clock.sleeps) == 1


def test_should_never_wait_past_a_requests_own_deadline(pacer, clock, home):
    limits(home, site_per_minute=1, max_wait_seconds=30)
    pacer.fetch("https://example.org/a")
    clock.now += 40
    with pytest.raises(pacing.PaceLimited):
        pacer.fetch("https://example.org/b", deadline=time.monotonic() + 10)  # 20 s wait, 5 s usable
    assert clock.sleeps == []


def test_should_limit_overall_requests_across_sites(pacer, clock, home):
    limits(home, site_per_minute=10, overall_per_minute=2, max_wait_seconds=1)
    pacer.fetch("https://a.example/")
    pacer.fetch("https://b.example/")
    with pytest.raises(pacing.PaceLimited) as caught:
        pacer.fetch("https://c.example/")
    assert caught.value.limit == "overall" and "2 web requests" in caught.value.message


def test_should_count_each_search_engine_on_its_own(pacer, home):
    limits(home, search_per_minute=1, max_wait_seconds=1)
    pacer.search("duckduckgo")
    pacer.search("brave")
    with pytest.raises(pacing.PaceLimited) as caught:
        pacer.search("duckduckgo")
    assert caught.value.limit == "search_engine"
    assert stored()["events"]["overall"] and set(stored()["events"]) == {
        "overall", "engine:duckduckgo", "engine:brave"}


def test_should_cap_keyed_searches_per_utc_day_without_waiting(pacer, clock, home):
    limits(home, keyed_search_per_day=2, search_per_minute=100, max_wait_seconds=30)
    pacer.search("brave_api", keyed=True)
    clock.now += 120
    pacer.search("brave_api", keyed=True)
    clock.now += 120
    with pytest.raises(pacing.PaceLimited) as caught:
        pacer.search("brave_api", keyed=True)
    assert clock.sleeps == [] and caught.value.limit == "keyed_daily"
    assert "2 keyed search API calls today (UTC) (limit 2 a day)" in caught.value.message
    assert stored()["keyed"] == {"brave_api": 2}
    clock.now += 86400
    pacer.search("brave_api", keyed=True)
    assert stored()["keyed"] == {"brave_api": 1}


def test_should_cap_keyed_searches_per_utc_month_and_reset_next_month(pacer, clock, home):
    clock.now = 1_798_675_200.0  # 2026-12-31 00:00 UTC
    limits(home, keyed_search_per_month=2, search_per_minute=100, max_wait_seconds=30)
    pacer.search("brave_api", keyed=True)
    clock.now += 120
    pacer.search("brave_api", keyed=True)
    clock.now += 120
    with pytest.raises(pacing.PaceLimited) as caught:
        pacer.search("brave_api", keyed=True)
    assert clock.sleeps == [] and caught.value.limit == "keyed_monthly"
    assert "2 keyed search API calls this month (UTC) (limit 2 a month)" in caught.value.message
    assert 86000 < caught.value.retry_after < 86400  # the new month starts at midnight
    assert stored()["month"] == "2026-12" and stored()["keyed_month"] == {"brave_api": 2}
    clock.now += 86400
    pacer.search("brave_api", keyed=True)
    assert stored()["month"] == "2027-01" and stored()["keyed_month"] == {"brave_api": 1}


def test_should_rank_a_spent_keyed_provider_last(pacer, home):
    limits(home, keyed_search_per_month=1, search_per_minute=100)
    pacer.search("brave_api", keyed=True)
    assert pacer.search_order(("brave_api", "duckduckgo"), rotate=False) == ("duckduckgo", "brave_api")


@pytest.mark.parametrize("url", ["http://127.0.0.1:8080/x", "http://localhost:9/x", "http://[::1]:9/x",
                                 "http://app.localhost/x"])
def test_should_never_pace_loopback(pacer, home, url):
    limits(home, site_per_minute=1, overall_per_minute=1)
    for _ in range(5):
        pacer.fetch(url)
    assert not state_file().exists()


def test_should_pace_by_the_pinned_address_not_the_name(pacer, home):
    limits(home, site_per_minute=1, overall_per_minute=1)
    for _ in range(3):
        pacer.fetch("https://dev.example/x", "127.0.0.1")
    with pytest.raises(pacing.PaceLimited):
        pacer.fetch("http://localhost/x", PUBLIC_ADDRESS)
        pacer.fetch("http://localhost/x", PUBLIC_ADDRESS)


def test_should_never_pace_an_owner_listed_local_endpoint(pacer, home):
    write_policy(home, pacing={"site_per_minute": 1, "overall_per_minute": 1},
                 local_endpoints=[{"scheme": "http", "host": "printer.lan", "port": 8080, "service": "test",
                                   "allowed_ops": ["fetch"]}])
    for _ in range(3):
        pacer.fetch("http://printer.lan:8080/status", "192.168.1.20")
    assert not state_file().exists()


def test_should_note_half_of_a_limit_inside_one_call(pacer, home):
    limits(home, site_per_minute=4)
    with pacing.operation() as op:
        pacer.fetch("https://example.org/a")
        assert op.note is None
        pacer.fetch("https://example.org/b")
    assert op.note.startswith("PACE: 2 of 4 requests to this site in the last minute")
    assert pacing.STEERING in op.note


def test_should_drop_entries_older_than_the_window_on_every_write(pacer, clock, home):
    pacer.fetch("https://old.example/")
    clock.now += 61
    pacer.fetch("https://new.example/")
    assert set(stored()["events"]) == {"overall", "site:new.example"}
    assert stored()["events"]["overall"] == [round(clock.now, 3)]


def test_should_store_no_url_path_query_or_value(pacer, home, monkeypatch):
    pacer.fetch("https://docs.example.org/private/path?token=abc123#frag")
    text = state_file().read_text(encoding="utf-8")
    assert "site:example.org" in text
    for leaked in ("private", "path", "token", "abc123", "frag", "docs."):
        assert leaked not in text
    # A registrable domain that holds an exact protected value is stored as a hash.
    monkeypatch.setattr(egress_policy, "_mask_protected", lambda text: ("[masked]", 1))
    pacer.fetch("https://owner-name.example/")
    text = state_file().read_text(encoding="utf-8")
    assert "owner-name" not in text and "site:sha256:" in text


# --- two processes -----------------------------------------------------------------


def test_should_share_counts_between_pacers_on_one_data_folder(clock, home):
    limits(home, site_per_minute=2, max_wait_seconds=1)
    first = pacing.Pacer(clock=clock, sleep=clock.sleep, monotonic=clock.monotonic)
    second = pacing.Pacer(clock=clock, sleep=clock.sleep, monotonic=clock.monotonic)
    first.fetch("https://example.org/a")
    second.fetch("https://example.org/b")
    with pytest.raises(pacing.PaceLimited) as caught:
        first.fetch("https://example.org/c")
    assert caught.value.count == 2


def test_should_share_counts_with_a_real_second_process(home):
    limits(home, site_per_minute=3, max_wait_seconds=1)
    child = ("from siftfetch import pacing\n"
             "p = pacing.Pacer(sleep=lambda s: None)\n"
             "for path in ('a', 'b'):\n"
             "    p.fetch('https://example.org/' + path)\n")
    done = subprocess.run([sys.executable, "-c", child], capture_output=True, text=True, timeout=60,
                          env={**os.environ, "PYTHONPATH": str(ROOT / "src")})
    assert done.returncode == 0, done.stderr
    here = pacing.Pacer(sleep=lambda s: None)
    here.fetch("https://example.org/c")
    with pytest.raises(pacing.PaceLimited) as caught:
        here.fetch("https://example.org/d")
    assert caught.value.count == 3


# --- the file failing ----------------------------------------------------------------


@pytest.mark.parametrize("content", [b"{not json", b"\xff\xfe", json.dumps({"version": 9}).encode(),
                                     json.dumps({"version": 1, "events": {"overall": ["x", True, 1e400],
                                                 "site:../evil": [1.0], "SITE:x": [1.0]}}).encode(),
                                     b" " * (pacing._MAX_FILE_BYTES + 1)],
                         ids=["not-json", "not-utf8", "wrong-version", "bad-entries", "oversized"])
def test_should_treat_a_corrupt_file_as_empty_and_rewrite_it(pacer, content):
    state_file().parent.mkdir(parents=True, exist_ok=True)
    state_file().write_bytes(content)
    pacer.fetch("https://example.org/")
    assert set(stored()["events"]) == {"overall", "site:example.org"}


def test_should_count_in_process_when_the_file_is_locked(pacer, home, monkeypatch):
    limits(home, site_per_minute=1, max_wait_seconds=1)
    monkeypatch.setattr(pacing, "_LOCK_WAIT", 0.01)
    folder = saving.data_dir()
    folder.mkdir(parents=True, exist_ok=True)
    with pacing._file_lock(folder / pacing.LOCK_FILE):
        pacer.fetch("https://example.org/a")
        with pytest.raises(pacing.PaceLimited):
            pacer.fetch("https://example.org/b")
    assert not state_file().exists()


def test_should_go_ahead_and_warn_once_when_the_file_cannot_be_written(pacer, monkeypatch, caplog):
    def refuse(*args):
        raise PermissionError("denied")
    monkeypatch.setattr(pacing.os, "replace", refuse)
    monkeypatch.setattr(pacing, "_REPLACE_PAUSE", 0)
    pacer.fetch("https://a.example/")
    pacer.fetch("https://b.example/")
    warnings = [r for r in caplog.records if "request pace file" in r.getMessage()]
    assert len(warnings) == 1 and "PermissionError" in warnings[0].getMessage()
    assert not list(saving.data_dir().glob(".*.tmp"))


def test_should_refuse_a_linked_state_file_and_count_in_process(pacer, home, tmp_path):
    limits(home, site_per_minute=1, max_wait_seconds=1)
    elsewhere = tmp_path / "elsewhere.json"
    elsewhere.write_text("{}", encoding="utf-8")
    saving.data_dir().mkdir(parents=True, exist_ok=True)
    try:
        state_file().symlink_to(elsewhere)
    except OSError:
        pytest.skip("this account cannot create symbolic links")
    pacer.fetch("https://example.org/a")
    with pytest.raises(pacing.PaceLimited):
        pacer.fetch("https://example.org/b")
    assert elsewhere.read_text(encoding="utf-8") == "{}"


# --- settings --------------------------------------------------------------------------


def test_should_use_the_defaults_when_pacing_is_not_set(home):
    assert egress_policy.pacing_settings() == egress_policy.PACING_DEFAULTS
    assert egress_policy.PACING_DEFAULTS == {"search_per_minute": 12, "site_per_minute": 12,
                                             "overall_per_minute": 600, "keyed_search_per_day": 1000,
                                             "keyed_search_per_month": 1000, "max_wait_seconds": 5}


def test_should_let_the_owner_raise_limits(home):
    limits(home, site_per_minute=200, overall_per_minute=1200)
    assert egress_policy.pacing_settings()["site_per_minute"] == 200
    assert egress_policy.pacing_settings()["overall_per_minute"] == 1200


def test_should_pace_each_search_engine_like_a_site_unless_set_on_its_own(home):
    limits(home, site_per_minute=30)
    assert egress_policy.pacing_settings()["search_per_minute"] == 30
    limits(home, site_per_minute=600)
    assert egress_policy.pacing_settings()["search_per_minute"] == 120  # its own upper bound
    limits(home, site_per_minute=30, search_per_minute=4)
    assert egress_policy.pacing_settings()["search_per_minute"] == 4


def test_should_let_many_sites_go_at_once_under_the_default_ceiling(pacer, clock, home):
    for index in range(100):
        pacer.fetch(f"https://site{index}.example/")
    assert clock.sleeps == [] and len(stored()["events"]["overall"]) == 100


@pytest.mark.parametrize("pace", [{"site_per_minute": 0}, {"site_per_minute": -1}, {"site_per_minute": 1.5},
                                  {"site_per_minute": True}, {"site_per_minute": "12"},
                                  {"overall_per_minute": 10**9}, {"max_wait_seconds": 31},
                                  {"keyed_search_per_day": 0}, {"keyed_search_per_month": 0}, {"burst": 3}, []])
def test_should_reject_zero_absurd_or_unknown_pacing_values(home, pace):
    write_policy(home, pacing=pace)
    with pytest.raises(egress_policy.PolicyError) as caught:
        egress_policy._config()
    assert "pacing" in str(caught.value)


def test_should_show_the_limits_in_policy_status_as_numbers_only(home):
    limits(home, site_per_minute=20)
    status = tools.policy_status()
    assert status["config"]["pacing"] == {**egress_policy.PACING_DEFAULTS, "site_per_minute": 20,
                                          "search_per_minute": 20}
    assert all(type(v) is int for v in status["config"]["pacing"].values())


def test_should_give_agents_no_tool_that_writes_pacing():
    names = {tool.name for tool in asyncio.run(server.mcp.list_tools())}
    assert not any("pac" in name or "tighten" in name for name in names)
    # The library's tighten path (and the settings window, which writes through it) refuses pacing changes.
    from siftfetch import management
    assert management.classify({}, {"pacing": {"site_per_minute": 600}}) is False
    assert management.classify({"pacing": {"site_per_minute": 12}}, {"pacing": {"site_per_minute": 1}}) is False


# --- every route meets the limiter -------------------------------------------------------


class _Handler(BaseHTTPRequestHandler):
    seen: list[str] = []

    def do_GET(self):  # noqa: N802
        type(self).seen.append(self.path)
        # Enough words that the page is not "thin", so no alternate sources are probed.
        words = " ".join(f"retry{i} backoff jitter" for i in range(200))
        body = f"<html><body><main><h1>Retries</h1><p>{words}</p></main></body></html>".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def local(home):
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = httpd.server_address[1]
    _Handler.seen = []
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    write_policy(home, local_endpoints=[{"scheme": "http", "host": "127.0.0.1", "port": port, "service": "test",
                                         "allowed_ops": ["fetch"]}])
    yield f"http://127.0.0.1:{port}"
    httpd.shutdown()


@pytest.fixture
def refusing(monkeypatch):
    recorder = Recorder(refuse=site_full())
    monkeypatch.setattr(pacing, "_PACER", recorder)
    return recorder


def public_pin(monkeypatch):
    """Make any host look public and checked, so public-only routes reach the pace step."""
    monkeypatch.setattr(fetcher, "_checked_address", lambda url, tool="siftfetch", headers=None: PUBLIC_ADDRESS)


def test_fetch_takes_a_slot_after_the_policy_and_before_sending(local, refusing):
    with pytest.raises(pacing.PaceLimited):
        fetcher.fetch(local + "/page")
    assert _Handler.seen == []
    assert refusing.calls == [("fetch", local + "/page", "127.0.0.1")]


def test_a_refused_destination_never_reaches_the_limiter(local, refusing):
    with pytest.raises(egress_policy.EgressDenied):
        fetcher.fetch(local + "/?contact=" + EMAIL)
    assert refusing.calls == []


def test_loopback_fetches_are_not_slowed(local, pacer, clock, home):
    write_policy(home, pacing={"site_per_minute": 1, "overall_per_minute": 1},
                 local_endpoints=[{"scheme": "http", "host": "127.0.0.1", "port": int(local.rsplit(":", 1)[1]),
                                   "service": "test", "allowed_ops": ["fetch"]}])
    for _ in range(4):
        fetcher.fetch(local + "/page")
    assert clock.sleeps == [] and not state_file().exists()


def test_a_redirect_to_a_new_site_is_recorded_without_waiting(monkeypatch):
    recorder = Recorder()
    monkeypatch.setattr(pacing, "_PACER", recorder)
    pace = pacing.FetchPace()
    pace.hop("https://a.example/1", PUBLIC_ADDRESS)
    pace.hop("https://www.a.example/2", PUBLIC_ADDRESS)
    pace.hop("https://b.example/3", PUBLIC_ADDRESS)
    assert recorder.calls == [("fetch", "https://a.example/1", PUBLIC_ADDRESS),
                              ("hop", "https://b.example/3", PUBLIC_ADDRESS)]


def test_redirect_hops_never_refuse(pacer, home):
    limits(home, site_per_minute=1)
    for _ in range(3):
        pacer.hop("https://b.example/", PUBLIC_ADDRESS)
    assert len(stored()["events"]["site:b.example"]) == 3


def test_download_meets_the_limiter(local, refusing, tmp_path):
    with pytest.raises(pacing.PaceLimited):
        downloader.download_to_staging(local + "/file.html", tmp_path / "staging", "html")
    assert _Handler.seen == [] and not list((tmp_path / "staging").rglob("*.html"))


def test_shell_get_meets_the_limiter_and_says_so(local, refusing, capsys):
    assert shell_fetch.main([local + "/page"]) == 2
    err = capsys.readouterr().err
    assert err.startswith("get: SiftFetch's request pace limit is reached") and _Handler.seen == []


def test_page_images_meet_the_limiter(refusing, monkeypatch):
    pytest.importorskip("PIL")
    public_pin(monkeypatch)
    with pytest.raises(pacing.PaceLimited):
        web_images._fetch_pixels("https://images.example/a.png")
    assert refusing.calls[0][:2] == ("fetch", "https://images.example/a.png")


def test_next_page_meets_the_limiter(refusing, monkeypatch):
    public_pin(monkeypatch)
    item = SimpleNamespace(handle="h", url="https://list.example/items?page=1",
                           html='<a rel="next" href="https://list.example/items?page=2">next</a>')
    flow = SimpleNamespace(_operations=contextlib.nullcontext(), _capture=lambda handle: item)
    (link_id, _), = pagination._entries(item)
    with pytest.raises(pacing.PaceLimited):
        pagination.follow_next(flow, "h", link_id)
    assert refusing.calls[0][:2] == ("fetch", "https://list.example/items?page=2")


def test_browser_read_meets_the_limiter_after_its_policy_check(home, refusing):
    write_policy(home, browser_fetch={"mode": "on-wall"})
    before = len(browser_fetch._reads)
    with pytest.raises(pacing.PaceLimited):
        browser_fetch.read_page("https://walled.example/")
    assert refusing.calls == [("fetch", "https://walled.example/", None)]
    assert len(browser_fetch._reads) == before
    with pytest.raises(egress_policy.EgressDenied):
        browser_fetch.read_page("https://walled.example/?m=" + EMAIL)
    assert len(refusing.calls) == 1


def test_keyed_api_call_is_counted_once_as_a_search(pacer, home):
    pacer_calls = []
    with pacing.counted():
        pacing.FetchPace().hop("https://api.search.brave.com/res/v1/web/search?q=x", PUBLIC_ADDRESS)
        pacer_calls.append(state_file().exists())
    assert pacer_calls == [False]


def test_every_outbound_transport_lives_in_a_paced_module():
    """A new route that opens its own connection fails here until it is paced."""
    makers = {"Client": "httpx client", "create_connection": "raw socket", "DDGS": "search engine",
              "sync_playwright": "browser", "async_playwright": "browser", "urlopen": "urllib"}
    found = {}
    for path in (ROOT / "src/siftfetch").glob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8-sig"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                name = getattr(node.func, "attr", None) or getattr(node.func, "id", None)
                if name == "Client" and getattr(getattr(node.func, "value", None), "id", None) != "httpx":
                    continue  # an in-memory MCP client (host_flow) opens no connection
                if name in makers:
                    found.setdefault(path.name, set()).add(name)
    # fetcher paces every hop; search paces every engine; browser_fetch paces each read;
    # egress_proxy carries only a paced browser read's sub-requests, and live_navigation is offline.
    assert found == {"fetcher.py": {"Client"}, "search.py": {"DDGS"}, "browser_fetch.py": {"sync_playwright"},
                     "egress_proxy.py": {"create_connection"}, "live_navigation.py": {"async_playwright"}}
    for module, call in (("fetcher.py", "pace.hop("), ("browser_fetch.py", "pacing.fetch_slot("),
                         ("search.py", "pacing.search_slot(")):
        assert call in (ROOT / "src/siftfetch" / module).read_text(encoding="utf-8")


# --- search ----------------------------------------------------------------------------------


@pytest.fixture
def engines(monkeypatch, home):
    calls = []
    behaviour = {}

    class NoNetwork:
        def __init__(self, *args, **kwargs):
            raise AssertionError("live search engine reached in a unit test")

    monkeypatch.setattr(search, "DDGS", NoNetwork)
    search._cooling.clear()

    def provider(query, limit, engine):
        calls.append(engine)
        return behaviour.get(engine, [])

    monkeypatch.setattr(search, "_provider_results", provider)
    yield calls, behaviour
    search._cooling.clear()


def test_search_skips_a_full_engine_for_the_next(engines, pacer, home):
    calls, behaviour = engines
    behaviour.update(duckduckgo=ON_TOPIC, brave=ON_TOPIC)
    limits(home, search_per_minute=1, max_wait_seconds=1)
    search.search_web(QUERY)
    results = search.search_web(QUERY)
    assert calls == ["duckduckgo", "brave"] and results[0]["engines"] == ["brave"]


def test_default_search_rotates_across_workers_before_an_engine_fills(engines, clock, pacer, home, monkeypatch):
    calls, behaviour = engines
    behaviour.update({name: ON_TOPIC for name in search.DEFAULT_ENGINES})
    for _ in range(5):
        monkeypatch.setattr(pacing, "_PACER", pacing.Pacer(clock=clock, sleep=clock.sleep))
        search.search_web(QUERY)
    assert calls == ["duckduckgo", "brave", "mojeek", "startpage", "duckduckgo"]
    assert not clock.sleeps


def test_explicit_engine_order_skips_a_short_wait_when_another_is_ready(engines, clock, pacer, home):
    calls, behaviour = engines
    behaviour.update(duckduckgo=ON_TOPIC, brave=ON_TOPIC)
    limits(home, search_per_minute=1, max_wait_seconds=5)
    order = ("brave", "duckduckgo")
    search.search_web(QUERY, engines=order)
    clock.now += 58
    search.search_web(QUERY, engines=order)
    assert calls == ["brave", "duckduckgo"] and not clock.sleeps
    search.search_web(QUERY, engines=order)
    assert calls[-1] == "brave" and 2 <= sum(clock.sleeps) < 3


def test_search_refuses_plainly_when_every_engine_is_full(engines, pacer, home):
    calls, behaviour = engines
    limits(home, search_per_minute=1, max_wait_seconds=1)
    for engine in search.DEFAULT_ENGINES:
        pacer.search(engine)
    line = tools.guarded(lambda: tools.search_web_sync(QUERY), "Search")
    assert calls == []
    assert line.startswith("Search failed (pace_limited): SiftFetch's request pace limit is reached: "
                           "1 search on one search engine in the last minute (limit 1 a minute)")
    assert pacing.STEERING in line


def test_search_stops_at_a_full_overall_pace(engines, pacer, home):
    calls, behaviour = engines
    limits(home, overall_per_minute=1, max_wait_seconds=1)
    pacer.fetch("https://example.org/")
    with pytest.raises(pacing.PaceLimited) as caught:
        search.search_web(QUERY)
    assert caught.value.limit == "overall" and calls == []


def test_search_checks_the_policy_before_the_limiter(engines, refusing):
    with pytest.raises(egress_policy.EgressDenied):
        search.search_web("contact " + EMAIL)
    assert refusing.calls == []


def test_mcp_search_returns_the_failure_line(engines, refusing):
    line = asyncio.run(server.search_web(QUERY))
    assert isinstance(line, str) and line.startswith("Search failed (pace_limited): ")
    assert [call[0] for call in refusing.calls] == ["search"] * len(search.DEFAULT_ENGINES)


def test_keyed_provider_takes_a_day_slot_and_its_api_call_is_not_counted_again(engines, pacer, home,
                                                                                monkeypatch):
    calls, behaviour = engines
    behaviour.update(duckduckgo=ON_TOPIC)
    limits(home, keyed_search_per_day=1)
    (home / egress_policy.SEARCH_API_FILE).write_text(json.dumps(
        {"version": 1, "providers": {"brave_api": {"key": "TESTKEY0123456789"}}}), encoding="utf-8")
    egress_policy._cached = None
    inside = []

    def brave(query, limit, key):
        inside.append(pacing._counted.get())
        return [{"title": row["title"], "href": row["href"], "body": row["body"]} for row in ON_TOPIC]

    monkeypatch.setitem(search_providers.PROVIDERS, "brave_api", brave)
    assert search.search_web(QUERY, engines=("brave_api", "duckduckgo"))[0]["engines"] == ["brave_api"]
    assert search.search_web(QUERY, engines=("brave_api", "duckduckgo"))[0]["engines"] == ["duckduckgo"]
    assert inside == [True]
    assert stored()["keyed"] == {"brave_api": 1}
    assert "site:brave.com" not in stored()["events"]


def test_search_rows_carry_a_note_at_half_a_limit_and_nothing_below(engines, pacer, home):
    calls, behaviour = engines
    behaviour.update(duckduckgo=ON_TOPIC)
    limits(home, search_per_minute=4)
    first = tools.search_web_sync(QUERY)
    assert all("pacing_note" not in row for row in first)
    second = tools.search_web_sync(QUERY)
    assert second[0]["pacing_note"].startswith("PACE: 2 of 4 searches on one search engine")
    assert all("pacing_note" not in row for row in second[1:])


# --- tool results ---------------------------------------------------------------------------


def paced_loopback(monkeypatch):
    """Count the loopback server like a public site."""
    monkeypatch.setattr(pacing, "_exempt", lambda url, address=None: False)


def test_fetch_url_puts_the_note_in_the_header_not_the_content(local, pacer, home, monkeypatch):
    paced_loopback(monkeypatch)
    port = int(local.rsplit(":", 1)[1])
    write_policy(home, pacing={"site_per_minute": 2},
                 local_endpoints=[{"scheme": "http", "host": "127.0.0.1", "port": port, "service": "test",
                                   "allowed_ops": ["fetch"]}])
    lines = tools.fetch_url_sync(local + "/page").split("\n")
    assert lines[1].startswith("source=")
    assert lines[2].startswith("PACE: 1 of 2 requests to this site in the last minute")
    assert sum(line.startswith("PACE:") for line in lines) == 1


def test_fetch_url_is_delayed_then_refused_with_the_failure_line(local, pacer, clock, home, monkeypatch):
    paced_loopback(monkeypatch)
    port = int(local.rsplit(":", 1)[1])
    write_policy(home, pacing={"site_per_minute": 1, "max_wait_seconds": 5},
                 local_endpoints=[{"scheme": "http", "host": "127.0.0.1", "port": port, "service": "test",
                                   "allowed_ops": ["fetch"]}])
    tools.fetch_url_sync(local + "/a")
    clock.now += 57
    tools.fetch_url_sync(local + "/b")  # waited about 3 s for the slot
    assert len(clock.sleeps) == 1
    line = asyncio.run(server.fetch_url(local + "/c"))
    assert line.startswith("Fetch failed (pace_limited): SiftFetch's request pace limit is reached: "
                           "1 request to this site in the last minute (limit 1 a minute)")
    assert "Try again in about" in line and pacing.STEERING in line
    assert _Handler.seen == ["/a", "/b"]


def test_fetch_and_save_adds_the_note_as_a_new_key_only(local, pacer, home, monkeypatch):
    paced_loopback(monkeypatch)
    port = int(local.rsplit(":", 1)[1])
    write_policy(home, pacing={"site_per_minute": 2},
                 local_endpoints=[{"scheme": "http", "host": "127.0.0.1", "port": port, "service": "test",
                                   "allowed_ops": ["fetch"]}])
    result = tools.fetch_and_save_sync(local + "/page", "pace-test")
    assert result["status"] == "saved" and result["pacing_note"].startswith("PACE: 1 of 2")


def test_alternate_sources_stop_at_a_full_pace(monkeypatch):
    calls = []

    class Thin(str):
        thin_page = True

    def fake_fetch(url, browser="none", session_kind="unattended"):
        calls.append(url)
        if len(calls) == 1:
            return SimpleNamespace(text="<html></html>", status_code=200, headers={}, content=b"<html></html>",
                                   extensions={})
        raise site_full()

    monkeypatch.setattr(tools, "fetch", fake_fetch)
    monkeypatch.setattr(tools, "_browser_wanted", lambda url, walled: False)
    monkeypatch.setattr(tools, "clean_html", lambda *a, **k: Thin("thin"))
    monkeypatch.setattr(tools, "alternate_source_urls", lambda url: [url + ".md", url + ".txt", url + ".json"])
    text, _ = tools.fetch_url_raw("https://docs.example/page")
    assert len(calls) == 2 and "(PaceLimited)" in text


def test_pace_limited_is_a_network_error_for_library_callers():
    assert pacing.PaceLimited in tools.NETWORK_ERRORS
    assert tools.network_failure(site_full(), "Fetch").startswith("Fetch failed (pace_limited): ")


def test_tool_descriptions_steer_to_paced_research():
    tools_by_name = {tool.name: tool for tool in asyncio.run(server.mcp.list_tools())}
    for name in ("search_web", "fetch_url", "fetch_page_views", "fetch_and_save"):
        assert "paced" in tools_by_name[name].description


def test_waits_use_the_injected_clock_only(pacer, clock, home):
    limits(home, site_per_minute=1, max_wait_seconds=30)
    pacer.fetch("https://example.org/")
    clock.now += 45
    started = time.monotonic()
    pacer.fetch("https://example.org/")
    assert time.monotonic() - started < 1.0 and 15 < clock.sleeps[0] < 15.1
