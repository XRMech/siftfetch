"""Synthetic pages and temporary research groups only."""
from concurrent.futures import ThreadPoolExecutor
import subprocess
import sys

import httpx
import pytest

from siftfetch import collaboration as group, egress_policy, fetcher, mcp_navigation, settings_ui, tools

URL = "https://pages.example/article"


@pytest.fixture
def shared(tmp_path, monkeypatch):
    monkeypatch.setenv("SIFTFETCH_RESEARCH_KEY", "ab" * 32)
    monkeypatch.setenv("SIFTFETCH_HOME", str(tmp_path))
    (tmp_path / "identifiers.json").write_text('{"version":1,"values":[]}')
    (tmp_path / "config.json").write_text('{"blocked_domains":["blocked.example"]}')
    monkeypatch.setattr(egress_policy, "resolve_public", lambda *_: ["93.184.216.34"])
    seen = []
    headers = {"content-type": "text/html", "cache-control": "public, max-age=60"}
    body = "<main>" + "Research findings. " * 80 + "<details><summary>Table</summary>Value 42</details></main>"

    def serve(transport, request):
        seen.append(request.url)
        return httpx.Response(200, headers=headers, stream=httpx.ByteStream(body.encode()))

    monkeypatch.setattr(fetcher._PinnedTransport, "handle_request", serve)
    return seen, headers


def test_concurrent_reads_and_navigation_share_only_public_html(shared):
    seen, _ = shared
    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(tools.fetch_url_sync, [URL, URL]))
    assert len(seen) == 1
    assert all("[UNTRUSTED WEB CONTENT" in result and "Research findings" in result for result in results)
    assert sum("Reused public HTML" in result for result in results) == 1
    listing = mcp_navigation.navigate_once(URL, "panels")
    assert listing["control_count"] == 1
    selected = mcp_navigation.navigate_once(URL, "panels", [1])
    assert "Value 42" in str(selected) and len(seen) == 1
    assert "Research findings" not in str(group.dashboard())
    assert "/article" not in str(group.dashboard())


@pytest.mark.parametrize("header", [{"cache-control": "private"}, {"cache-control": "public, no-store"},
                                    {"cache-control": "public, max-age=0"}, {"vary": "Cookie"},
                                    {"set-cookie": "test=1"}, {"cache-control": "public", "age": "80"},
                                    {"date": "Sun, 06 Nov 1994 08:49:37 GMT"}])
def test_private_and_stale_html_never_reused(shared, header):
    seen, headers = shared
    headers.update(header)
    for _ in range(2):
        tools.fetch_url_sync(URL)
    assert len(seen) == 2


def test_isolation_and_tamper_detection(shared, monkeypatch):
    seen, _ = shared
    tools.fetch_url_sync(URL)
    monkeypatch.setenv("SIFTFETCH_RESEARCH_KEY", "cd" * 32)
    tools.fetch_url_sync(URL)
    assert len(seen) == 2
    path, _ = group._paths(group._key())
    path.write_bytes(b"forged page")
    assert "unavailable" in tools.fetch_url_sync(URL)
    assert group.dashboard()["mode"] == "unavailable"
    monkeypatch.delenv("SIFTFETCH_RESEARCH_KEY")
    tools.fetch_url_sync(URL)
    assert len(seen) == 3


def test_reviewed_actions_require_a_fresh_inventory(shared):
    from siftfetch import mcp_images
    seen, _ = shared
    tools.fetch_url_sync(URL)
    mcp_images.page_images(URL)
    assert len(seen) == 2
    with pytest.raises(ValueError):
        mcp_navigation.navigate_once(URL, "next", [1], URL + "/next")
    assert len(seen) == 3
    tools.fetch_url_sync(URL)
    assert len(seen) == 3


def test_expired_capture_and_denied_destination_are_not_replayed(shared, monkeypatch):
    seen, _ = shared
    tools.fetch_url_sync(URL)
    with group._transaction() as records:
        page = next(key for key in records if key.startswith("page:"))
        records[page] = dict(records[page], until=0)
    tools.fetch_url_sync(URL)
    assert len(seen) == 2
    monkeypatch.setattr(egress_policy, "blocked_domain", lambda host: True)
    with pytest.raises(egress_policy.EgressDenied):
        tools.fetch_url_sync(URL)
    assert len(seen) == 2


def test_rate_limit_stops_other_urls_and_browser_retries(shared, monkeypatch):
    calls = []

    def refuse(url, **kwargs):
        calls.append(url)
        httpx.Response(429, request=httpx.Request("GET", url), headers={"Retry-After": "120"}).raise_for_status()

    monkeypatch.setattr(tools, "fetch", refuse)
    assert "Wait 120 seconds" in tools.fetch_url_sync(URL)
    assert "Rate limited" in tools.fetch_url_sync(URL + "/other")
    assert calls == [URL]
    assert group.dashboard()["rows"][0]["status"] == "limited"


def test_ticket_ownership_and_dashboard_actions(shared):
    site = "site:pages.example"
    ticket = group.reserve_window(site)
    assert group.reserve_window(site) == "opening"
    group.window(site, ticket, "waiting")
    assert not group.control("wrong", "skip")
    assert settings_ui._verification(None, {"id": ticket, "action": "open", "url": URL}) is None
    assert settings_ui._verification(None, {"id": ticket, "action": "focus"})["accepted"]
    assert group.window(site, ticket, "poll") == "focus"
    assert group.window(site, ticket, "poll") is None
    assert group.control(ticket, "skip")
    group.window(site, ticket, "declined")
    assert not group.control(ticket, "focus")
    assert group.reserve_window(site) == "declined"


def test_short_windows_file_lock_does_not_duplicate_a_fetch(shared, monkeypatch):
    seen, _ = shared
    replace = group.os.replace
    attempts = []

    def briefly_busy(source, destination):
        if destination.suffix == ".dat":
            attempts.append(destination)
            if len(attempts) == 1:
                raise PermissionError("Temporary lock")
        return replace(source, destination)

    monkeypatch.setattr(group.os, "replace", briefly_busy)
    tools.fetch_url_sync(URL)
    assert "Reused public HTML" in tools.fetch_url_sync(URL)
    assert len(seen) == 1 and len(attempts) >= 3


def test_second_process_reuses_page_and_cannot_open_another_window(shared):
    tools.fetch_url_sync(URL)
    ticket = group.reserve_window("site:pages.example")
    group.window("site:pages.example", ticket, "waiting")
    code = """
from siftfetch import collaboration, tools
def offline(*args, **kwargs):
    raise AssertionError("Unexpected network read")
tools.fetch = offline
assert "Reused public HTML" in tools.fetch_url_sync("https://pages.example/article")
assert collaboration.reserve_window("site:pages.example") == "waiting"
row = next(row for row in collaboration.dashboard()["rows"] if row["status"] == "waiting")
assert collaboration.control(row["id"], "focus")
"""
    subprocess.run([sys.executable, "-c", code], check=True, timeout=30)
    assert group.window("site:pages.example", ticket, "poll") == "focus"


def test_sources_are_local_and_guarded(shared, monkeypatch):
    seen, _ = shared
    result = tools.fetch_url_sync("https://doi.org/10.1234/abc", mode="sources")
    assert "api.crossref.org/works/10.1234/abc" in result and "OpenAlex" in result
    assert "arxiv.org/pdf/2412.01234" in tools.fetch_url_sync("https://arxiv.org/abs/2412.01234", mode="sources")
    monkeypatch.setattr(egress_policy, "contact_alias", lambda: "synthetic@example.test")
    candidates = tools.fetch_url_sync("https://pubmed.ncbi.nlm.nih.gov/123/", mode="sources")
    assert "Europe PMC" in candidates and "synthetic@" not in candidates
    assert "synthetic@" not in tools.fetch_url_sync("https://dl.acm.org/doi/10.1234/abc", mode="sources")
    with pytest.raises(egress_policy.EgressDenied):
        tools.fetch_url_sync("https://blocked.example/", mode="sources")
    assert not seen


def test_local_dependency_diagnostic_contains_no_request_payload(shared, monkeypatch):
    from siftfetch import browser_fetch
    page = browser_fetch.BrowserPage(URL, "<main>Reading</main>", "Article", False,
                                     blocked_dependencies=("refused by outbound policy",))
    monkeypatch.setattr(browser_fetch, "read_page", lambda *args, **kwargs: page)
    result = tools.fetch_url_sync(URL, show_browser=True)
    assert "blocked locally" in result and "refused by outbound policy" in result
    assert group.dashboard()["rows"][0]["status"] == "policy"


def test_authentication_is_not_a_browser_challenge(shared, monkeypatch):
    def denied(url, **kwargs):
        httpx.Response(401, request=httpx.Request("GET", url)).raise_for_status()
    monkeypatch.setattr(tools, "fetch", denied)
    assert "Authentication required" in tools.fetch_url_sync(URL)
    assert group.dashboard()["rows"][0]["status"] == "login"
