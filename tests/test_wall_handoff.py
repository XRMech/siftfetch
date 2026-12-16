"""Bot walls handed to the owner: the agent is answered at once, the window waits, the site resumes.

No browser is launched: a stand-in Playwright plays the page, and an event plays the owner.
Waits are shortened, and every wait in a test has a deadline that fails it.
"""

import json
import sys
import threading
import time
import types

import pytest

from siftfetch import browser_fetch as bf
from siftfetch import egress_policy as ep
from siftfetch import tools, wall_handoff

EMAIL = "pat.example@mailhost.test"
ARTICLE = "https://docs.example/article"
OTHER = "https://docs.example/second"


class World:
    """What the stand-in browser shows, and the owner's moves."""

    def __init__(self, needs_owner):
        self.needs_owner = needs_owner
        self.cleared = threading.Event()
        self.window_closed = threading.Event()
        self.launches = 0
        self.visits = []
        self.gate = None
        self.title = "Just a moment..."
        self.has_control = True
        self.initial_status = 200
        self.settled_status = 200

    def walled(self):
        return self.needs_owner and not self.cleared.is_set()


def fake_playwright(monkeypatch, world):
    class Error(Exception):
        pass

    class Page:
        url = "about:blank"
        main_frame = object()

        def on(self, event, callback):
            assert event == "response"
            self.track_status = callback

        def respond(self, status):
            self.track_status(types.SimpleNamespace(frame=self.main_frame, status=status,
                request=types.SimpleNamespace(is_navigation_request=lambda: True)))

        def goto(self, url, **kwargs):
            if world.window_closed.is_set():
                raise Error("Target page has been closed")
            self.url = url
            world.visits.append(url)
            self.respond(world.initial_status)

        def title(self):
            return world.title if world.walled() else "Article"

        def locator(self, selector):
            return types.SimpleNamespace(count=lambda: int(world.walled() and world.has_control))

        def get_by_role(self, role, **kwargs):
            return types.SimpleNamespace(count=lambda: int(world.walled()))

        def is_closed(self):
            return world.window_closed.is_set()

        def wait_for_timeout(self, ms):
            time.sleep(0.005)

        def wait_for_load_state(self, *args, **kwargs):
            self.respond(world.settled_status)

        def evaluate(self, script, *args):
            return 100 if "outerHTML.length" in script else None

        def content(self):
            return f"<html><body><p>Read {self.url}</p></body></html>"

    class Context:
        def route(self, pattern, gate):
            world.gate = gate

        def route_web_socket(self, *args):
            pass

        def new_page(self):
            return Page()

    class Browser:
        def new_context(self, **kwargs):
            return Context()

        def close(self):
            pass

    def launch(**kwargs):
        world.launches += 1
        return Browser()

    class PW:
        chromium = types.SimpleNamespace(launch=launch)

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    class Proxy:
        launch_args = []

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

    monkeypatch.setattr(bf.egress_proxy, "EgressProxy", Proxy)
    module = types.ModuleType("playwright.sync_api")
    module.Error = Error
    module.sync_playwright = PW
    monkeypatch.setitem(sys.modules, "playwright", types.ModuleType("playwright"))
    monkeypatch.setitem(sys.modules, "playwright.sync_api", module)


class Route:
    """A request the page makes, as the browser gate sees it."""

    def __init__(self, method, url, body=None):
        self.request = types.SimpleNamespace(
            method=method, url=url, headers={}, post_data=body, resource_type="xhr",
            is_navigation_request=lambda: False, header_value=lambda name: None,
            frame=types.SimpleNamespace(url=url))
        self.outcome = None

    def continue_(self):
        self.outcome = "sent"

    def abort(self, reason):
        self.outcome = "blocked"


def until(condition, what, seconds=3.0):
    deadline = time.monotonic() + seconds
    while not condition():
        if time.monotonic() > deadline:
            pytest.fail(f"timed out waiting for {what}")
        time.sleep(0.005)


@pytest.fixture
def walls(tmp_path, monkeypatch):
    home = tmp_path / "isolated-policy"
    home.mkdir(parents=True, exist_ok=True)
    (home / "identifiers.json").write_text(json.dumps({"version": 1, "values": [
        {"label": "personal_email", "kind": "email", "value": EMAIL, "class": "exact"}]}), encoding="utf-8")
    (home / "config.json").write_text(json.dumps({"browser_fetch": {"mode": "on-wall", "window": "offscreen"}}),
                                      encoding="utf-8")
    monkeypatch.setattr(ep, "_cached", None)
    bf._reads.clear()
    monkeypatch.setattr(bf, "_CHALLENGE_WAIT_S", 0.05)
    monkeypatch.setattr(bf, "HUMAN_WAIT_S", 5.0)
    monkeypatch.setattr(bf, "SESSION_IDLE_S", 0.3)
    monkeypatch.setattr(wall_handoff, "FIRST_ANSWER_S", 3.0)
    monkeypatch.setattr(wall_handoff, "_handoffs", {})

    def start(needs_owner):
        world = World(needs_owner)
        fake_playwright(monkeypatch, world)
        return world
    yield start
    # Every window's thread must have ended before the next test.
    until(lambda: all(h.state == "closed" for h in wall_handoff._handoffs.values()), "windows to close")


def handoff():
    (only,) = wall_handoff._handoffs.values()
    return only


def test_should_return_the_page_when_the_check_clears_by_itself(walls):
    world = walls(needs_owner=False)
    page = wall_handoff.read_walled(ARTICLE)
    assert not page.challenged and ARTICLE in page.html and world.launches == 1


def test_title_alone_never_asks_the_owner_to_verify(walls):
    world = walls(needs_owner=True)
    world.has_control = False
    with pytest.raises(bf.AccessRestricted):
        wall_handoff.read_walled(ARTICLE)
    with pytest.raises(bf.AccessRestricted):
        wall_handoff.read_walled(OTHER)
    assert world.launches == 1


def test_uses_the_final_navigation_status_after_an_automatic_check(walls):
    world = walls(needs_owner=False)
    world.initial_status = 403
    assert ARTICLE in wall_handoff.read_walled(ARTICLE).html
    world.settled_status = 403
    with pytest.raises(bf.AccessRestricted):
        wall_handoff.read_walled(OTHER)


def test_visible_fetch_waits_in_the_window_showing_the_widget(walls, monkeypatch):
    world = walls(needs_owner=True)
    world.title = "Publisher"
    def owner_clicks(page, error):
        assert world.launches == 1
        world.cleared.set()
    monkeypatch.setattr(bf, "_wait_for_owner", owner_clicks)
    text, _ = tools.fetch_url_raw(ARTICLE, show_browser=True)
    assert ARTICLE in text and world.visits == [ARTICLE]


def test_widget_with_custom_title_can_reappear_on_a_second_read(walls):
    world = walls(needs_owner=False)
    wall_handoff.read_walled(ARTICLE)
    world.needs_owner = True
    world.title = "Publisher"
    with pytest.raises(bf.VerificationPending):
        wall_handoff.read_walled(OTHER)
    world.cleared.set()
    until(lambda: handoff().state == "ready", "verified second page")
    assert OTHER in wall_handoff.read_walled(OTHER).html
    assert world.visits == [ARTICLE, OTHER]


def test_should_answer_the_agent_at_once_while_the_owner_check_is_open(walls):
    world = walls(needs_owner=True)
    started = time.monotonic()
    with pytest.raises(bf.VerificationPending) as pending:
        wall_handoff.read_walled(ARTICLE)
    assert not pending.value.declined and time.monotonic() - started < 2.0
    # Another read of the site while the owner has not finished opens no second window.
    with pytest.raises(bf.VerificationPending):
        wall_handoff.read_walled(OTHER)
    assert world.launches == 1
    world.window_closed.set()


def test_coordinated_resume_reads_the_cleared_page_without_repeating_http(walls, monkeypatch):
    monkeypatch.setenv("SIFTFETCH_RESEARCH_KEY", "ab" * 32)
    monkeypatch.setattr(bf, "SESSION_IDLE_S", 1.5)
    world = walls(needs_owner=True)
    with pytest.raises(bf.VerificationPending):
        wall_handoff.read_walled(ARTICLE)
    world.cleared.set()
    until(lambda: handoff().state == "ready", "cleared research page")
    assert "Verification complete" in tools.fetch_url_sync(OTHER, mode="sources")
    assert ARTICLE in tools.fetch_url_sync(ARTICLE)
    assert world.visits == [ARTICLE]


def test_dashboard_skip_ends_the_pending_window(walls, monkeypatch):
    from siftfetch import collaboration
    monkeypatch.setenv("SIFTFETCH_RESEARCH_KEY", "ab" * 32)
    walls(needs_owner=True)
    with pytest.raises(bf.VerificationPending):
        wall_handoff.read_walled(ARTICLE)
    assert collaboration.control(handoff().ticket, "skip")
    until(lambda: handoff().state == "closed", "skipped window")
    assert handoff().declined


def test_should_queue_the_site_back_up_once_the_owner_clears_the_check(walls):
    world = walls(needs_owner=True)
    with pytest.raises(bf.VerificationPending):
        wall_handoff.read_walled(ARTICLE)
    world.cleared.set()
    until(lambda: handoff().state == "ready", "the cleared page")
    page = wall_handoff.read_walled(ARTICLE)
    assert ARTICLE in page.html and not page.challenged
    second = wall_handoff.read_walled(OTHER)
    assert OTHER in second.html
    assert world.launches == 1 and world.visits == [ARTICLE, OTHER]


def test_should_let_the_challenge_post_only_while_the_owner_works_it(walls):
    world = walls(needs_owner=True)
    with pytest.raises(bf.VerificationPending):
        wall_handoff.read_walled(ARTICLE)
    answer = Route("POST", "https://docs.example/cdn-cgi/challenge-platform/answer", "token=abc")
    world.gate(answer)
    assert answer.outcome == "sent"
    leaking = Route("POST", "https://docs.example/cdn-cgi/challenge-platform/answer", f"contact={EMAIL}")
    world.gate(leaking)
    assert leaking.outcome == "blocked"
    world.cleared.set()
    until(lambda: handoff().state == "ready", "the cleared page")
    after = Route("POST", "https://docs.example/form", "token=abc")
    world.gate(after)
    assert after.outcome == "blocked"


def test_should_not_reopen_a_window_the_owner_closed(walls):
    world = walls(needs_owner=True)
    with pytest.raises(bf.VerificationPending):
        wall_handoff.read_walled(ARTICLE)
    world.window_closed.set()
    until(lambda: handoff().state == "closed", "the window to close")
    with pytest.raises(bf.VerificationPending) as declined:
        wall_handoff.read_walled(ARTICLE)
    assert declined.value.declined and world.launches == 1


def test_should_close_a_cleared_window_after_it_sits_idle(walls):
    world = walls(needs_owner=False)
    wall_handoff.read_walled(ARTICLE)
    until(lambda: handoff().state == "closed", "the idle window to close")
    assert not handoff().declined
    wall_handoff.read_walled(OTHER)
    assert world.launches == 2


def test_should_tell_the_agent_to_carry_on_when_the_wall_is_handed_over(monkeypatch):
    def pending(url):
        raise bf.VerificationPending(wall_handoff.PENDING_MESSAGE)
    monkeypatch.setattr(tools, "site_api_urls", lambda url: [])
    monkeypatch.setattr(tools, "_browser_wanted", lambda url, walled: True)
    monkeypatch.setattr(wall_handoff, "read_walled", pending)
    text, html = tools._wall_recovery(ARTICLE, 403, 30000, 0, "content", None, "auto")
    assert text.startswith("*[BOT WALL, OWNER CHECK OPEN:") and "Carry on with other work" in text
    assert html == ""


@pytest.mark.parametrize("status", [200, 403, 429])
def test_restriction_page_moves_on_without_opening_a_browser(monkeypatch, status):
    import httpx
    body = "<h1>Access is temporarily restricted</h1><p>We detected unusual activity from your device or network.</p>"
    response = httpx.Response(status, text=body, request=httpx.Request("GET", ARTICLE))
    def denied(*args, **kwargs):
        response.raise_for_status()
        return response
    monkeypatch.setattr(tools, "fetch", denied)
    monkeypatch.setattr(tools, "_browser_wanted", lambda url, walled: walled)
    monkeypatch.setattr(wall_handoff, "read_walled", lambda url: pytest.fail("opened a browser"))
    text, html = tools.fetch_url_raw(ARTICLE)
    assert "Continue with another source" in text and html == ""
