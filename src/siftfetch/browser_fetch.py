"""Real-browser page reads for sites that block automated fetches.

Some sites answer any non-browser client with a bot challenge. This opens a
real installed browser (Edge or Chrome, through Playwright), loads the page,
waits out the challenge and returns the HTML. It reads pages only: it never
clicks, types or submits, so text on a page cannot drive it anywhere.

- **Off by default.** The owner turns it on with ``browser_fetch`` in the
  egress config (``egress_policy.browser_fetch_settings``).
- **No logins.** Every read uses a fresh, empty browser profile, so no
  cookie or session of the owner's is present.
- **Every connection goes through a local egress proxy** (``egress_proxy``),
  the browser's only route out. It checks each host, resolves it itself
  (private, loopback and link-local refused) and connects only to the
  checked address. That covers redirect hops, workers, frames and anything
  else that opens a connection.
- **Read-only browsing.** In the browser, every request's URL and headers
  are value-checked, and only GET and HEAD pass: a page read never needs to
  send data. The opt-in visible Edge search also permits a user-activated
  DuckDuckGo challenge submission. WebSockets are never connected.
- **Doesn't take over the desktop.** Playwright drives the browser over its
  debugging protocol, never the OS mouse or keyboard. The window is
  off-screen, minimized or visible, per the ``window`` setting; an agent can
  ask for a visible window on one read when the owner wants to watch.
- **Rate-limited** to ``max_per_minute`` page reads, and each read takes one
  slot of the shared request pace (``pacing``).

Headless browsers are refused by the same walls: in the author's tests,
headless Edge got through none of 9 walled sites, and a real Edge window got
through 5 of 6.
"""

from __future__ import annotations

import base64
import collections
import re
import threading
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

from siftfetch import egress_policy, egress_proxy, hidden_text, pacing
from siftfetch.egress_policy import EgressDenied

_CHALLENGE_TITLES = ("just a moment", "attention required", "please wait", "checking your browser",
                     "verify you are human", "verifying you are human", "making sure you're not a bot",
                     "one more step", "security check", "human verification", "are you a robot")
# Challenge widgets that only a bot check puts on a page. Used only after a read was walled, so a
# site's own login captcha is not mistaken for a wall on an ordinary read.
_CHALLENGE_SELECTOR = ("#challenge-form, #challenge-stage, #challenge-running, #px-captcha, "
                       "iframe[src*='captcha-delivery.com']")
_CHALLENGE_WAIT_S = 20.0
# How long a handed-off window waits for the owner to complete a bot check before it closes.
HUMAN_WAIT_S = 1800.0
_SETTLE_MS = 6_000
_NAV_TIMEOUT_MS = 45_000
_MAX_HTML_CHARS = 15_000_000  # checked in the page before content() copies it out
# Not needed to read text, and skipping them keeps a page read fast and light.
_SKIPPED_RESOURCES = frozenset({"image", "media", "font"})
# OPTIONS is left out: it can carry a body, and a read never needs one.
_READ_METHODS = frozenset({"GET", "HEAD"})
# Network paths that neither route() nor the proxy see: WebRTC (UDP, STUN to
# any address) and speculative DNS/preconnect. Closed at launch.
_CLOSED_SIDE_CHANNELS = [
    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
    "--webrtc-ip-handling-policy=disable_non_proxied_udp",
    "--disable-features=NetworkPrediction,DnsOverHttps",
    "--dns-prefetch-disable",
]

_reads: collections.deque[float] = collections.deque()
_reads_lock = threading.Lock()


class BrowserFetchUnavailable(RuntimeError):
    """Browser reads are off, rate-limited, or the browser could not start."""


class HumanVerificationIncomplete(BrowserFetchUnavailable):
    """The human verification window was closed or timed out."""


class VerificationPending(BrowserFetchUnavailable):
    """A visible window is open for the owner to complete this site's bot check; read again later.

    ``declined`` is true when the owner closed the window or it timed out recently, so no new
    window is opened for the site yet.
    """

    def __init__(self, message: str, *, declined: bool = False):
        super().__init__(message)
        self.declined = declined


@dataclass(frozen=True)
class BrowserPage:
    url: str
    html: str
    title: str
    challenged: bool  # still on a challenge page when the wait ran out
    status: int | None = None
    retry_after: str | None = None
    pdf: bytes | None = None


def _edge_document(page, url):
    """Observe the main response inside Edge. Never refetch or follow a redirect."""
    session = page.context.new_cdp_session(page)
    frame = session.send("Page.getFrameTree")["frameTree"]["frame"]["id"]
    result = {}

    def inspect(event):
        token = {"requestId": event["requestId"]}
        if event.get("frameId") != frame:
            session.send("Fetch.continueRequest", token)
            return
        try:
            if event["request"]["url"] != url.split("#", 1)[0] or result:
                result["error"] = "unexpected document navigation"
                return
            status = event.get("responseStatusCode")
            headers = {h["name"].lower(): h["value"] for h in event.get("responseHeaders", [])}
            result.update(status=status, retry_after=headers.get("retry-after"))
            if status != 200:
                return
            mime = headers.get("content-type", "").split(";")[0].strip().lower()
            if mime in ("text/html", "application/xhtml+xml"):
                session.send("Fetch.continueRequest", token)
                return
            if mime not in ("application/pdf", "application/x-pdf", "application/octet-stream", ""):
                result["error"] = "unsupported document type"
                return
            handle = session.send("Fetch.takeResponseBodyAsStream", token)["stream"]
            try:
                buf = bytearray()
                while len(buf) <= 8_000_000:
                    part = session.send("IO.read", {"handle": handle, "size": 65536})
                    buf.extend(base64.b64decode(part["data"]) if part.get("base64Encoded")
                               else part["data"].encode())
                    if len(buf) > 8_000_000:
                        break
                    if part["eof"]:
                        if buf.startswith(b"%PDF-"):
                            result["pdf"] = bytes(buf)
                        else:
                            result["error"] = "invalid PDF"
                        return
                result["error"] = "PDF exceeds 8 MB"
            finally:
                session.send("IO.close", {"handle": handle})
        except Exception:
            result["error"] = "document read failed"
        finally:
            if result.get("error") or result.get("pdf") or result.get("status") != 200:
                session.send("Fetch.failRequest", dict(token, errorReason="Aborted"))

    session.on("Fetch.requestPaused", inspect)
    session.send("Fetch.enable", {"patterns": [{"resourceType": "Document", "requestStage": "Response"}]})
    return result


def wanted(url: str, walled: bool) -> bool:
    """Whether the owner's settings call for a browser read of this URL."""
    settings = egress_policy.browser_fetch_settings()
    if settings["mode"] == "on-wall":
        return walled
    if settings["mode"] == "always-for-listed":
        host = (urlsplit(url).hostname or "").lower()
        listed = any(host == s or host.endswith("." + s) for s in settings["sites"])
        return listed or walled
    return False


def _take_rate_slot(per_minute: int) -> None:
    now = time.monotonic()
    with _reads_lock:
        while _reads and now - _reads[0] > 60:
            _reads.popleft()
        if len(_reads) >= per_minute:
            raise BrowserFetchUnavailable(
                f"browser reads are limited to {per_minute} a minute; try again shortly"
            )
        _reads.append(now)


def _window_args(window: str) -> list[str]:
    if window == "offscreen":
        return ["--window-position=-32000,-32000", "--window-size=1280,900"]
    if window == "minimized":
        return ["--start-minimized"]
    return ["--window-size=1280,900"]


def _verification_host(url):
    parsed = urlsplit(url)
    return (parsed.scheme == "https" and parsed.netloc in ("duckduckgo.com", "html.duckduckgo.com"))


def read_page(url: str, window: str | None = None, *, human_search_query: str | None = None,
              edge_document: bool = False) -> BrowserPage:
    """Load ``url`` in a real browser and return its HTML once past any challenge.

    ``window`` overrides the owner's default for this read: an agent passes
    ``"visible"`` when the owner wants to watch. On Windows 11, in every
    mode, keyboard focus stays in the window the
    owner was using, because Windows does not let a background process take
    the foreground.

    Raises:
        EgressDenied: the policy denied the page itself.
        BrowserFetchUnavailable: reads are off or rate-limited, Playwright is
            missing, or the browser failed to start or load the page.
        pacing.PaceLimited: the shared request pace stayed full past its wait bound.
    """
    return browse(url, window, human_search_query=human_search_query, edge_document=edge_document)


def check_read(url: str) -> None:
    """The checks every page read passes before it is sent: reads on, policy, pace, rate.

    Raises as ``read_page`` does.
    """
    settings = egress_policy.browser_fetch_settings()
    if settings["mode"] == "off":
        raise BrowserFetchUnavailable("browser reads are off (browser_fetch.mode)")
    decision = egress_policy.check_url(url, op="fetch", tool="browser-fetch")
    if decision.action != "allow":
        raise EgressDenied(decision)
    # One page read is one request to its site; the page's own sub-requests are not counted.
    pacing.fetch_slot(url)
    _take_rate_slot(settings["max_per_minute"])


def browse(url: str, window: str | None = None, *, human_search_query: str | None = None,
           edge_document: bool = False, handoff=None) -> BrowserPage:
    """``read_page``, plus the owner handoff ``wall_handoff`` drives.

    With ``handoff``, the window is visible, and a challenge that does not clear by itself
    is left open for the owner: ``handoff.waiting()`` is called, then the read waits up to
    ``HUMAN_WAIT_S`` with the challenge's own requests (any method, images included) let
    through, each still checked against the policy. Once the page is read it goes to
    ``handoff.deliver``, and the same window then reads further URLs that
    ``handoff.next_job(idle_seconds)`` returns (already checked by the caller) until it
    returns None. Runs on the calling thread throughout.
    """
    settings = egress_policy.browser_fetch_settings()
    if edge_document and (settings["browser"] != "msedge" or human_search_query is not None):
        raise BrowserFetchUnavailable("document mode requires Edge")
    if handoff is not None and (edge_document or human_search_query is not None):
        raise ValueError("an owner handoff is a plain page read")
    check_read(url)
    if handoff is not None:
        window = "visible"

    try:
        from playwright.sync_api import Error as PlaywrightError
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        raise BrowserFetchUnavailable("playwright is not installed") from exc

    interactive = human_search_query is not None
    if interactive:
        from urllib.parse import urlencode
        expected = "https://html.duckduckgo.com/html/?" + urlencode({"q": human_search_query})
        if url != expected or window != "visible" or settings["browser"] != "msedge":
            raise BrowserFetchUnavailable("human verification requires a visible Edge search")
    waiting_for_human = False

    def gate(route) -> None:
        request = route.request
        if edge_document and request.is_navigation_request() and request.url != url.split("#", 1)[0]:
            route.abort("blockedbyclient")
            return
        # While the owner works a handed-off bot check, its puzzle images and answers must reach
        # the provider. Each request is still value-checked below.
        owner_check = waiting_for_human and handoff is not None
        challenge_image = owner_check or (interactive and request.resource_type == "image"
                                          and _verification_host(request.url)
                                          and urlsplit(request.url).path.startswith("/assets/anomaly/"))
        if request.resource_type in _SKIPPED_RESOURCES and not challenge_image:
            route.abort("blockedbyclient")
            return
        if request.url.startswith(("data:", "blob:")):
            route.continue_()
            return
        # Chromium supplies Sec-Fetch-User on user-activated navigations.
        # This exception covers only the provider's challenge form during a visible handoff.
        human_submit = (waiting_for_human and request.method.upper() == "POST"
                        and request.is_navigation_request() and _verification_host(request.url)
                        and urlsplit(request.url).path == "/anomaly.js"
                        and _verification_host(request.frame.url)
                        and request.header_value("sec-fetch-user") == "?1")
        if request.method.upper() not in _READ_METHODS and not human_submit and not owner_check:
            route.abort("blockedbyclient")
            return
        headers = [(f"header:{k}", v) for k, v in request.headers.items()]
        body = request.post_data
        if body:
            headers.append(("body", body))
        checked = egress_policy.check_url(request.url, op="fetch", tool="browser-fetch",
                                          extra=headers)
        if checked.action == "allow":
            route.continue_()
        else:
            route.abort("blockedbyclient")

    def gate_socket(ws) -> None:
        # Never connect_to_server(): the socket then never reaches the network,
        # and its messages have nowhere to go. (Calling ws.close() here
        # deadlocks the sync API.)
        return

    try:
        with egress_proxy.EgressProxy() as proxy, sync_playwright() as pw:
            browser = pw.chromium.launch(
                channel=settings["browser"],
                headless=False,
                args=_window_args(window if window in egress_policy.BROWSER_WINDOWS
                                  else settings["window"])
                + _CLOSED_SIDE_CHANNELS + proxy.launch_args,
            )
            try:
                # Fresh profile: no logins. Service workers are blocked because
                # their requests bypass route().
                context = browser.new_context(service_workers="block")
                context.route("**/*", gate)
                context.route_web_socket(re.compile(".*"), gate_socket)
                page = context.new_page()
                document = _edge_document(page, url) if edge_document else {}
                try:
                    page.goto(url, wait_until="domcontentloaded", timeout=_NAV_TIMEOUT_MS)
                except PlaywrightError:
                    if not document.get("status") or document.get("error") or (
                            document["status"] == 200 and not document.get("pdf")):
                        raise
                if edge_document:
                    if document.get("error") or not document.get("status"):
                        raise BrowserFetchUnavailable("unverified document")
                    if document.get("pdf") or document["status"] != 200:
                        return BrowserPage(url, "", "", False, **document)
                _wait_out_challenge(page, PlaywrightError)
                if handoff is not None and _walled(page, PlaywrightError):
                    waiting_for_human = True
                    handoff.waiting()
                    _wait_for_owner(page, PlaywrightError)
                    waiting_for_human = False
                if interactive:
                    challenge = page.locator('[data-testid="anomaly-modal"], #challenge-form')
                    if challenge.count():
                        waiting_for_human = True
                        deadline = time.monotonic() + 300
                        retried = False
                        while time.monotonic() < deadline:
                            if not _verification_host(page.url):
                                raise BrowserFetchUnavailable("left the verification provider")
                            if (not challenge.count() and page.locator("a.result__a").count()):
                                break
                            if not retried and not challenge.count() and urlsplit(page.url).path == "/anomaly.js":
                                # Some challenge responses acknowledge the submission without returning results.
                                page.goto(url, wait_until="domcontentloaded", timeout=_NAV_TIMEOUT_MS)
                                retried = True
                            page.wait_for_timeout(500)
                        else:
                            raise HumanVerificationIncomplete("human verification timed out")
                        waiting_for_human = False
                    query_field = page.locator('input[name="q"]')
                    if (not _verification_host(page.url) or not query_field.count()
                            or query_field.first.input_value() != human_search_query):
                        raise BrowserFetchUnavailable("search result query was not verified")
                if edge_document and (document.get("error") or page.url != url):
                    raise BrowserFetchUnavailable("unexpected document navigation")
                result = _capture(page, document, PlaywrightError)
                if handoff is None:
                    return result
                handoff.deliver(result)
                _serve(page, handoff, PlaywrightError)
                return result
            finally:
                browser.close()
    except PlaywrightError as exc:
        if waiting_for_human:
            raise HumanVerificationIncomplete("human verification interrupted") from exc
        raise BrowserFetchUnavailable(f"browser read failed: {exc}") from exc


def _wait_out_challenge(page, playwright_error) -> None:
    """Give a challenge that clears by itself in a real browser its time, then let the page settle."""
    deadline = time.monotonic() + _CHALLENGE_WAIT_S
    while (page.title().lower().startswith(_CHALLENGE_TITLES)
           and time.monotonic() < deadline):
        page.wait_for_timeout(1_000)
    try:
        page.wait_for_load_state("networkidle", timeout=_SETTLE_MS)
    except playwright_error:
        pass  # busy pages never go idle; what has rendered is enough


def _walled(page, playwright_error) -> bool:
    """Whether the page still shows a bot check (its title or a challenge widget)."""
    if page.is_closed():
        raise HumanVerificationIncomplete("the verification window was closed")
    try:
        return (page.title().lower().startswith(_CHALLENGE_TITLES)
                or page.locator(_CHALLENGE_SELECTOR).count() > 0)
    except playwright_error:
        if page.is_closed():
            raise HumanVerificationIncomplete("the verification window was closed") from None
        return True  # mid-navigation: the check is still going on


def _wait_for_owner(page, playwright_error) -> None:
    """Hold the window open until the owner clears the check, the window closes or time runs out."""
    deadline = time.monotonic() + HUMAN_WAIT_S
    while _walled(page, playwright_error):
        if time.monotonic() >= deadline:
            raise HumanVerificationIncomplete("human verification timed out")
        page.wait_for_timeout(1_000)
    try:
        page.wait_for_load_state("networkidle", timeout=_SETTLE_MS)
    except playwright_error:
        pass


def _capture(page, document: dict, playwright_error) -> BrowserPage:
    """The page as it stands, size-checked, with hidden text tagged."""
    too_big = BrowserFetchUnavailable(
        f"the page passed {_MAX_HTML_CHARS // 1_000_000} MB of HTML; not read")
    # Measured in the page first, before anything copies it out.
    if page.evaluate("document.documentElement.outerHTML.length") > _MAX_HTML_CHARS:
        raise too_big
    try:
        # Tag text the reader can't see, using the browser's final
        # computed styles; hidden_text reads the tags.
        page.evaluate(hidden_text.BROWSER_SCRIPT, hidden_text.BROWSER_ATTR)
    except playwright_error:
        pass  # static detection still runs on the HTML
    title = page.title()
    html = page.content()
    # Again in bytes: the page's scripts can grow it in between.
    if len(html.encode("utf-8")) > _MAX_HTML_CHARS:
        raise too_big
    return BrowserPage(
        url=page.url,
        html=html,
        title=title,
        challenged=title.lower().startswith(_CHALLENGE_TITLES),
        **document,
    )


# A window the owner cleared stays open this long after its last read, so further pages of the
# site are read with the clearance instead of meeting the check again.
SESSION_IDLE_S = 600.0


def _serve(page, handoff, playwright_error) -> None:
    """Read each further URL the handoff passes, in the cleared window, until it has none.

    A failure on one URL goes to that URL's caller; a closed window ends the session.
    """
    while (url := handoff.next_job(SESSION_IDLE_S)) is not None:
        try:
            page.goto(url, wait_until="domcontentloaded", timeout=_NAV_TIMEOUT_MS)
            _wait_out_challenge(page, playwright_error)
            handoff.deliver(_capture(page, {}, playwright_error))
        except BrowserFetchUnavailable as exc:
            handoff.deliver(exc)
        except playwright_error as exc:
            if page.is_closed():
                raise
            handoff.deliver(BrowserFetchUnavailable(f"browser read failed: {exc}"))
