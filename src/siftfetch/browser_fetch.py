"""Real-browser page reads for sites that block automated fetches.

Some sites answer any non-browser client with a bot challenge. This opens a
real installed browser (Edge or Chrome, through Playwright), loads the page,
waits out the challenge and returns the HTML. It reads pages only: it never
clicks, types or submits, so text on a page cannot drive it anywhere.

- **Off by default.** The owner turns it on with ``browser_fetch`` in the
  egress config (``egress_policy.browser_fetch_settings``).
- **Anonymous by default.** An explicit attended research read can use the
  dedicated Edge profile for one owner-listed HTTPS origin.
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
_CHALLENGE_SELECTOR = (
    "iframe[src^='https://challenges.cloudflare.com/']:visible, "
    "iframe[src*='captcha-delivery.com']:visible, iframe[src*='/recaptcha/api2/anchor']:visible, "
    "iframe[src*='/recaptcha/enterprise/anchor']:visible, iframe[src*='hcaptcha.com/'][src*='checkbox']:visible, "
    "#px-captcha iframe:visible, #px-captcha button:visible, #px-captcha [role=button]:visible, .cf-turnstile:visible, "
    "#challenge-form input[type=checkbox]:visible, #challenge-form button:visible"
)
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


class AccessRestricted(BrowserFetchUnavailable):
    """The site refused the read and offered no interactive check."""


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
    blocked_dependencies: tuple[str, ...] = ()


def _edge_document(page, url, *, assisted=False, owner_waiting=lambda: False):
    """Observe the main response inside Edge. Never refetch or follow a redirect."""
    session = page.context.new_cdp_session(page)
    frame = session.send("Page.getFrameTree")["frameTree"]["frame"]["id"]
    result = {}
    reloaded = False

    def inspect(event):
        nonlocal reloaded
        token = {"requestId": event["requestId"]}
        if event.get("frameId") != frame:
            session.send("Fetch.continueRequest", token)
            return
        try:
            if event["request"]["url"] != url.split("#", 1)[0] or (result and (
                    not assisted or reloaded or not owner_waiting() or result.get("error"))):
                result["error"] = "unexpected document navigation"
                return
            if result:
                # One same-URL response after an attended check. Grade its status afresh.
                reloaded = True
                result.clear()
            status = event.get("responseStatusCode")
            headers = {h["name"].lower(): h["value"] for h in event.get("responseHeaders", [])}
            result.update(status=status, retry_after=headers.get("retry-after"))
            mime = headers.get("content-type", "").split(";")[0].strip().lower()
            if status != 200:
                if (assisted and not reloaded and status in (403, 503) and "retry-after" not in headers
                        and mime in ("text/html", "application/xhtml+xml")):
                    # Permit rendering a verification control, never return this body.
                    result["check_only"] = True
                    session.send("Fetch.continueRequest", token)
                return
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
            if result.get("error") or result.get("pdf") or (
                    result.get("status") != 200 and not result.get("check_only")):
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


def _research_profile():
    profile = egress_policy.policy_dir() / "edge-research"
    if profile.resolve() == profile.absolute() and (profile / "Local State").is_file():
        return profile
    return None


def read_page(url: str, window: str | None = None, *, human_search_query: str | None = None,
              edge_document: bool = False, owner_check_seconds: int = 0) -> BrowserPage:
    """Load ``url`` in a real browser and return its HTML once past any challenge.

    ``window`` overrides the owner's default for this read: an agent passes
    ``"visible"`` when the owner wants to watch. On Windows 11, in every
    mode, keyboard focus stays in the window the
    owner was using, because Windows does not let a background process take
    the foreground.

    For Edge documents, a positive owner_check_seconds reveals the fresh window
    on an interactive check. Refused bodies are never returned.

    Raises:
        EgressDenied: the policy denied the page itself.
        BrowserFetchUnavailable: reads are off or rate-limited, Playwright is
            missing, or the browser failed to start or load the page.
        pacing.PaceLimited: the shared request pace stayed full past its wait bound.
    """
    return browse(url, window, human_search_query=human_search_query, edge_document=edge_document,
                  owner_check_seconds=owner_check_seconds)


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
           edge_document: bool = False, handoff=None, research_session: str | None = None,
           owner_check_seconds: int = 0) -> BrowserPage:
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
    research = research_session is not None
    origin = None
    if research:
        if edge_document or handoff is not None or human_search_query is not None:
            raise ValueError("the research profile is only for an attended page read")
        parts = urlsplit(url)
        if (settings["browser"] != "msedge" or research_session != "attended"
                or parts.scheme != "https" or not egress_policy.cookie_origin_allowed(url)):
            raise BrowserFetchUnavailable(
                "The Edge research profile needs an attended session and an HTTPS site in cookie_origins.")
        origin = (parts.scheme, parts.hostname, parts.port or 443)
        profile = _research_profile()
        if profile is None:
            raise BrowserFetchUnavailable("Set up the dedicated Edge research profile before reading with it.")
        window = "visible"
    if (type(owner_check_seconds) is not int or not 0 <= owner_check_seconds <= HUMAN_WAIT_S
            or (owner_check_seconds and not edge_document)):
        raise ValueError("invalid Edge document verification wait")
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
    visible_read = bool(owner_check_seconds) or (
        not interactive and not edge_document and not research and handoff is None
        and (window or settings["window"]) == "visible")
    if interactive:
        from urllib.parse import urlencode
        expected = "https://html.duckduckgo.com/html/?" + urlencode({"q": human_search_query})
        if url != expected or window != "visible" or settings["browser"] != "msedge":
            raise BrowserFetchUnavailable("human verification requires a visible Edge search")
    waiting_for_human = False
    blocked_dependencies = set()

    def gate(route) -> None:
        request = route.request
        # While the owner works a handed-off bot check, its puzzle images and answers must reach
        # the provider. Each request is still value-checked below.
        owner_check = waiting_for_human and handoff is not None
        challenge_target = urlsplit(request.url)
        cloudflare_check = (
            (handoff is not None or research or visible_read) and challenge_target.scheme == "https"
            and challenge_target.path.startswith("/cdn-cgi/challenge-platform/")
            and (challenge_target.netloc == "challenges.cloudflare.com"
                 or challenge_target.netloc == urlsplit(url).netloc)
        )
        if edge_document and request.is_navigation_request() and request.url != url.split("#", 1)[0]:
            if not (owner_check_seconds and cloudflare_check and request.frame != page.main_frame):
                route.abort("blockedbyclient")
                return
        if research:
            target = urlsplit(request.url)
            if ((target.scheme, target.hostname, target.port or 443) != origin
                    or not egress_policy.cookie_origin_allowed(request.url)):
                blocked_dependencies.add("outside the approved sign-in origin")
                route.abort("blockedbyclient")
                return
        challenge_image = owner_check or cloudflare_check or (interactive and request.resource_type == "image"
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
        if visible_read and waiting_for_human and request.method.upper() == "POST":
            human_submit = (request.is_navigation_request() and challenge_target.scheme == "https"
                            and challenge_target.netloc == urlsplit(url).netloc
                            and request.header_value("sec-fetch-user") == "?1")
        if (request.method.upper() not in _READ_METHODS and not human_submit and not owner_check
                and not (cloudflare_check and (not edge_document or waiting_for_human)
                         and request.method.upper() == "POST")):
            blocked_dependencies.add("outside read-only request methods")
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
            blocked_dependencies.add("refused by outbound policy")
            route.abort("blockedbyclient")

    def gate_socket(ws) -> None:
        # Never connect_to_server(): the socket then never reaches the network,
        # and its messages have nowhere to go. (Calling ws.close() here
        # deadlocks the sync API.)
        return

    try:
        proxy_context = egress_proxy.EgressProxy(offline=True, origin=origin) if research else egress_proxy.EgressProxy()
        with proxy_context as proxy, sync_playwright() as pw:
            args = _window_args(window if window in egress_policy.BROWSER_WINDOWS else settings["window"])
            options = dict(channel=settings["browser"], headless=False,
                           args=args + _CLOSED_SIDE_CHANNELS + proxy.launch_args)
            if research:
                context = pw.chromium.launch_persistent_context(
                    str(profile), service_workers="block",
                    accept_downloads=False, **options)
                browser = context
            else:
                browser = pw.chromium.launch(**options)
            try:
                if not research:
                    context = browser.new_context(service_workers="block")
                context.route("**/*", gate)
                context.route_web_socket(re.compile(".*"), gate_socket)
                page = context.new_page()
                main_status = None

                def track_status(response):
                    nonlocal main_status
                    if response.request.is_navigation_request() and response.frame == page.main_frame:
                        main_status = response.status

                if not edge_document and not interactive:
                    page.on("response", track_status)
                if research:
                    for old_page in context.pages:
                        if old_page != page:
                            old_page.close()
                    proxy.enable_research_origin()
                document = _edge_document(page, url, assisted=bool(owner_check_seconds),
                                          owner_waiting=lambda: waiting_for_human) if edge_document else {}
                try:
                    page.goto(url, wait_until="domcontentloaded", timeout=_NAV_TIMEOUT_MS)
                except PlaywrightError:
                    if not document.get("status") or document.get("error") or (
                            document["status"] == 200 and not document.get("pdf")):
                        raise
                if edge_document:
                    if document.get("error") or not document.get("status"):
                        raise BrowserFetchUnavailable("unverified document")
                    main_status = document["status"]
                    if document.get("pdf") or (main_status != 200 and not document.get("check_only")):
                        return BrowserPage(url, "", "", False, **document)

                def settle_handoff():
                    nonlocal waiting_for_human
                    if main_status == 401:
                        raise AccessRestricted("HTTP 401. Sign-in required. Ask for an attended read.")
                    if not page.locator(_CHALLENGE_SELECTOR).count():
                        _wait_out_challenge(page, PlaywrightError, watch_widget=True)
                    # In a proactive read a publisher can embed a captcha on an ordinary
                    # comment form. Only hand over a widget that gates the page itself.
                    has_verification = page.locator(_CHALLENGE_SELECTOR).count() and (
                        handoff is not None or main_status in (403, 429, 503)
                        or page.title().lower().startswith(_CHALLENGE_TITLES)
                        or page.get_by_role("heading", name=re.compile(
                            r"are you a robot|verify you are human|human verification|security check",
                            re.I)).count()
                    )
                    if has_verification:
                        if research and page.locator(
                                "iframe[src*='captcha'], [src*='challenges.cloudflare.com'], "
                                "#px-captcha iframe[src], .cf-turnstile iframe[src]"
                        ).evaluate_all("nodes => nodes.some(node => node.src && new URL(node.src).origin !== location.origin)"):
                            raise AccessRestricted(
                                "This check needs another origin. Open the dedicated research profile manually, "
                                "complete verification, close the window and retry the page.")
                        waiting_for_human = True
                        try:
                            if handoff is not None:
                                handoff.waiting()
                                _wait_for_owner(page, PlaywrightError, handoff)
                            elif owner_check_seconds:
                                _show_document_check(page)
                                _wait_for_owner(page, PlaywrightError, seconds=owner_check_seconds)
                            else:
                                _wait_for_owner(page, PlaywrightError)
                        except PlaywrightError as exc:
                            raise HumanVerificationIncomplete("human verification interrupted") from exc
                        finally:
                            waiting_for_human = False
                    elif document.get("check_only"):
                        return
                    elif main_status == 429:
                        raise AccessRestricted("HTTP 429. Site rate limit reached. Wait before retrying.")
                    elif main_status in (403, 503):
                        raise AccessRestricted("The site refused access without a verification control. Continue with another source.")
                    if page.title().lower().startswith(_CHALLENGE_TITLES):
                        raise AccessRestricted("The site offered no further verification. Continue with another source.")

                if handoff is None and not research and not visible_read:
                    _wait_out_challenge(page, PlaywrightError)
                else:
                    settle_handoff()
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
                if edge_document and document.get("status") != 200:
                    return BrowserPage(url, "", "", False, status=document.get("status"),
                                       retry_after=document.get("retry_after"))
                if research and egress_policy._origin_of(page.url) != egress_policy._origin_of(url):
                    raise BrowserFetchUnavailable("The research page left the selected origin.")
                result = _capture(page, document, PlaywrightError)
                if blocked_dependencies:
                    from dataclasses import replace
                    result = replace(result, blocked_dependencies=tuple(sorted(blocked_dependencies)))
                if handoff is None:
                    if not research and not edge_document and not interactive and not visible_read:
                        if main_status in (403, 429, 503) or (
                                "challenges.cloudflare.com" in result.html and re.search(
                                    r"verify you are human|are you a robot", result.html, re.I)):
                            if page.locator(_CHALLENGE_SELECTOR).count():
                                return BrowserPage(result.url, "", result.title, True)
                        if main_status in (403, 429, 503):
                            raise AccessRestricted("The site refused access. Continue with another source.")
                    return result
                handoff.deliver(result)
                _serve(page, handoff, PlaywrightError, settle_handoff)
                return result
            finally:
                browser.close()
    except PlaywrightError as exc:
        if research:
            raise BrowserFetchUnavailable(
                "Edge could not read the research page. Close other windows using the research profile and try again."
            ) from None
        if waiting_for_human:
            raise HumanVerificationIncomplete("human verification interrupted") from exc
        raise BrowserFetchUnavailable(f"browser read failed: {exc}") from exc


def _wait_out_challenge(page, playwright_error, *, watch_widget=False) -> None:
    """Give a challenge that clears by itself in a real browser its time, then let the page settle."""
    deadline = time.monotonic() + _CHALLENGE_WAIT_S
    while (page.title().lower().startswith(_CHALLENGE_TITLES)
           and time.monotonic() < deadline):
        if watch_widget and page.locator(_CHALLENGE_SELECTOR).count():
            return
        page.wait_for_timeout(250)
    try:
        page.wait_for_load_state("networkidle", timeout=_SETTLE_MS)
    except playwright_error:
        pass  # busy pages never go idle; what has rendered is enough


def _walled(page, playwright_error) -> bool:
    """Whether the visible verification control is still present."""
    if page.is_closed():
        raise HumanVerificationIncomplete("the verification window was closed")
    try:
        return page.locator(_CHALLENGE_SELECTOR).count() > 0
    except playwright_error:
        if page.is_closed():
            raise HumanVerificationIncomplete("the verification window was closed") from None
        return True  # mid-navigation: the check is still going on


def _show_document_check(page):
    """Reveal just this temporary Edge window, including when reads start offscreen."""
    session = page.context.new_cdp_session(page)
    try:
        window = session.send("Browser.getWindowForTarget")["windowId"]
        session.send("Browser.setWindowBounds", {"windowId": window, "bounds": {"windowState": "normal"}})
        session.send("Browser.setWindowBounds", {"windowId": window, "bounds": {"left": 40, "top": 40}})
        page.bring_to_front()
    finally:
        session.detach()


def _wait_for_owner(page, playwright_error, handoff=None, *, seconds=None) -> None:
    """Hold the window open until the owner clears the check, the window closes or time runs out."""
    deadline = time.monotonic() + (HUMAN_WAIT_S if seconds is None else seconds)
    while time.monotonic() < deadline:
        if getattr(handoff, "ticket", None):
            from siftfetch import collaboration
            command = collaboration.window(handoff.site, handoff.ticket, "poll")
            if command == "skip":
                raise HumanVerificationIncomplete("The owner skipped this source.")
            if command == "focus":
                page.bring_to_front()
        if not _walled(page, playwright_error):
            try:
                page.wait_for_load_state("networkidle", timeout=_SETTLE_MS)
            except playwright_error:
                pass
            if not _walled(page, playwright_error):
                return
        page.wait_for_timeout(500)
    raise HumanVerificationIncomplete("human verification timed out")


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
    from siftfetch.fetcher import _access_restricted
    if _access_restricted(html):
        raise AccessRestricted("The site temporarily restricted access. Continue with another source.")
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


def _serve(page, handoff, playwright_error, settle_handoff) -> None:
    """Read each further URL the handoff passes, in the cleared window, until it has none.

    A failure on one URL goes to that URL's caller; a closed window ends the session.
    """
    while (url := handoff.next_job(SESSION_IDLE_S)) is not None:
        try:
            page.goto(url, wait_until="domcontentloaded", timeout=_NAV_TIMEOUT_MS)
            settle_handoff()
            handoff.deliver(_capture(page, {}, playwright_error))
        except (AccessRestricted, HumanVerificationIncomplete):
            raise
        except BrowserFetchUnavailable as exc:
            handoff.deliver(exc)
        except playwright_error as exc:
            if page.is_closed():
                raise
            handoff.deliver(BrowserFetchUnavailable(f"browser read failed: {exc}"))
