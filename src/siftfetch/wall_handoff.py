"""Bot walls handed to the owner without holding up the agent.

When a plain fetch meets a bot wall and the owner has real-browser reads on,
``read_walled`` opens the page in a visible browser window. A check that clears
by itself returns the page as before. One that needs a person stays open for
the owner (``browser_fetch.HUMAN_WAIT_S``) while the agent gets
``VerificationPending`` at once and carries on with other work. When the owner
clears it, the page is kept for the agent's next read of the same URL, and the
window stays open (``browser_fetch.SESSION_IDLE_S`` after its last read) to read
further pages of that site with the clearance, so the site is queued back up.

One window per site (registrable domain) per process, at most ``MAX_OPEN`` at a
time; past that a walled read is the plain ``read_page``. A window the owner
closed, or one that timed out, is not reopened for that site for
``DECLINED_COOLDOWN_S``.
"""

from __future__ import annotations

import contextvars
import logging
import queue
import threading
import time

from siftfetch import browser_fetch, collaboration, egress_policy, pacing
from siftfetch.browser_fetch import BrowserFetchUnavailable, BrowserPage, VerificationPending

# Windows open for the owner at once in one process: each is a whole browser, and more than a
# few unanswered checks means the owner is away, not that more windows would help.
MAX_OPEN = 4
DECLINED_COOLDOWN_S = 900.0
# The first answer covers loading the page (45 s), the self-clearing wait (20 s) and settling (6 s).
FIRST_ANSWER_S = 90.0
# Reads queued for one cleared window. Each is one page load; a caller past this is told the
# window is busy rather than left waiting behind a long line.
MAX_QUEUED = 8

PENDING_MESSAGE = ("A visible browser window is open for the owner to complete this site's bot check. "
                   "Carry on with other work and read this URL again in a few minutes; once the owner "
                   "clears the check, the page is read from that window.")
DECLINED_MESSAGE = ("The owner closed this site's bot-check window, or it timed out, in the last "
                    f"{int(DECLINED_COOLDOWN_S // 60)} minutes; no new window is opened yet. Find the "
                    "content elsewhere or try again later.")

_log = logging.getLogger(__name__)
_lock = threading.Lock()
_handoffs: dict[str, _Handoff] = {}


class _Job:
    """One further read of a cleared site, answered by the window's thread."""

    __slots__ = ("url", "done", "result")

    def __init__(self, url: str):
        self.url = url
        self.done = threading.Event()
        self.result: BrowserPage | Exception | None = None

    def finish(self, result) -> None:
        self.result = result
        self.done.set()


class _Handoff:
    """One site's window. States: starting -> (waiting ->) ready -> closed; all changes hold ``_lock``."""

    def __init__(self, url: str):
        self.url = url
        self.site = pacing.site_key(url)
        self.ticket = None
        self.state = "starting"
        self.answered = threading.Event()
        self.outcome: BrowserPage | Exception | None = None
        self.cleared: BrowserPage | Exception | None = None
        self.jobs: queue.Queue[_Job] = queue.Queue(maxsize=MAX_QUEUED)
        self.current: _Job | None = None
        self.closed_at = 0.0
        self.declined = False
        self.restriction: browser_fetch.AccessRestricted | None = None

    # --- called on the window's thread (browser_fetch.browse) ---------------------

    def waiting(self) -> None:
        with _lock:
            self.state = "waiting"
            collaboration.window(self.site, self.ticket, "waiting")
            pending = VerificationPending(PENDING_MESSAGE)
            if self.current is not None:
                self.url = self.current.url
                self.current.finish(pending)
                self.current = None
            self.outcome = pending
            self.answered.set()

    def deliver(self, result) -> None:
        with _lock:
            collaboration.window(self.site, self.ticket, "ready")
            job, self.current = self.current, None
            if job is None:
                self.state = "ready"
                if self.answered.is_set():
                    self.cleared = result  # the owner cleared it after the first caller moved on
                else:
                    self.outcome = result
                    self.answered.set()
        if job is not None:
            job.finish(result)

    def next_job(self, idle_seconds: float) -> str | None:
        while True:
            try:
                job = self.jobs.get(timeout=idle_seconds)
            except queue.Empty:
                with _lock:
                    # Closing under the lock: a caller only queues while the state is ready.
                    if self.jobs.empty():
                        self._close(declined=False)
                        return None
                continue
            with _lock:
                self.current = job
            return job.url

    # --- internals ------------------------------------------------------------------

    def _close(self, *, declined: bool) -> None:
        self.state = "closed"
        self.closed_at = time.monotonic()
        self.declined = declined
        self.cleared = None

    def finish(self, error: Exception | None) -> None:
        """The window's thread ended; answer everyone still waiting on it."""
        with _lock:
            status = ("restricted" if isinstance(error, browser_fetch.AccessRestricted) else
                      "declined" if isinstance(error, browser_fetch.HumanVerificationIncomplete) else "closed")
            collaboration.window(self.site, self.ticket, status)
            if isinstance(error, browser_fetch.AccessRestricted):
                self.restriction = error
            if self.state != "closed":
                self._close(declined=isinstance(error, browser_fetch.HumanVerificationIncomplete))
            if not self.answered.is_set():
                self.outcome = error or BrowserFetchUnavailable("browser read ended without a page")
                self.answered.set()
            stranded = [self.current] if self.current else []
            self.current = None
            while not self.jobs.empty():
                stranded.append(self.jobs.get_nowait())
        for job in stranded:
            job.finish(self.restriction or BrowserFetchUnavailable("the site's browser window closed; read it again"))


def _drive(handoff: _Handoff, url: str) -> None:
    """The window's thread: one browser session for one site.

    Driven by ``browser_fetch.browse``, which returns once the owner's check timed out or the
    window closed, or once the cleared window had no read for ``SESSION_IDLE_S``. It is not
    cancelled from outside: closing the window ends it. Any error is handed to the callers
    still waiting, through ``finish``; nothing is raised out of the thread.
    """
    error = None
    try:
        browser_fetch.browse(url, handoff=handoff)
    except Exception as exc:
        error = exc
        if not isinstance(exc, (BrowserFetchUnavailable, egress_policy.EgressDenied, pacing.PaceLimited)):
            _log.warning("Bot-wall window ended with an unexpected error exception=%s", type(exc).__name__)
    finally:
        handoff.finish(error)


def _forget_stale(now: float) -> None:
    for site, handoff in list(_handoffs.items()):
        if handoff.state == "closed" and ((not handoff.declined and not handoff.restriction)
                                         or now - handoff.closed_at >= DECLINED_COOLDOWN_S):
            del _handoffs[site]


def _result(outcome) -> BrowserPage:
    if isinstance(outcome, BrowserPage):
        return outcome
    raise outcome


def ready_sites():
    """Only this process holds the actual cleared page."""
    with _lock:
        return [site[5:] for site, handoff in _handoffs.items()
                if handoff.ticket and handoff.state == "ready" and isinstance(handoff.cleared, BrowserPage)]


def has_window(url):
    site = pacing.site_key(url)
    with _lock:
        _forget_stale(time.monotonic())
        return site in _handoffs and bool(_handoffs[site].ticket)


def read_walled(url: str) -> BrowserPage:
    """Read ``url``, which answered a plain fetch with a bot wall, in a real browser.

    Returns the page when the check clears by itself, when the owner already cleared it
    for this URL, or, for another URL on a cleared site, read in that site's window.

    Raises:
        VerificationPending: a window is waiting for the owner (``declined`` false), or the
            owner closed or let time out this site's window recently (``declined`` true).
        EgressDenied, pacing.PaceLimited, BrowserFetchUnavailable: as ``read_page``.
    """
    site = pacing.site_key(url)
    with _lock:
        _forget_stale(time.monotonic())
        handoff = _handoffs.get(site)
        if handoff is not None and handoff.state == "closed":
            if handoff.restriction:
                raise handoff.restriction
            raise VerificationPending(DECLINED_MESSAGE, declined=True)
        start = handoff is None
        if start:
            if sum(h.state != "closed" for h in _handoffs.values()) >= MAX_OPEN:
                if collaboration.enabled():
                    raise BrowserFetchUnavailable("All verification windows are busy.")
                handoff = None
            else:
                try:
                    ticket = collaboration.reserve_window(site)
                except OSError:
                    raise BrowserFetchUnavailable("Could not coordinate a verification window.") from None
                if ticket in ("declined", "restricted"):
                    raise VerificationPending(DECLINED_MESSAGE, declined=True)
                if ticket in ("waiting", "opening", "ready"):
                    raise VerificationPending("Another research process owns this site's window. "
                                              "Resume in the original agent session.")
                handoff = _handoffs[site] = _Handoff(url)
                handoff.ticket = ticket
    if handoff is None:
        return browser_fetch.read_page(url)
    if start:
        # The window's thread: see _drive for what ends it and where its errors go. The
        # caller's context goes with it so the first read shares the tool call's pace budget.
        context = contextvars.copy_context()
        threading.Thread(target=context.run, args=(_drive, handoff, url),
                         name="siftfetch-wall-handoff", daemon=True).start()
        if not handoff.answered.wait(FIRST_ANSWER_S):
            raise BrowserFetchUnavailable("the browser did not answer in time")
        return _result(handoff.outcome)
    return _read_on_open_window(handoff, url)


def _read_on_open_window(handoff: _Handoff, url: str) -> BrowserPage:
    # A window still loading its first page answers within FIRST_ANSWER_S; wait for that first.
    handoff.answered.wait(FIRST_ANSWER_S)
    with _lock:
        state = handoff.state
        if state == "ready" and handoff.cleared is not None and url == handoff.url:
            page, handoff.cleared = handoff.cleared, None
            return _result(page)
    if state == "starting":
        raise BrowserFetchUnavailable("the browser is still loading")
    if state == "waiting":
        raise VerificationPending(PENDING_MESSAGE)
    if state == "closed":
        if handoff.restriction:
            raise handoff.restriction
        if handoff.declined:
            raise VerificationPending(DECLINED_MESSAGE, declined=True)
        raise BrowserFetchUnavailable("the site's browser window closed; read it again")
    browser_fetch.check_read(url)
    job = _Job(url)
    with _lock:
        if handoff.state != "ready":
            raise BrowserFetchUnavailable("the site's browser window closed; read it again")
        try:
            handoff.jobs.put_nowait(job)
        except queue.Full:
            raise BrowserFetchUnavailable("the site's browser window is busy; read it again shortly") from None
    if not job.done.wait(FIRST_ANSWER_S):
        raise BrowserFetchUnavailable("the browser did not answer in time")
    return _result(job.result)
