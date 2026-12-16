"""The settings window's loopback server: session token, Host and Origin checks, CSP, routes.

Binds 127.0.0.1 on a port the OS picks, never another address. A per-launch
token, held in memory only, reaches the page in the URL fragment and comes back
as the ``X-SiftFetch-Session`` header on every ``/api/`` call; without it, or with
a wrong ``Host`` or a foreign ``Origin``, the answer is 403 ``session-ended``. Only
the three page files and an empty ``/favicon.ico`` (204) are served without the
token, and they hold no data. No
CORS header is ever sent, so a cross-site page cannot preflight its way in.

Every write goes through ``settings_model``. A weakening or removal is written
only after a native dialog, raised by this process through
``native_dialogs.NativeConfirm``, returned Yes; no request field can skip,
answer or word it. A project folder comes only from the native folder picker,
never from a request. Nothing here writes a file or logs a request: request
lines can carry anything, and the token must not reach a log.
"""
from __future__ import annotations

import argparse
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import secrets
import socket
import socketserver
import sys
import threading
import time
from urllib.parse import parse_qs
import webbrowser

from siftfetch import native_dialogs, saving, settings_model

PAGE_DIR = Path(__file__).with_name('settings_page')
_PAGES = {'/': ('index.html', 'text/html; charset=utf-8'),
          '/app.js': ('app.js', 'text/javascript; charset=utf-8'),
          '/app.css': ('app.css', 'text/css; charset=utf-8')}
# Browsers ask for this on every page load; an empty answer keeps a 404 out of the console.
_FAVICON = '/favicon.ico'
_PLACEHOLDER = b'SiftFetch settings: the page files are not installed. Reinstall SiftFetch.\n'
_MAX_PAGE = 2 * 1024 * 1024
MAX_BODY = 16 * 1024
_MAX_DRAIN = 64 * 1024  # bodies up to this size are read and dropped before a refusal
IDLE_SECONDS = 15 * 60
TOKEN_HEADER = 'X-SiftFetch-Session'

SECURITY_HEADERS = (
    ('Content-Security-Policy', "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
                                "img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"),
    ('X-Frame-Options', 'DENY'),
    ('X-Content-Type-Options', 'nosniff'),
    ('Cache-Control', 'no-store'),
    ('Referrer-Policy', 'no-referrer'),
)
_JSON_TYPES = ('application/json', 'application/json;charset=utf-8')
_LENGTH = re.compile(r'\d{1,7}')


def _strict_pairs(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError('duplicate key')
    return result


def _no_constant(name):
    raise ValueError('non-finite number')


class _Handler(BaseHTTPRequestHandler):
    server_version = 'SiftFetch'
    sys_version = ''
    # A stalled client holds one worker thread for at most this many seconds.
    timeout = 10

    # --- response plumbing ---------------------------------------------------------------

    def log_message(self, format, *args):
        """Nothing is logged: a request line or header could carry the token or a value."""

    def end_headers(self):
        # Every response, errors from the standard library included, carries these.
        for name, value in SECURITY_HEADERS:
            self.send_header(name, value)
        super().end_headers()

    def send_error(self, code, message=None, explain=None):
        """Fixed JSON instead of the standard error page, which echoes request text."""
        if self.request_version == 'HTTP/0.9':
            self.request_version = 'HTTP/1.0'  # so the status line and headers are written
        self.close_connection = True
        self._send_json(code if 400 <= code < 600 else 400, {'error': settings_model.error('bad-request')})

    def parse_request(self):
        if not super().parse_request():
            return False
        if self.request_version == 'HTTP/0.9':
            self.send_error(400)
            return False
        return True

    def _send(self, status, body, content_type):
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Connection', 'close')
        self.end_headers()
        if self.command != 'HEAD':
            try:
                self.wfile.write(body)
            except OSError:
                self.close_connection = True  # the client went away; there is no one to tell

    def _no_content(self):
        # 204 carries no body and, per RFC 9110, no Content-Length.
        self.send_response(204)
        self.send_header('Connection', 'close')
        self.end_headers()

    def _send_json(self, status, value):
        self._send(status, json.dumps(value, ensure_ascii=True).encode('ascii'), 'application/json; charset=utf-8')

    def version_string(self):
        return self.server_version

    def _refuse(self, status, code='bad-request'):
        self.close_connection = True
        self._drain()
        self._send_json(status, {'error': settings_model.error(code)})

    def _drain(self):
        """Read an unread request body of up to _MAX_DRAIN bytes, never processing it.

        Windows resets a connection closed with unread bytes, and the client
        would then lose the refusal; larger bodies are left and the reset stands.
        """
        if getattr(self, '_body_read', False) or not hasattr(self, 'headers'):
            return
        self._body_read = True
        length = self._one('Content-Length')
        if length is not None and _LENGTH.fullmatch(length.strip()) and int(length) <= _MAX_DRAIN:
            try:
                self.rfile.read(int(length))
            except OSError:
                pass

    # --- request checks ------------------------------------------------------------------

    def _one(self, name):
        values = self.headers.get_all(name) or []
        return values[0] if len(values) == 1 else None

    def _host_ok(self):
        return self._one('Host') == self.server.app.host

    def _origin_ok(self):
        values = self.headers.get_all('Origin')
        return values is None or values == [self.server.app.origin]

    def _token_ok(self):
        given = self._one(TOKEN_HEADER)
        if given is None:
            return False
        try:
            return hmac.compare_digest(given.encode('utf-8', 'surrogateescape'), self.server.app.token_bytes)
        except (UnicodeError, TypeError):
            return False

    def _fetch_site(self):
        values = self.headers.get_all('Sec-Fetch-Site')
        return None if values is None else values[0] if len(values) == 1 else ''

    def _body(self):
        """The JSON object posted, or None when anything about it is refused."""
        content_type = self._one('Content-Type')
        if content_type is None or ''.join(content_type.lower().split()) not in _JSON_TYPES:
            return None
        if self.headers.get_all('Transfer-Encoding'):
            return None
        length = self._one('Content-Length')
        if length is None or not _LENGTH.fullmatch(length.strip()) or int(length) > MAX_BODY:
            return None
        self._body_read = True
        try:
            raw = self.rfile.read(int(length))
        except OSError:
            # A body shorter than its length times out here: refused like any bad body.
            self.close_connection = True
            return None
        if len(raw) != int(length):
            return None
        try:
            value = json.loads(raw.decode('utf-8'), object_pairs_hook=_strict_pairs, parse_constant=_no_constant)
        except (ValueError, RecursionError):
            return None
        return value if isinstance(value, dict) else None

    def _has_body(self):
        length = self._one('Content-Length')
        return bool(self.headers.get_all('Transfer-Encoding')) or (length is not None and length.strip() != '0')

    # --- dispatch ------------------------------------------------------------------------

    def do_GET(self):
        self._dispatch()

    do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_HEAD = do_GET

    def _dispatch(self):
        try:
            target = self.path
            if not target.startswith('/') or target.startswith('//') or '#' in target:
                return self._refuse(400)
            path, _, query = target.partition('?')
            if not self._host_ok() or not self._origin_ok():
                return self._refuse(403, 'session-ended')
            site = self._fetch_site()
            if path.startswith('/api/'):
                if site not in (None, 'same-origin') or not self._token_ok():
                    return self._refuse(403, 'session-ended')
                self.server.app.mark_active()
                return self._api(path, query)
            if site not in (None, 'none', 'same-origin'):
                return self._refuse(403, 'session-ended')
            if self.command != 'GET':
                return self._refuse(405)
            return self._page(path)
        except Exception:
            # Fixed words only: exception text can hold paths or values.
            return self._refuse(500)

    def _page(self, path):
        if path == _FAVICON:
            return self._no_content()
        if path not in _PAGES:
            return self._refuse(404)
        name, content_type = _PAGES[path]
        file = PAGE_DIR / name
        present = not saving.is_link(PAGE_DIR) and not saving.is_link(file) and file.is_file()
        if present and file.stat().st_size <= _MAX_PAGE:
            return self._send(200, file.read_bytes(), content_type)
        if path == '/':
            return self._send(200, _PLACEHOLDER, 'text/plain; charset=utf-8')
        return self._refuse(404)

    def _api(self, path, query):
        route = _ROUTES.get(path)
        if route is None:
            return self._refuse(404)
        method, handler = route
        if self.command != method:
            return self._refuse(405)
        if method == 'GET':
            if self._has_body():
                return self._refuse(400)
            result = handler(self.server.app.session, query)
        else:
            if query:
                return self._refuse(400)
            body = self._body()
            if body is None:
                return self._refuse(400)
            result = handler(self.server.app.session, body)
        if result is None:
            return self._refuse(400)
        if path == '/api/close':
            self._send_json(200, {})
            self.server.app.close()
            return None
        problem = result.get('error') if 'file_label' not in result else None
        if problem:
            return self._send_json(400 if problem['code'] == 'bad-request' else 409, result)
        return self._send_json(200, result)


# --- routes: (session, query or body) -> reply dict, or None for a refused shape ----------

def _state(session, query):
    return session.read_state() if not query else None


def _remove(session, query):
    try:
        fields = parse_qs(query, keep_blank_values=True, strict_parsing=True, max_num_fields=4)
    except ValueError:
        return None
    if set(fields) != {'client', 'scope'} or any(len(v) != 1 for v in fields.values()):
        return None
    return session.remove_preview(fields['client'][0], fields['scope'][0])


def _plan(session, body):
    return session.plan(body)


def _apply(session, body):
    return session.apply(body['plan_id']) if set(body) == {'plan_id'} else None


def _owner_step(session, body):
    if set(body) not in ({'toggle'}, {'toggle', 'open'}):
        return None
    return session.owner_step(body['toggle'], open_editor=body.get('open', False))


def _checks(session, body):
    return session.checks() if body == {} else None


def _project(session, body):
    # Only the picker names a folder: the body chooses an action, never a path.
    if body == {'action': 'choose'}:
        return session.choose_project()
    if body == {'action': 'clear'}:
        return session.clear_project()
    return None


def _reveal(session, body):
    # The body names a refusal this session issued, never a path; the session maps it.
    if set(body) != {'id'} or type(body['id']) is not str:
        return None
    return session.reveal(body['id'])


def _research(session, query):
    from siftfetch import collaboration
    return collaboration.dashboard() if not query else None


def _verification(session, body):
    from siftfetch import collaboration
    if set(body) != {"id", "action"} or body["action"] not in ("focus", "skip"):
        return None
    return {"accepted": collaboration.control(body["id"], body["action"])}


def _empty(session, body):
    return {} if body == {} else None


_ROUTES = {
    '/api/research': ('GET', _research),
    '/api/verification': ('POST', _verification),
    '/api/state': ('GET', _state),
    '/api/remove': ('GET', _remove),
    '/api/plan': ('POST', _plan),
    '/api/apply': ('POST', _apply),
    '/api/owner-step': ('POST', _owner_step),
    '/api/checks': ('POST', _checks),
    '/api/project': ('POST', _project),
    '/api/reveal': ('POST', _reveal),
    '/api/heartbeat': ('POST', _empty),
    '/api/close': ('POST', _empty),
}


class _Server(ThreadingHTTPServer):
    address_family = socket.AF_INET
    allow_reuse_address = False
    daemon_threads = True

    def server_bind(self):
        # Windows lets a second socket share a port bound without this; with it,
        # no other program can listen on the window's port while it runs.
        if hasattr(socket, 'SO_EXCLUSIVEADDRUSE'):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        # TCPServer's bind only: HTTPServer's would look the host name up.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]

    def handle_error(self, request, client_address):
        """Nothing is printed: the default writes a traceback to stderr, and this
        server logs nothing. A failed request has already been answered or its
        client is gone; the connection is closed either way."""


class SettingsServer:
    """A running window server. ``url`` holds the token in its fragment; ``close()`` stops it."""

    def __init__(self, session, *, idle_seconds=IDLE_SECONDS, clock=time.monotonic, poll=5.0):
        self.session = session
        self._token = secrets.token_urlsafe(32)
        self.token_bytes = self._token.encode('ascii')
        self._clock, self._idle, self._poll = clock, idle_seconds, poll
        self._last = clock()
        self._closing = threading.Lock()
        self._stopped = threading.Event()
        self.httpd = _Server(('127.0.0.1', 0), _Handler)
        self.httpd.app = self
        self.port = self.httpd.server_address[1]
        self.host = f'127.0.0.1:{self.port}'
        self.origin = 'http://' + self.host
        self.url = self.origin + '/#s=' + self._token
        # Serves until close() or the idle watchdog calls shutdown(); it then
        # closes the socket and sets _stopped. Daemon, so it never outlives the process.
        threading.Thread(target=self._serve, name='siftfetch-settings', daemon=True).start()
        # Wakes every poll seconds until _stopped; closes the server once no
        # authenticated request came for idle_seconds. Errors end the server.
        threading.Thread(target=self._watch, name='siftfetch-settings-idle', daemon=True).start()

    def _serve(self):
        try:
            self.httpd.serve_forever(poll_interval=0.2)
        finally:
            self.httpd.server_close()
            self._stopped.set()

    def _watch(self):
        try:
            while not self._stopped.wait(self._poll):
                if self._clock() - self._last >= self._idle:
                    break
        finally:
            self.close()

    def mark_active(self):
        """Only authenticated /api/ requests count: an unauthenticated caller can't keep the window alive."""
        self._last = self._clock()

    def close(self):
        if self._closing.acquire(blocking=False):
            # shutdown() waits for serve_forever to return, so it runs on its own
            # thread; it ends as soon as the serving loop does.
            threading.Thread(target=self.httpd.shutdown, daemon=True).start()

    def wait(self, timeout=None):
        """True once the server has stopped."""
        return self._stopped.wait(timeout)


def start(home=None, project=None, *, session=None, idle_seconds=IDLE_SECONDS, clock=time.monotonic, poll=5.0):
    """Start serving in the background and return the running SettingsServer.

    Without a session, the window's own Session gets the native confirmation
    dialog and folder picker; a test passes a session with fakes instead.
    """
    if session is None:
        session = settings_model.Session(home, project, confirm=native_dialogs.NativeConfirm(),
                                         picker=native_dialogs.NativePicker(), reveal=native_dialogs.NativeReveal())
    return SettingsServer(session, idle_seconds=idle_seconds, clock=clock, poll=poll)


def _message_box(url):
    """Show the address when no browser opened (Windows; elsewhere the terminal line stands)."""
    if sys.platform != 'win32':
        return
    import ctypes

    def show():
        try:
            # MB_ICONINFORMATION | MB_SETFOREGROUND | MB_TOPMOST
            ctypes.windll.user32.MessageBoxW(None, 'Open this address in your browser:\n\n' + url,
                                             'SiftFetch settings', 0x40 | 0x10000 | 0x40000)
        except (AttributeError, OSError):
            pass
    # The box blocks its thread until dismissed; a daemon thread keeps the server
    # answering meanwhile and ends with the process.
    threading.Thread(target=show, name='siftfetch-settings-address', daemon=True).start()


def serve(home=None, project=None, open_browser=webbrowser.open, *, notify=_message_box, announce=None,
          idle_seconds=IDLE_SECONDS, _start=None):
    """Run the window until Close, Ctrl+C or idle exit. Returns 0.

    open_browser receives the token URL; None opens nothing. When it returns
    false or fails, notify shows the address instead.
    """
    server = (_start or start)(home, project, idle_seconds=idle_seconds)
    if announce:
        announce(server.url)
    if open_browser is not None:
        try:
            opened = bool(open_browser(server.url))
        except Exception:
            opened = False
        if not opened and notify:
            notify(server.url)
    try:
        while not server.wait(0.5):
            pass
    except KeyboardInterrupt:
        server.close()
        server.wait(5)
    return 0


def _print(text, stream):
    if stream is not None:
        print(text, file=stream, flush=True)


def main(argv=None):
    parser = argparse.ArgumentParser(prog='siftfetch-settings',
                                     description='Open the SiftFetch settings window on this computer.')
    parser.add_argument('--project', metavar='PATH', help='also offer project-scope set-up for this folder')
    parser.add_argument('--no-browser', action='store_true', help='print the address instead of opening a browser')
    args = parser.parse_args(argv)
    project = None
    if args.project is not None:
        folder = Path(args.project)
        if not folder.is_dir():
            _print('ERROR: --project must name an existing folder.', sys.stderr)
            return 2
        project = folder.resolve()

    def announce(url):
        _print('SiftFetch settings: ' + url, sys.stdout)
        _print('Stop it with Close on the page, Ctrl+C, or 15 idle minutes.', sys.stdout)
    return serve(None, project, None if args.no_browser else webbrowser.open, announce=announce)


if __name__ == '__main__':
    sys.exit(main())
