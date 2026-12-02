"""The settings server on 127.0.0.1: session token, Host, Origin, headers, body rules, routes, exit."""
import http.client
import json
from pathlib import Path
import socket
import threading

import pytest

from siftfetch import cli, egress_policy as ep, management, settings_model, settings_ui

CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; "
       "frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
HEADERS = {'Content-Security-Policy': CSP, 'X-Frame-Options': 'DENY', 'X-Content-Type-Options': 'nosniff',
           'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer'}
CANARY = 'zqcanary'


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


@pytest.fixture
def env(tmp_path, monkeypatch):
    home = tmp_path / 'home'
    home.mkdir()
    monkeypatch.setenv('SIFTFETCH_HOME', str(tmp_path / 'policy'))
    monkeypatch.setattr(Path, 'home', lambda: home)
    monkeypatch.delenv('CLAUDE_CONFIG_DIR', raising=False)
    monkeypatch.delenv('CODEX_HOME', raising=False)
    monkeypatch.setattr(ep, '_cached', None)
    monkeypatch.setattr(management, 'temporary_interpreter', lambda: False)
    monkeypatch.setattr(settings_ui, 'PAGE_DIR', tmp_path / 'no-page')
    opened = []
    session = settings_model.Session(home, open_editor=opened.append, which=lambda name: None)
    session.opened = opened
    return session


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def server(env, clock):
    srv = settings_ui.start(session=env, clock=clock, poll=0.01)
    yield srv
    srv.close()
    assert srv.wait(5)


def token(srv):
    return srv.url.split('#s=', 1)[1]


def call(srv, method, path, body=None, *, auth=True, host=True, origin=None, ctype='application/json',
         raw=None, headers=()):
    conn = http.client.HTTPConnection('127.0.0.1', srv.port, timeout=5)
    try:
        conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        if host is True:
            conn.putheader('Host', f'127.0.0.1:{srv.port}')
        elif host:
            conn.putheader('Host', host)
        if auth is True:
            conn.putheader('X-SiftFetch-Session', token(srv))
        elif auth:
            conn.putheader('X-SiftFetch-Session', auth)
        if origin:
            conn.putheader('Origin', origin)
        for name, value in headers:
            conn.putheader(name, value)
        data = raw if raw is not None else json.dumps(body).encode() if body is not None else None
        if data is not None:
            if ctype:
                conn.putheader('Content-Type', ctype)
            conn.putheader('Content-Length', str(len(data)))
        conn.endheaders(data)
        response = conn.getresponse()
        return response.status, response.headers, response.read()
    finally:
        conn.close()


def raw_call(srv, payload):
    with socket.create_connection(('127.0.0.1', srv.port), timeout=5) as sock:
        sock.sendall(payload)
        chunks = []
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
    return b''.join(chunks)


def assert_headers(headers):
    for name, value in HEADERS.items():
        assert headers[name] == value, name
    assert not [k for k in headers if k.lower().startswith('access-control-')]


def snapshot(env):
    files = {}
    for base in (ep.policy_dir(), env.home):
        if base.exists():
            files.update({p: p.read_bytes() for p in base.rglob('*') if p.is_file()})
    return files


def init_policy(**changes):
    cli.initialize()
    path = ep.policy_dir() / 'config.json'
    config = json.loads(path.read_text())
    config.update(changes)
    path.write_text(json.dumps(config))
    ep._cached = None


# --- binding -----------------------------------------------------------------------------


def test_should_bind_only_127_0_0_1_on_a_port_the_os_picks(env, monkeypatch, clock):
    bound = []
    real = socket.socket.bind
    def bind(sock, address, *args):
        bound.append(address)
        return real(sock, address, *args)
    monkeypatch.setattr(socket.socket, 'bind', bind)
    srv = settings_ui.start(session=env, clock=clock, poll=0.01)
    try:
        assert bound == [('127.0.0.1', 0)]
        assert srv.httpd.server_address[0] == '127.0.0.1' and srv.port > 0
        assert srv.httpd.socket.family == socket.AF_INET
        assert srv.url == f'http://127.0.0.1:{srv.port}/#s=' + token(srv)
        if hasattr(socket, 'SO_EXCLUSIVEADDRUSE'):
            assert srv.httpd.socket.getsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE) == 1
    finally:
        srv.close()
        assert srv.wait(5)


def test_should_make_a_new_token_per_launch(env, clock):
    first = settings_ui.start(session=env, clock=clock, poll=0.01)
    second = settings_ui.start(session=env, clock=clock, poll=0.01)
    try:
        assert token(first) != token(second) and len(token(first)) >= 43
    finally:
        for srv in (first, second):
            srv.close()
            assert srv.wait(5)


# --- every route --------------------------------------------------------------------------


def test_should_serve_a_placeholder_page_when_page_files_are_absent(server):
    status, headers, body = call(server, 'GET', '/', auth=False)
    assert status == 200 and headers['Content-Type'].startswith('text/plain') and b'not installed' in body
    assert_headers(headers)
    for path in ('/app.js', '/app.css'):
        status, headers, _ = call(server, 'GET', path, auth=False)
        assert status == 404
        assert_headers(headers)


def test_should_answer_the_favicon_with_an_empty_204_and_no_token(server, env):
    before = snapshot(env)
    status, headers, body = call(server, 'GET', '/favicon.ico', auth=False,
                                 headers=[('Sec-Fetch-Site', 'same-origin')])
    assert status == 204 and body == b'' and 'Content-Length' not in headers
    assert_headers(headers)
    assert server.wait(0) is False and snapshot(env) == before
    # Only that exact path: other icon names and other methods are still refused.
    for method, path in (('GET', '/favicon.png'), ('GET', '/favicon.ico/x'), ('POST', '/favicon.ico')):
        status, headers, _ = call(server, method, path, auth=False)
        assert status in (404, 405), (method, path)
        assert_headers(headers)
    # The Host check still applies, as for every page file.
    status, _, _ = call(server, 'GET', '/favicon.ico', auth=False, host='evil.example')
    assert status == 403


def test_should_serve_the_page_files_when_present(server, tmp_path, monkeypatch):
    page = tmp_path / 'page'
    page.mkdir()
    (page / 'index.html').write_text('<!doctype html><title>t</title>')
    (page / 'app.js').write_text('void 0;')
    (page / 'app.css').write_text('body{}')
    monkeypatch.setattr(settings_ui, 'PAGE_DIR', page)
    for path, kind, text in (('/', 'text/html', b'<!doctype'), ('/app.js', 'text/javascript', b'void'),
                             ('/app.css', 'text/css', b'body')):
        status, headers, body = call(server, 'GET', path, auth=False)
        assert status == 200 and headers['Content-Type'].startswith(kind) and body.startswith(text)
        assert_headers(headers)


def test_should_return_the_state(server, env):
    init_policy()
    status, headers, body = call(server, 'GET', '/api/state')
    assert status == 200 and headers['Content-Type'].startswith('application/json')
    state = json.loads(body)
    assert state['mode'] == 'standalone' and state['level']['id'] == 'standard'
    assert [g['id'] for g in state['groups']][0] == 'web-routing' and 'clients' in state and 'info' in state
    assert_headers(headers)


def test_should_plan_and_apply_a_raise(server, env):
    init_policy()
    status, _, body = call(server, 'POST', '/api/plan', {'toggle': 'T3', 'value': 'deny'})
    plan = json.loads(body)
    assert status == 200 and plan['plan_id'] and plan['items'] and plan['refused'] == []
    status, _, body = call(server, 'POST', '/api/apply', {'plan_id': plan['plan_id']})
    assert status == 200 and all(r['ok'] for r in json.loads(body)['results'])
    assert json.loads((ep.policy_dir() / 'config.json').read_text())['shell_fetch'] == 'deny'
    status, _, body = call(server, 'POST', '/api/apply', {'plan_id': plan['plan_id']})
    assert status == 400 and json.loads(body)['error']['code'] == 'bad-request'


def test_should_refuse_a_lowering_as_an_owner_step_over_http(server, env):
    init_policy(shell_fetch='deny')
    before = snapshot(env)
    status, _, body = call(server, 'POST', '/api/plan', {'toggle': 'T3', 'value': 'off'})
    plan = json.loads(body)
    assert status == 200 and plan['plan_id'] is None and plan['refused'][0]['owner_step'] is True
    assert snapshot(env) == before


def test_should_return_an_owner_step_and_open_the_editor_only_on_request(server, env):
    init_policy()
    status, _, body = call(server, 'POST', '/api/owner-step', {'toggle': 'T10'})
    step = json.loads(body)
    assert status == 200 and step['key'] == 'secret_file_mode' and step['opened'] is False and env.opened == []
    status, _, body = call(server, 'POST', '/api/owner-step', {'toggle': 'T10', 'open': True})
    assert status == 200 and json.loads(body)['opened'] is True and len(env.opened) == 1
    for bad in ({}, {'toggle': 'T10', 'open': 'yes'}, {'toggle': 'T10', 'x': 1}, {'toggle': 'T99'}):
        assert call(server, 'POST', '/api/owner-step', bad)[0] == 400


def test_should_run_checks(server, env):
    init_policy()
    status, _, body = call(server, 'POST', '/api/checks', {})
    result = json.loads(body)
    assert status == 200 and result['checks'] and result['live']
    assert call(server, 'POST', '/api/checks', {'x': 1})[0] == 400


def test_should_preview_removal_counts(server, env):
    init_policy()
    status, _, body = call(server, 'GET', '/api/remove?client=codex&scope=user')
    preview = json.loads(body)
    assert status == 200 and preview['command'].endswith('-m siftfetch uninstall --client codex --apply')
    assert preview['can_remove'] is False and 'nothing to remove' in preview['notes'][0]
    for query in ('', '?client=codex', '?client=codex&scope=user&x=1', '?client=codex&client=claude&scope=user',
                  '?client=gemini&scope=user', '?client=codex&scope=project'):
        assert call(server, 'GET', '/api/remove' + query)[0] == 400, query


def test_should_answer_a_heartbeat(server, clock):
    clock.now += 600
    status, headers, body = call(server, 'POST', '/api/heartbeat', {})
    assert status == 200 and json.loads(body) == {}
    assert_headers(headers)
    clock.now += 600
    assert not server.wait(0.1)


def test_should_exit_on_close(env, clock):
    srv = settings_ui.start(session=env, clock=clock, poll=0.01)
    status, headers, body = call(srv, 'POST', '/api/close', {})
    assert status == 200 and json.loads(body) == {}
    assert_headers(headers)
    assert srv.wait(5)
    assert srv.httpd.socket.fileno() == -1


def test_should_exit_when_idle(env, clock):
    srv = settings_ui.start(session=env, clock=clock, poll=0.01, idle_seconds=900)
    assert not srv.wait(0.05)
    clock.now += 899
    assert not srv.wait(0.05)
    clock.now += 2
    assert srv.wait(5)


def test_should_not_count_unauthenticated_requests_as_activity(env, clock):
    srv = settings_ui.start(session=env, clock=clock, poll=0.01, idle_seconds=900)
    clock.now += 800
    call(srv, 'GET', '/api/state', auth=False)
    clock.now += 101
    assert srv.wait(5)


def test_should_serialize_applies(server, env, monkeypatch):
    active, peak = [0], [0]
    gate = threading.Event()
    def apply(plan_id):
        with env._lock:
            active[0] += 1
            peak[0] = max(peak[0], active[0])
            gate.wait(0.2)
            active[0] -= 1
        return {'results': []}
    monkeypatch.setattr(env, 'apply', apply)
    threads = [threading.Thread(target=call, args=(server, 'POST', '/api/apply', {'plan_id': 'p'})) for _ in range(3)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(10)
    assert peak[0] == 1


# --- refusals -----------------------------------------------------------------------------

def _write_attempts(server):
    plan = {'toggle': 'T3', 'value': 'deny'}
    return [('POST', '/api/plan', plan), ('POST', '/api/apply', {'plan_id': 'x'}),
            ('POST', '/api/owner-step', {'toggle': 'T3', 'open': True}), ('POST', '/api/checks', {}),
            ('POST', '/api/close', {}), ('POST', '/api/heartbeat', {}), ('GET', '/api/state', None),
            ('GET', '/api/remove?client=codex&scope=user', None), ('GET', '/api/unknown', None)]


@pytest.mark.parametrize('auth', [False, '', 'wrong-token', 'x' * 43, 'é' * 10])
def test_should_refuse_a_missing_or_wrong_token(server, env, auth):
    init_policy()
    before = snapshot(env)
    for method, path, body in _write_attempts(server):
        status, headers, reply = call(server, method, path, body, auth=auth)
        assert status == 403 and json.loads(reply)['error']['code'] == 'session-ended', path
        assert_headers(headers)
    assert snapshot(env) == before and env.opened == [] and not server.wait(0.05)


def test_should_refuse_a_stale_token_from_an_earlier_launch(env, clock):
    init_policy()
    old = settings_ui.start(session=env, clock=clock, poll=0.01)
    stale = token(old)
    old.close()
    assert old.wait(5)
    srv = settings_ui.start(session=env, clock=clock, poll=0.01)
    try:
        before = snapshot(env)
        status, _, _ = call(srv, 'POST', '/api/plan', {'toggle': 'T3', 'value': 'deny'}, auth=stale)
        assert status == 403 and snapshot(env) == before
    finally:
        srv.close()
        assert srv.wait(5)


def test_should_refuse_a_duplicated_token_header(server):
    status, _, _ = call(server, 'GET', '/api/state', headers=[('X-SiftFetch-Session', token(server))])
    assert status == 403


def test_should_compare_the_token_in_constant_time(server, monkeypatch):
    calls = []
    real = settings_ui.hmac.compare_digest
    monkeypatch.setattr(settings_ui.hmac, 'compare_digest', lambda a, b: calls.append(1) or real(a, b))
    call(server, 'GET', '/api/state')
    assert calls


@pytest.mark.parametrize('host', ['localhost:{port}', '127.0.0.1', '127.0.0.1:1', 'evil.example', '[::1]:{port}',
                                  'evil.example:{port}', '127.0.0.1:{port}.evil.example', '127.0.0.2:{port}', False])
def test_should_refuse_a_wrong_host_including_dns_rebinding(server, env, host):
    init_policy()
    before = snapshot(env)
    shown = host.format(port=server.port) if host else host
    for method, path, body in _write_attempts(server) + [('GET', '/', None)]:
        status, headers, _ = call(server, method, path, body, host=shown)
        assert status == 403, (host, path)
        assert_headers(headers)
    assert snapshot(env) == before


def test_should_refuse_two_host_headers(server):
    status, _, _ = call(server, 'GET', '/api/state', headers=[('Host', 'evil.example')])
    assert status == 403


@pytest.mark.parametrize('origin', ['http://evil.example', 'null', 'http://localhost:{port}', 'http://127.0.0.1:1',
                                    'https://127.0.0.1:{port}', 'http://127.0.0.1:{port}/', 'http://127.0.0.1'])
def test_should_refuse_a_foreign_origin(server, env, origin):
    init_policy()
    before = snapshot(env)
    for method, path, body in _write_attempts(server):
        status, headers, _ = call(server, method, path, body, origin=origin.format(port=server.port))
        assert status == 403, (origin, path)
        assert_headers(headers)
    assert snapshot(env) == before


def test_should_accept_the_page_origin(server):
    init_policy()
    status, _, _ = call(server, 'POST', '/api/checks', {}, origin=f'http://127.0.0.1:{server.port}',
                        headers=[('Sec-Fetch-Site', 'same-origin')])
    assert status == 200


@pytest.mark.parametrize('site', ['cross-site', 'same-site', 'none'])
def test_should_refuse_api_calls_that_are_not_same_origin_fetches(server, site):
    status, headers, _ = call(server, 'POST', '/api/checks', {}, headers=[('Sec-Fetch-Site', site)])
    assert status == 403
    assert_headers(headers)


def test_should_refuse_a_cross_site_form_post(server, env):
    """What a hostile page can send without a preflight: a simple form post, no custom header."""
    init_policy()
    before = snapshot(env)
    for ctype, raw in (('application/x-www-form-urlencoded', b'toggle=T3&value=deny'),
                       ('text/plain', b'{"toggle": "T3", "value": "deny"}'),
                       ('multipart/form-data; boundary=x', b'--x\r\n\r\n{}\r\n--x--')):
        status, headers, _ = call(server, 'POST', '/api/plan', auth=False, ctype=ctype, raw=raw,
                                  origin='http://evil.example', headers=[('Sec-Fetch-Site', 'cross-site')])
        assert status == 403
        assert_headers(headers)
    assert snapshot(env) == before


def test_should_refuse_a_preflight_with_no_cors_answer(server):
    status, headers, _ = call(server, 'OPTIONS', '/api/plan', auth=False, origin='http://evil.example',
                              headers=[('Access-Control-Request-Method', 'POST'),
                                       ('Access-Control-Request-Headers', 'x-siftfetch-session,content-type')])
    assert status in (403, 405)
    assert_headers(headers)


@pytest.mark.parametrize('ctype', [None, 'text/plain', 'application/x-www-form-urlencoded', 'multipart/form-data',
                                   'application/json-patch+json', 'application/jsonx', 'text/json',
                                   'application/json; charset=latin-1'])
def test_should_refuse_a_wrong_content_type_with_no_write(server, env, ctype):
    init_policy()
    before = snapshot(env)
    for method, path, body in _write_attempts(server)[:6]:
        status, headers, reply = call(server, method, path, body, ctype=ctype)
        assert status == 400 and json.loads(reply)['error']['code'] == 'bad-request', (ctype, path)
        assert_headers(headers)
    assert snapshot(env) == before and not server.wait(0.05)


def test_should_accept_json_with_a_utf8_charset(server):
    init_policy()
    assert call(server, 'POST', '/api/checks', {}, ctype='application/json; charset=utf-8')[0] == 200


def test_should_refuse_a_17_kib_body_with_no_write(server, env):
    init_policy()
    before = snapshot(env)
    body = {'toggle': 'T3', 'value': 'deny', 'pad': 'x' * (17 * 1024)}
    for path in ('/api/plan', '/api/apply', '/api/owner-step', '/api/close'):
        status, headers, reply = call(server, 'POST', path, body)
        assert status == 400 and json.loads(reply)['error']['code'] == 'bad-request'
        assert_headers(headers)
    assert snapshot(env) == before and not server.wait(0.05)


@pytest.mark.parametrize('raw', [b'', b'not json', b'[]', b'"text"', b'{"a": 1, "a": 2}', b'{"a": NaN}',
                                 b'\xff\xfe', b'[' * 5000 + b']' * 5000, b'{"toggle": "T3", "value": "deny"} x'])
def test_should_refuse_a_malformed_body(server, env, raw):
    init_policy()
    before = snapshot(env)
    status, headers, reply = call(server, 'POST', '/api/plan', raw=raw)
    assert status == 400 and json.loads(reply)['error']['code'] == 'bad-request'
    assert_headers(headers)
    assert snapshot(env) == before


def test_should_refuse_a_short_body_without_printing_anything(server, monkeypatch, capsys):
    # The body never reaches its stated length: the read times out and the request is refused.
    monkeypatch.setattr(settings_ui._Handler, 'timeout', 0.3)
    head = (f'POST /api/checks HTTP/1.1\r\nHost: 127.0.0.1:{server.port}\r\n'
            f'X-SiftFetch-Session: {token(server)}\r\nContent-Type: application/json\r\n'
            'Content-Length: 100\r\n\r\n{}').encode()
    reply = raw_call(server, head)
    assert reply.startswith(b'HTTP/1.0 400') or reply.startswith(b'HTTP/1.1 400'), reply[:40]
    assert capsys.readouterr().err == ''


def test_should_print_nothing_when_the_client_is_gone_before_the_answer(server, monkeypatch, capsys):
    def gone(self, *args, **kwargs):
        raise ConnectionAbortedError(10053, 'the client closed the connection')
    monkeypatch.setattr(settings_ui._Handler, '_send', gone)
    # raw_call reads until the server closes the connection, which happens after
    # the server has finished with the failed request.
    raw_call(server, f'GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:{server.port}\r\n'
                     f'X-SiftFetch-Session: {token(server)}\r\n\r\n'.encode())
    assert capsys.readouterr().err == ''


def test_should_refuse_chunked_and_unsized_bodies(server):
    status, _, _ = call(server, 'POST', '/api/checks', headers=[('Transfer-Encoding', 'chunked')], raw=b'')
    assert status == 400
    conn = http.client.HTTPConnection('127.0.0.1', server.port, timeout=5)
    conn.putrequest('POST', '/api/checks', skip_host=True)
    conn.putheader('Host', f'127.0.0.1:{server.port}')
    conn.putheader('X-SiftFetch-Session', token(server))
    conn.putheader('Content-Type', 'application/json')
    conn.endheaders()
    assert conn.getresponse().status == 400
    conn.close()


@pytest.mark.parametrize('method,path', [('GET', '/api/plan'), ('POST', '/api/state'), ('PUT', '/api/plan'),
                                         ('DELETE', '/api/state'), ('PATCH', '/api/apply'), ('POST', '/'),
                                         ('HEAD', '/'), ('HEAD', '/api/state')])
def test_should_refuse_the_wrong_method(server, env, method, path):
    init_policy()
    before = snapshot(env)
    status, headers, _ = call(server, method, path, {} if method != 'GET' else None)
    assert status in (400, 405)
    assert_headers(headers)
    assert snapshot(env) == before


@pytest.mark.parametrize('path', ['/../settings_ui.py', '/%2e%2e/settings_ui.py', '/..%2fsettings_ui.py',
                                  '/..\\settings_ui.py', '/%2e%2e%5csettings_ui.py', '/app.js/../index.html',
                                  '//etc/passwd', '/index.html', '/settings_page/app.js', '/APP.JS', '/app.js.',
                                  '/app.js%00', '/./app.js', '/C:/Windows/win.ini', '/api/../app.js'])
def test_should_not_serve_files_outside_the_fixed_page_list(server, tmp_path, monkeypatch, path):
    page = tmp_path / 'page'
    page.mkdir()
    (page / 'index.html').write_text('<!doctype html>')
    (page / 'app.js').write_text('PAGEJS')
    (tmp_path / 'settings_ui.py').write_text('SECRETSOURCE')
    monkeypatch.setattr(settings_ui, 'PAGE_DIR', page)
    status, headers, body = call(server, 'GET', path, auth=path.startswith('/api/'))
    assert status in (400, 403, 404), path
    assert b'SECRETSOURCE' not in body and b'import' not in body
    assert_headers(headers)


def test_should_refuse_an_absolute_form_request_target(server):
    status, headers, _ = call(server, 'GET', f'http://127.0.0.1:{server.port}/app.js', auth=False)
    assert status == 400
    assert_headers(headers)


@pytest.mark.parametrize('payload', [b'GARBAGE\r\n\r\n', b'GET /\r\n\r\n', b'GET / HTTP/9.9\r\n\r\n',
                                     b'GET /' + b'a' * 70000 + b' HTTP/1.1\r\n\r\n',
                                     b'BREW /api/state HTTP/1.1\r\nHost: x\r\n\r\n'],
                         ids=['garbage', 'http-0.9', 'bad-version', 'long-line', 'unknown-method'])
def test_should_send_the_headers_on_protocol_errors(server, payload):
    reply = raw_call(server, payload)
    head = reply.split(b'\r\n\r\n', 1)[0].decode('latin-1')
    assert head.startswith('HTTP/1.')
    for name, value in HEADERS.items():
        assert f'{name}: {value}' in head
    assert b'GARBAGE' not in reply and b'BREW' not in reply.split(b'\r\n\r\n', 1)[-1]


def test_should_not_send_server_version_details(server):
    _, headers, _ = call(server, 'GET', '/', auth=False)
    assert headers['Server'] == 'SiftFetch'


# --- modes and values ------------------------------------------------------------------------


def test_should_return_read_only_state_in_blocked_mode(server, env, tmp_path):
    init_policy()
    folder = tmp_path / 'isolated-home' / '.agent-security-suite'
    folder.mkdir(parents=True)
    (folder / 'manifest.json').write_text('{"schema": 1, "modules": {"siftfetch": {}}}')
    before = snapshot(env)
    state = json.loads(call(server, 'GET', '/api/state')[2])
    assert state['mode'] == 'blocked' and state['read_only'] is True
    for body in ({'toggle': 'T3', 'value': 'deny'}, {'level': 'lockdown'}, {'blocked_site': 'a.example'},
                 {'register': {'clients': ['codex'], 'scope': 'user'}}):
        plan = json.loads(call(server, 'POST', '/api/plan', body)[2])
        assert plan['plan_id'] is None and plan['refused'][0]['code'] == 'suite-settings-unsupported'
    assert snapshot(env) == before


def _plant(env):
    cli.initialize()
    base = ep.policy_dir()
    (base / 'identifiers.json').write_text(json.dumps({'version': 1, 'values': [
        {'label': CANARY + '-label', 'value': CANARY + 'secretvalue', 'kind': 'text', 'class': 'exact'}]}))
    init_policy(blocked_domains=[CANARY + '-blocked.example'], cookie_origins=[f'https://{CANARY}-login.example'],
                contact_alias=CANARY + '@alias-mail.example', substitute={'name': CANARY + ' Substitute'},
                mcp_local_tools=[CANARY + '_tool'], guard_lock={'enabled': False, 'paths': ['C:/' + CANARY]})
    target = cli._targets('codex', 'user', env.home)[0]
    target.parent.mkdir(parents=True)
    target.write_text(f'[env]\nTOKEN = "{CANARY}-client-token"\n')


def test_should_never_send_a_planted_value_or_the_typed_host_from_any_route(server, env, capsys):
    _plant(env)
    replies = []
    for method, path, body in [
            ('GET', '/api/state', None), ('POST', '/api/checks', {}), ('GET', '/api/remove?client=codex&scope=user', None),
            ('GET', '/api/remove?client=claude&scope=user', None),
            ('POST', '/api/plan', {'blocked_site': CANARY + '-new.example'}),
            ('POST', '/api/plan', {'blocked_site': CANARY + '-blocked.example'}),
            ('POST', '/api/plan', {'blocked_site': CANARY + '/x'}), ('POST', '/api/plan', {'toggle': CANARY, 'value': 1}),
            ('POST', '/api/plan', {'register': {'clients': ['codex'], 'scope': 'user', 'level': 'lockdown'}}),
            ('POST', '/api/heartbeat', {}), ('GET', '/', None), ('GET', f'/{CANARY}', None),
            ('POST', '/api/owner-step', {'toggle': CANARY})] + [
            ('POST', '/api/owner-step', {'toggle': row['id']}) for row in settings_model.CATALOGUE]:
        status, headers, reply = call(server, method, path, body)
        replies.append(reply)
        if path == '/api/plan' and status == 200 and json.loads(reply).get('plan_id'):
            replies.append(call(server, 'POST', '/api/apply', {'plan_id': json.loads(reply)['plan_id']})[2])
        replies.append(str(dict(headers)).encode())
    replies.append(call(server, 'GET', '/api/state')[2])
    captured = capsys.readouterr()
    text = b''.join(replies).decode('utf-8', 'replace').lower() + captured.out + captured.err
    assert CANARY not in text
    assert token(server) not in captured.out + captured.err
    assert CANARY + '-new.example' in json.loads((ep.policy_dir() / 'config.json').read_text())['blocked_domains']


# --- launch ---------------------------------------------------------------------------------


def test_should_open_the_browser_at_the_token_address_and_serve_until_close(env, clock):
    seen, done = [], threading.Event()
    def opener(url):
        seen.append(url)
        threading.Thread(target=lambda: (call(Holder.srv, 'POST', '/api/close', {}), done.set())).start()
        return True
    class Holder:
        srv = None
    real_start = settings_ui.start
    def start(*args, **kwargs):
        Holder.srv = real_start(*args, session=env, clock=clock, poll=0.01)
        return Holder.srv
    notified = []
    result = []
    worker = threading.Thread(target=lambda: result.append(settings_ui.serve(
        env.home, None, opener, notify=notified.append, _start=start)))
    worker.start()
    worker.join(10)
    assert not worker.is_alive() and result == [0]
    assert seen == [Holder.srv.url] and '#s=' in seen[0] and notified == []


@pytest.mark.parametrize('opener', [lambda url: False, lambda url: (_ for _ in ()).throw(OSError('no browser'))])
def test_should_show_the_address_when_no_browser_opens(env, clock, opener):
    notified = []
    holder = {}
    def start(*args, **kwargs):
        holder['srv'] = settings_ui.start(session=env, clock=clock, poll=0.01)
        return holder['srv']
    def notify(url):
        notified.append(url)
        threading.Thread(target=call, args=(holder['srv'], 'POST', '/api/close', {})).start()
    assert settings_ui.serve(env.home, None, opener, notify=notify, _start=start) == 0
    assert notified == [holder['srv'].url]


def test_main_should_pass_project_and_no_browser(monkeypatch, tmp_path, capsys):
    calls = []
    monkeypatch.setattr(settings_ui, 'serve', lambda home, project, open_browser, **kw: calls.append(
        (home, project, open_browser, kw)) or 0)
    assert settings_ui.main(['--no-browser', '--project', str(tmp_path)]) == 0
    home, project, opener, kwargs = calls[0]
    assert home is None and project == tmp_path.resolve() and opener is None and callable(kwargs['announce'])
    assert settings_ui.main([]) == 0 and calls[1][2] is not None
    assert settings_ui.main(['--project', str(tmp_path / 'missing')]) == 2
    assert 'missing' not in capsys.readouterr().err


def test_main_should_print_the_address(monkeypatch, capsys):
    def serve(home, project, open_browser, *, announce, **kw):
        announce('http://127.0.0.1:5/#s=t')
        return 0
    monkeypatch.setattr(settings_ui, 'serve', serve)
    assert settings_ui.main(['--no-browser']) == 0
    assert 'http://127.0.0.1:5/#s=t' in capsys.readouterr().out
