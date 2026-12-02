"""The settings page files: structure, labels, CSP fit, no external URL, safe DOM calls, routes, error text,
token contrast in both themes, and the page's requests against the real loopback server."""
import http.client
from html.parser import HTMLParser
import json
from pathlib import Path
import re

import pytest

from siftfetch import cli, egress_policy as ep, management, settings_model, settings_ui

PAGE = Path(__file__).resolve().parents[1] / 'src' / 'siftfetch' / 'settings_page'
HTML = (PAGE / 'index.html').read_text(encoding='utf-8')
JS = (PAGE / 'app.js').read_text(encoding='utf-8')
CSS = (PAGE / 'app.css').read_text(encoding='utf-8')
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; "
       "frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
# The error codes the design names (states-and-errors @ Errors) plus the page's own server-gone.
DESIGN_CODES = ('policy-unreadable', 'identifiers-missing', 'refused-not-tightening', 'partial-write', 'write-failed',
                'client-changed', 'client-malformed', 'entry-differs', 'temporary-python', 'config-dir-relative',
                'value-checks-off-by-environment', 'suite-manifest-unreadable', 'suite-settings-unsupported',
                'editor-failed', 'session-ended', 'bad-request', 'server-gone')
CONTROLS = ('input', 'button', 'select', 'textarea')


class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.elements = []
        self.labels_for = set()
        self.open_labels = 0
        self.inline_script = False
        self._script_has_src = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        self.elements.append((tag, attrs, self.open_labels > 0))
        if tag == 'label':
            self.open_labels += 1
            if attrs.get('for'):
                self.labels_for.add(attrs['for'])
        if tag == 'script':
            self._script_has_src = bool(attrs.get('src'))

    def handle_endtag(self, tag):
        if tag == 'label':
            self.open_labels -= 1
        if tag == 'script':
            self._script_has_src = None

    def handle_data(self, data):
        if self._script_has_src is False and data.strip():
            self.inline_script = True


@pytest.fixture(scope='module')
def page():
    parser = Page()
    parser.feed(HTML)
    return parser


def text_keys():
    block = re.search(r'const TEXT = Object\.freeze\(\{(.*?)\n  \}\);', JS, re.S).group(1)
    return set(re.findall(r'^\s{4}(\w+):', block, re.M))


def error_codes():
    block = re.search(r'const ERROR_TEXT = Object\.freeze\(\{(.*?)\n  \}\);', JS, re.S).group(1)
    return set(re.findall(r"^\s{4}'([a-z-]+)': \[", block, re.M))


def function_body(name):
    start = JS.index(f'function {name}(')
    depth, i = 0, JS.index('{', start)
    for j in range(i, len(JS)):
        depth += {'{': 1, '}': -1}.get(JS[j], 0)
        if depth == 0:
            return JS[i:j + 1]
    raise AssertionError(name)


# --- structure and labels -----------------------------------------------------------------


def test_should_declare_language_viewport_title_and_no_referrer(page):
    tags = {tag: attrs for tag, attrs, _ in page.elements}
    assert tags['html'].get('lang') == 'en'
    metas = [attrs for tag, attrs, _ in page.elements if tag == 'meta']
    assert {'name': 'viewport', 'content': 'width=device-width, initial-scale=1'} in metas
    assert {'name': 'referrer', 'content': 'no-referrer'} in metas
    assert '<title>' in HTML


def test_should_label_every_control_in_the_markup(page):
    for tag, attrs, inside_label in page.elements:
        if tag not in CONTROLS:
            continue
        named = (inside_label or attrs.get('id') in page.labels_for or attrs.get('aria-label')
                 or attrs.get('aria-labelledby') or attrs.get('data-label'))
        assert named, (tag, attrs)


def test_should_label_every_control_the_script_creates():
    # Controls come only from helpers that attach a visible label or set the button's text.
    created = re.findall(r"(?:el|createElement)\('(input|button|select|textarea)'", JS)
    assert created and not {'select', 'textarea'} & set(created)
    for match in re.finditer(r"el\('button', \{([^}]*)\}", JS):
        assert re.search(r'\btext\b', match.group(1)), match.group(0)
    for helper in ('makeSwitch', 'makeRadio', 'makeCheckbox', 'makeTextField'):
        body = function_body(helper)
        assert "el('input'" in body and "el('label'" in body and 'for: id' in body, helper
    inputs = len(re.findall(r"el\('input'", JS))
    assert inputs == 4, 'every input is created by one of the four labelled helpers'


def test_should_expose_switch_state_and_use_native_dialogs():
    assert "role: 'switch'" in function_body('makeSwitch')
    assert HTML.count('<dialog ') == 2 and 'aria-labelledby="review-title"' in HTML
    assert '.showModal()' in JS and "addEventListener('close', onDialogClosed)" in JS
    assert 'role="status" aria-live="polite"' in HTML


def test_should_have_a_text_entry_for_every_static_text_key(page):
    keys = text_keys()
    used = {attrs['data-text'] for _, attrs, _ in page.elements if 'data-text' in attrs}
    used |= {attrs['data-label'] for _, attrs, _ in page.elements if 'data-label' in attrs}
    assert used and used <= keys
    for key in set(re.findall(r'TEXT\.(\w+)', JS)):
        assert key in keys, key


def test_should_build_the_navigation_from_one_list_and_mark_the_current_screen():
    nav = re.search(r'const NAV = Object\.freeze\(\[(.*?)\]\);', JS, re.S).group(1)
    assert re.findall(r"id: '(\w+)'", nav) == ['overview', 'protections', 'checks', 'remove']
    assert "setAttribute('aria-current', 'page')" in JS
    for screen in ('overview', 'protections', 'checks', 'remove', 'closed'):
        assert f'id="screen-{screen}"' in HTML and f'id="h-{screen}"' in HTML


def test_should_use_a_logical_heading_order(page):
    levels = [int(tag[1]) for tag, _, _ in page.elements if re.fullmatch(r'h[1-6]', tag)]
    assert levels[0] == 1 and levels.count(1) == 1
    assert all(b - a <= 1 for a, b in zip(levels, levels[1:]))


# --- CSP fit, external URLs, DOM safety, token handling ------------------------------------


def test_should_have_no_inline_script_or_style(page):
    assert not page.inline_script
    for tag, attrs, _ in page.elements:
        assert tag != 'style'
        assert 'style' not in attrs
        assert not [a for a in attrs if a.startswith('on')], (tag, attrs)
        if tag == 'script':
            assert attrs.get('src') == '/app.js'
    assert not re.search(r'\.style\b|cssText|setAttribute\(\s*[\'"]style|insertRule', JS)
    assert "key === 'style'" in function_body('el')


@pytest.mark.parametrize('name, text', [('index.html', HTML), ('app.js', JS), ('app.css', CSS)],
                         ids=['index.html', 'app.js', 'app.css'])
def test_should_load_nothing_from_outside_the_page(name, text):
    assert not re.search(r'https?:|wss?:|//[a-z0-9]', re.sub(r'/\*.*?\*/', '', text, flags=re.S), re.I), name
    assert '@import' not in text and 'url(' not in text
    for match in re.findall(r'(?:src|href)="([^"]*)"', text):
        assert match in ('/app.js', '/app.css'), match


def test_should_never_call_html_parsing_or_eval_in_the_script():
    code = re.sub(r'/\*.*?\*/', '', JS, flags=re.S)
    for banned in ('innerHTML', 'outerHTML', 'insertAdjacentHTML', 'document.write', 'eval(', 'new Function',
                   'DOMParser', 'createContextualFragment', 'srcdoc', 'javascript:'):
        assert banned not in code, banned
    assert not re.search(r'setTimeout\(\s*[\'"`]|setInterval\(\s*[\'"`]', code)


def test_should_keep_the_token_in_memory_and_send_it_only_as_the_header():
    assert 'localStorage' not in JS and 'sessionStorage' not in JS and 'document.cookie' not in JS
    assert 'indexedDB' not in JS
    take = function_body('takeToken')
    assert "startsWith('#s=')" in take and 'history.replaceState' in take
    assert "addEventListener('hashchange'" in JS
    api = function_body('api')
    assert "'X-SiftFetch-Session': app.token" in api and "referrerPolicy: 'no-referrer'" in api
    assert "headers['Content-Type'] = 'application/json'" in api and "credentials: 'omit'" in api
    assert JS.count('app.token') == 3  # declared, set from the fragment, sent in the header


def test_should_use_only_routes_the_server_has_and_every_one_of_them():
    used = set(re.findall(r"'(/api/[a-z-]+)'", JS))
    assert used == set(settings_ui._ROUTES)
    for name, (method, _) in settings_ui._ROUTES.items():
        key = re.search(rf"(\w+): '{re.escape(name)}'", JS).group(1)
        assert re.search(rf"api\('{method}', ROUTES\.{key}\b", JS), (name, method)


def test_should_have_words_for_every_error_code():
    codes = error_codes()
    assert set(DESIGN_CODES) <= codes
    assert set(settings_model.ERRORS) <= codes
    block = re.search(r'const ERROR_TEXT = Object\.freeze\(\{(.*?)\n  \}\);', JS, re.S).group(1)
    for code in codes:
        entry = re.search(rf"'{code}': \[(.*?)\],(?:\n|$)", block, re.S).group(1)
        parts = re.findall(r"'((?:[^'\\]|\\.)+)'", entry)
        assert len(parts) == 2 and all(len(p) > 15 for p in parts), code


def test_should_show_the_servers_words_first_and_never_advise_a_reload():
    body = function_body('errorBlock')
    assert 'str(detail && detail.words) || fallback[0]' in body
    assert 'str(detail && detail.what_to_do) || fallback[1]' in body
    block = re.search(r'const ERROR_TEXT = Object\.freeze\(\{(.*?)\n  \}\);', JS, re.S).group(1)
    for sentence in re.findall(r"[^.']*[Rr]eload[^.']*\.", block):
        assert 'does not bring the session back' in sentence, sentence
    # The page's fallback matches the server's fixed text for every code they share.
    for code, (words, what) in settings_model.ERRORS.items():
        entry = re.search(rf"'{code}': \[(.*?)\],(?:\n|$)", block, re.S).group(1)
        page_words, page_what = re.findall(r"'((?:[^'\\]|\\.)+)'", entry)
        assert (page_words.replace('’', "'"), page_what.replace('’', "'")) == (words, what), code


# --- tokens and contrast --------------------------------------------------------------------


def tokens(block):
    return dict(re.findall(r'--(color-[a-z-]+):\s*(#[0-9A-Fa-f]{6})\s*;', block))


def themes():
    light = tokens(re.search(r':root \{(.*?)\n\}', CSS, re.S).group(1))
    dark_block = re.search(r'@media \(prefers-color-scheme: dark\) \{\s*:root \{(.*?)\}', CSS, re.S).group(1)
    return {'light': light, 'dark': {**light, **tokens(dark_block)}}


def luminance(hex_colour):
    channels = [int(hex_colour[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    r, g, b = [c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contrast(a, b):
    high, low = sorted((luminance(a), luminance(b)), reverse=True)
    return (high + 0.05) / (low + 0.05)


TEXT_PAIRS = [(fg, bg) for fg in ('text-primary', 'text-secondary', 'status-ok', 'status-pending', 'status-error')
              for bg in ('surface-page', 'surface-row')] + [('action-text', 'action-bg')]
NON_TEXT_PAIRS = [(fg, bg) for fg in ('accent-rule', 'focus', 'border-control')
                  for bg in ('surface-page', 'surface-row')] + [('action-bg', 'surface-row')]


@pytest.mark.parametrize('theme', ['light', 'dark'])
def test_should_meet_text_contrast_in_both_themes(theme):
    colours = themes()[theme]
    for fg, bg in TEXT_PAIRS:
        ratio = contrast(colours['color-' + fg], colours['color-' + bg])
        assert ratio >= 4.5, (theme, fg, bg, round(ratio, 2))


@pytest.mark.parametrize('theme', ['light', 'dark'])
def test_should_meet_non_text_contrast_in_both_themes(theme):
    colours = themes()[theme]
    for fg, bg in NON_TEXT_PAIRS:
        ratio = contrast(colours['color-' + fg], colours['color-' + bg])
        assert ratio >= 3, (theme, fg, bg, round(ratio, 2))


def test_should_keep_dark_foregrounds_readable_on_a_dimmed_screen():
    colours = themes()['dark']
    for fg in ('text-primary', 'text-secondary', 'status-ok', 'status-pending', 'status-error'):
        assert luminance(colours['color-' + fg]) >= 0.30, fg
    assert luminance(colours['color-surface-page']) > 0  # lifted grey, not pure black


def test_should_take_every_colour_from_the_tokens():
    outside = re.sub(r':root \{.*?\n\}', '', CSS, count=1, flags=re.S)
    outside = re.sub(r'@media \(prefers-color-scheme: dark\) \{\s*:root \{.*?\}\s*\}', '', outside, flags=re.S)
    assert not re.findall(r'#[0-9A-Fa-f]{3,8}\b', outside)


def test_should_respect_reduced_motion_and_size_targets():
    reduced = re.search(r'@media \(prefers-reduced-motion: reduce\) \{(.*?)\n\}', CSS, re.S).group(1)
    assert '--motion-open: 0ms' in reduced
    assert 'animation: dialog-open var(--motion-open)' in CSS
    assert '--target-min: 44px' in CSS
    for rule in ('.button', '.nav-item', '.text-input', 'summary', '.choice,\n.switch'):
        body = re.search(re.escape(rule) + r' \{(.*?)\}', CSS, re.S).group(1)
        assert 'min-height: var(--target-min)' in body, rule
    assert re.search(r'input\[type="checkbox"\],\s*input\[type="radio"\] \{[^}]*width: 24px;[^}]*height: 24px;', CSS)


def test_should_show_state_without_colour_alone():
    # Every state class also has words: the rule pattern repeats them, and status text carries a prefix.
    assert 'border-left-style: dashed' in CSS and 'border-left-style: dotted' in CSS
    for key in ('statusPass', 'statusFail', 'statusInfo', 'resultWritten', 'resultRefused', 'problemPrefix'):
        assert key in text_keys()


# --- the page against the real server -------------------------------------------------------


@pytest.fixture
def server(tmp_path, monkeypatch):
    home = tmp_path / 'home'
    home.mkdir()
    monkeypatch.setattr(Path, 'home', lambda: home)
    monkeypatch.delenv('CLAUDE_CONFIG_DIR', raising=False)
    monkeypatch.delenv('CODEX_HOME', raising=False)
    monkeypatch.setattr(ep, '_cached', None)
    monkeypatch.setattr(management, 'temporary_interpreter', lambda: False)
    monkeypatch.setattr(settings_ui, 'PAGE_DIR', PAGE)
    opened = []
    session = settings_model.Session(home, open_editor=opened.append, which=lambda name: None)
    cli.initialize()
    ep._cached = None
    srv = settings_ui.start(session=session, poll=0.05)
    srv.opened = opened
    yield srv
    srv.close()
    assert srv.wait(5)


def request(srv, method, path, body=None, *, page_headers=True, content_type=True):
    """A request shaped as app.js and the browser send it: Host, Origin on POST, same-origin fetch."""
    conn = http.client.HTTPConnection('127.0.0.1', srv.port, timeout=5)
    try:
        headers = {'Host': f'127.0.0.1:{srv.port}'}
        if page_headers:
            headers['X-SiftFetch-Session'] = srv.url.split('#s=', 1)[1]
            headers['Sec-Fetch-Site'] = 'same-origin'
        data = None
        if method == 'POST':
            headers['Origin'] = srv.origin
            data = json.dumps(body if body is not None else {}).encode()
            if content_type:
                headers['Content-Type'] = 'application/json'
        conn.request(method, path, body=data, headers=headers)
        response = conn.getresponse()
        return response.status, response.headers, response.read()
    finally:
        conn.close()


def test_should_serve_the_page_files_with_their_types_and_headers(server):
    for path, kind, name in (('/', 'text/html', 'index.html'), ('/app.js', 'text/javascript', 'app.js'),
                             ('/app.css', 'text/css', 'app.css')):
        status, headers, body = request(server, 'GET', path, page_headers=False)
        assert status == 200 and headers['Content-Type'] == kind + '; charset=utf-8'
        assert body == (PAGE / name).read_bytes()
        assert headers['Content-Security-Policy'] == CSP and 'unsafe-inline' not in CSP
        assert headers['X-Content-Type-Options'] == 'nosniff' and headers['Referrer-Policy'] == 'no-referrer'
        assert headers['X-Frame-Options'] == 'DENY' and headers['Cache-Control'] == 'no-store'


def test_should_accept_every_request_the_page_sends(server):
    status, _, body = request(server, 'GET', '/api/state')
    state = json.loads(body)
    assert status == 200 and state['level']['id'] == 'standard' and state['never_asks']
    rows = {row['id']: row for group in state['groups'] for row in group['rows']}
    assert {row['kind'] for row in rows.values()} == {'client', 'choice', 'switch', 'add', 'unavailable'}
    assert request(server, 'POST', '/api/checks', {})[0] == 200
    assert request(server, 'GET', '/api/remove?client=claude&scope=user')[0] == 200
    assert request(server, 'POST', '/api/heartbeat', {})[0] == 200
    plan = json.loads(request(server, 'POST', '/api/plan', {'toggle': 'T11', 'value': True})[2])
    assert plan['plan_id'] and plan['items']
    result = json.loads(request(server, 'POST', '/api/apply', {'plan_id': plan['plan_id']})[2])
    assert result['results'][0]['ok'] is True
    reread = json.loads(request(server, 'GET', '/api/state')[2])
    t11 = next(r for g in reread['groups'] for r in g['rows'] if r['id'] == 'T11')
    assert t11['value'] is True and t11['words'] == 'On: confirmed in your settings file.'
    step = json.loads(request(server, 'POST', '/api/owner-step', {'toggle': 'T8'})[2])
    assert step['key'] == 'cookies_attended_only' and server.opened == []
    request(server, 'POST', '/api/owner-step', {'toggle': 'T8', 'open': True})
    assert len(server.opened) == 1
    refused = json.loads(request(server, 'POST', '/api/plan', {'blocked_site': 'http://bad.example/x'})[2])
    assert refused['plan_id'] is None and refused['refused'][0]['id'] == 'T7'
    assert request(server, 'POST', '/api/close', {})[0] == 200
    assert server.wait(5)


def test_should_need_the_header_and_content_type_the_page_sends(server):
    status, _, body = request(server, 'GET', '/api/state', page_headers=False)
    assert status == 403 and json.loads(body)['error']['code'] == 'session-ended'
    assert 'session-ended' in error_codes()
    status, _, body = request(server, 'POST', '/api/checks', {}, content_type=False)
    assert status == 400 and json.loads(body)['error']['code'] == 'bad-request'
