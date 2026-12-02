"""The window's remaining dead ends, closed in the window (vision S-3).

SiftFetch's own TOML settings file in a layout the in-place editor refuses gets the
confirmed whole-file rewrite; a read-only, linked or unreadable app file gets "Show
this file in its folder" (the page sends an id the server issued, never a path) and,
for read-only, "Make this file writable and try again" after the native Yes.
"""
import json
import os
from pathlib import Path
import stat
import tomllib

import pytest

from siftfetch import cli, egress_policy as ep, management, settings_model, settings_ui
from siftfetch.settings_model import Session

CANARY = 'canary-private-7f3e.example'
OLD_PY = 'C:/Old/python.exe'


class FakeConfirm:
    def __init__(self, answer):
        self.answer, self.asked = answer, []

    def available(self):
        return True

    def ask(self, text):
        self.asked.append(text)
        return self.answer


class FakeReveal:
    def __init__(self, ok=True):
        self.ok, self.shown = ok, []

    def show(self, path):
        self.shown.append(Path(path))
        return self.ok


@pytest.fixture
def home(tmp_path, monkeypatch):
    folder = tmp_path / 'home'
    folder.mkdir()
    monkeypatch.setenv('SIFTFETCH_HOME', str(folder / '.siftfetch'))
    monkeypatch.setattr(Path, 'home', lambda: folder)
    monkeypatch.delenv('CLAUDE_CONFIG_DIR', raising=False)
    monkeypatch.delenv('CODEX_HOME', raising=False)
    monkeypatch.setattr(ep, '_cached', None)
    monkeypatch.setattr(management, 'temporary_interpreter', lambda: False)
    cli.initialize()
    return folder


def model(home, answer='yes', reveal=None):
    return Session(home, open_editor=lambda p: None, which=lambda n: None, confirm=FakeConfirm(answer), reveal=reveal)


# --- 1. SiftFetch's own TOML settings file ---------------------------------------------------

def toml_policy(home):
    """config.toml in place of config.json, with a private value and comments."""
    folder = ep.policy_dir()
    config = json.loads((folder / 'config.json').read_text())
    (folder / 'config.json').unlink()
    config['sightings'] = 'off'
    config['blocked_domains'] = [CANARY]
    from siftfetch.client_entries import dump_toml
    text = '# my notes: ' + CANARY + '\n' + dump_toml(config)
    (folder / 'config.toml').write_text(text)
    ep._cached = None
    return folder / 'config.toml'


@pytest.fixture
def unusual_layout(monkeypatch):
    # No policy layout found that the in-place editor refuses (see the summary); this
    # makes it refuse, as it would for one.
    def refuse(text, intended):
        raise ValueError(management.HANDOFF)
    monkeypatch.setattr(management, 'edit_toml', refuse)


@pytest.mark.parametrize('request_body,key,value', [
    ({'toggle': 'T6', 'value': 'on'}, 'sightings', 'on'),               # a raise
    ({'toggle': 'T8', 'value': False}, 'cookies_attended_only', False),  # a lowering
])
def test_policy_rewrite_is_offered_and_applied_only_after_yes_even_for_a_raise(home, unusual_layout, capsys,
                                                                                request_body, key, value):
    path = toml_policy(home)
    before = path.read_bytes()
    session = model(home)
    first = session.plan(request_body)
    refused = first['refused'][0]
    assert first['plan_id'] is None and refused['code'] == 'policy-layout'
    assert refused['rewrite'] == {'policy_rewrite': request_body}
    assert os.path.join('~', '.siftfetch', 'config.toml') in refused['words']
    plan = session.plan(refused['rewrite'])
    assert plan['confirmation']['required']
    assert plan['confirmation']['words'].startswith('This rewrites' if key == 'sightings' else 'This makes')
    assert any('comments and layout' in item['words'] for item in plan['items'])
    assert path.read_bytes() == before
    reply = session.apply(plan['plan_id'])
    assert reply['changed'] and all(r['ok'] for r in reply['results']), reply
    assert 'Rewrite SiftFetch' in session._confirm.asked[0]
    data = tomllib.loads(path.read_text())
    assert data[key] == value and data['blocked_domains'] == [CANARY]
    assert '# my notes' not in path.read_text()
    assert list(path.parent.glob('config.toml.siftfetch-backup-*'))
    shown = json.dumps([first, plan, reply]) + ' '.join(session._confirm.asked) + capsys.readouterr().out
    assert CANARY not in shown


def test_policy_rewrite_changes_nothing_after_no(home, unusual_layout):
    path = toml_policy(home)
    before = path.read_bytes()
    session = model(home, 'no')
    offer = session.plan({'toggle': 'T6', 'value': 'on'})['refused'][0]['rewrite']
    plan = session.plan(offer)
    assert session.apply(plan['plan_id'])['changed'] is False
    assert path.read_bytes() == before and not list(path.parent.glob('config.toml.siftfetch-backup-*'))


def test_policy_write_puts_the_file_back_when_the_read_back_differs(home, unusual_layout, monkeypatch):
    path = toml_policy(home)
    before = path.read_bytes()
    original = management._parsed
    calls = []
    def parsed(p, text):
        calls.append(p)
        value = original(p, text)
        return {**value, 'tampered': True} if len(calls) % 2 == 1 else value
    monkeypatch.setattr(management, '_parsed', parsed)
    session = model(home)
    plan = session.plan(session.plan({'toggle': 'T6', 'value': 'on'})['refused'][0]['rewrite'])
    results = session.apply(plan['plan_id'])['results']
    assert [r['code'] for r in results if not r['ok']] == ['verify-failed']
    assert path.read_bytes() == before


def test_policy_rewrite_request_cannot_nest_or_wrap_itself(home):
    session = model(home)
    for body in ({'policy_rewrite': {'policy_rewrite': {'toggle': 'T6', 'value': 'on'}}},
                 {'policy_rewrite': {}}, {'policy_rewrite': 'yes'},
                 {'policy_rewrite': {'make_writable': {'id': 'x'}}}):
        assert session.plan(body) == {'error': settings_model.error('bad-request')}, body


# --- 2. read-only, linked and unreadable app files -------------------------------------------

def claude_settings(home):
    settings, state = cli._targets('claude', 'user', home)
    settings.parent.mkdir(parents=True, exist_ok=True)
    settings.write_text(json.dumps({'hooks': {'PreToolUse': [{'matcher': '.*', 'hooks': [
        {'type': 'command', 'command': f'"{OLD_PY}" -I -m siftfetch.hook'}]}]}}))
    return settings


@pytest.fixture
def read_only(home):
    settings = claude_settings(home)
    os.chmod(settings, stat.S_IREAD)
    yield settings
    os.chmod(settings, stat.S_IREAD | stat.S_IWRITE)


def test_read_only_file_offers_show_and_make_writable(home, read_only):
    reveal = FakeReveal()
    session = model(home, reveal=reveal)
    refused = session.plan({'remove': {'client': 'claude', 'scope': 'user'}})['refused'][0]
    assert refused['code'] == 'file-read-only' and refused['writable'] is True and refused['can_show'] is True
    assert str(read_only) not in json.dumps(refused) and 'path' not in refused
    assert session.reveal(refused['file_id']) == {'shown': True} and reveal.shown == [read_only]
    plan = session.plan({'make_writable': {'id': refused['file_id']}})
    assert plan['plan_id'] and plan['confirmation']['required']
    reply = session.apply(plan['plan_id'])
    assert reply['changed'] and all(r['ok'] for r in reply['results']), reply
    asked = session._confirm.asked[0]
    assert 'writable' in asked and 'Remove SiftFetch from Claude Code' in asked
    assert os.access(read_only, os.W_OK)
    assert json.loads(read_only.read_text()).get('hooks') in (None, {})


def test_make_writable_changes_nothing_after_no(home, read_only):
    session = model(home, 'no')
    refused = session.plan({'remove': {'client': 'claude', 'scope': 'user'}})['refused'][0]
    plan = session.plan({'make_writable': {'id': refused['file_id']}})
    assert session.apply(plan['plan_id'])['changed'] is False
    assert not os.access(read_only, os.W_OK)


def test_reveal_takes_only_an_issued_id(home, read_only):
    reveal = FakeReveal()
    session = model(home, reveal=reveal)
    assert session.reveal('made-up')['error']['code'] == 'bad-request'
    assert session.reveal(str(read_only))['error']['code'] == 'bad-request'
    assert settings_ui._reveal(session, {'path': str(read_only)}) is None
    assert settings_ui._reveal(session, {'id': 'x', 'path': str(read_only)}) is None
    assert session.plan({'make_writable': {'id': 'made-up'}})['refused'][0]['code'] == 'bad-request'
    assert reveal.shown == []
    assert '/api/reveal' in settings_ui._ROUTES


def test_reveal_without_a_file_manager_says_so(home, read_only):
    session = model(home)
    refused = session.plan({'remove': {'client': 'claude', 'scope': 'user'}})['refused'][0]
    assert refused['can_show'] is False
    assert session.reveal(refused['file_id'])['error']['code'] == 'reveal-unavailable'
    failing = model(home, reveal=FakeReveal(ok=False))
    refused = failing.plan({'remove': {'client': 'claude', 'scope': 'user'}})['refused'][0]
    assert failing.reveal(refused['file_id'])['error']['code'] == 'reveal-failed'


def test_unreadable_file_offers_show_but_not_writable(home):
    settings = cli._targets('claude', 'user', home)[0]
    settings.mkdir(parents=True)  # a folder where the file should be: it can't be opened
    session = model(home, reveal=FakeReveal())
    refused = session.plan({'remove': {'client': 'claude', 'scope': 'user'}})['refused'][0]
    assert refused['code'] == 'file-unreadable' and refused['can_show'] is True and 'writable' not in refused


def test_linked_file_offers_show(home, tmp_path):
    real = tmp_path / 'elsewhere.json'
    real.write_text('{}')
    settings = cli._targets('claude', 'user', home)[0]
    settings.parent.mkdir(parents=True)
    try:
        os.symlink(real, settings)
    except (OSError, NotImplementedError):
        pytest.skip('symbolic links need a privilege this account lacks')
    session = model(home, reveal=FakeReveal())
    refused = session.plan({'remove': {'client': 'claude', 'scope': 'user'}})['refused'][0]
    assert refused['code'] == 'file-link' and refused['can_show'] is True and 'writable' not in refused


def test_the_native_file_manager_runs_without_a_shell(monkeypatch, tmp_path):
    import importlib.util
    from siftfetch import native_dialogs
    # A separate copy of the module, so conftest's guard on the real one stays in place.
    spec = importlib.util.spec_from_file_location('native_dialogs_copy', native_dialogs.__file__)
    copy = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(copy)
    started = []
    monkeypatch.setattr(copy.subprocess, 'Popen', lambda args, **kw: started.append((args, kw)))
    reveal = copy._reveal
    target = tmp_path / 'a folder' / 'settings.json'
    assert reveal(target) is True
    args, kwargs = started[0]
    assert isinstance(args, list) and 'shell' not in kwargs
    if os.name == 'nt':
        assert args[0].lower().endswith('explorer.exe') and args[1:] == ['/select,', str(target)]
