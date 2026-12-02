"""Weakenings, removals and replaced entries from the settings window, behind a native confirmation.

The confirmer and folder picker are fakes injected into the Session; conftest
fails any test that would raise the real dialog or picker.
"""
import json
from pathlib import Path
import sys
import threading

import pytest

from siftfetch import cli, egress_policy as ep, management, native_dialogs, settings_model, settings_ui, shortcuts
from siftfetch.settings_model import Session

LOWERINGS = [  # (toggle, start config, lower value, key, expected)
    ('T3', {'shell_fetch': 'deny'}, 'off', 'shell_fetch', 'off'),
    ('T3', {'shell_fetch': 'deny'}, 'reroute', 'shell_fetch', 'reroute'),
    ('T4', {}, 'on-wall', 'browser_fetch', 'on-wall'),
    ('T5', {}, 'off', 'spotlight', 'off'),
    ('T5', {}, 'words', 'spotlight', 'words'),
    ('T6', {}, 'off', 'sightings', 'off'),
    ('T8', {}, False, 'cookies_attended_only', False),
    ('T9', {}, False, 'enabled', False),
    ('T10', {}, 'standard', 'secret_file_mode', 'standard'),
    ('T10', {}, 'off', 'secret_file_mode', 'off'),
    ('T11', {'guard_lock': True}, False, 'guard_lock', False),
    ('T11', {'guard_lock': {'enabled': True, 'paths': ['C:/owner-extra']}}, False, 'guard_lock', None),
]


class FakeConfirm:
    def __init__(self, answer='yes', available=True):
        self.answer, self.asked, self._available = answer, [], available

    def available(self):
        return self._available

    def ask(self, text):
        self.asked.append(text)
        if isinstance(self.answer, BaseException):
            raise self.answer
        return self.answer(text) if callable(self.answer) else self.answer


class FakePicker:
    def __init__(self, result=('cancelled', None), available=True):
        self.result, self._available, self.prompts = result, available, []

    def available(self):
        return self._available

    def pick(self, prompt):
        self.prompts.append(prompt)
        return self.result


@pytest.fixture
def home(tmp_path, monkeypatch):
    folder = tmp_path / 'home'
    folder.mkdir()
    monkeypatch.setenv('SIFTFETCH_HOME', str(tmp_path / 'policy'))
    monkeypatch.setattr(Path, 'home', lambda: folder)
    monkeypatch.delenv('CLAUDE_CONFIG_DIR', raising=False)
    monkeypatch.delenv('CODEX_HOME', raising=False)
    monkeypatch.setattr(ep, '_cached', None)
    monkeypatch.setattr(management, 'temporary_interpreter', lambda: False)
    return folder


def session(home, confirm=None, picker=None):
    return Session(home, open_editor=lambda path: None, which=lambda name: None, confirm=confirm, picker=picker)


def write(changes):
    cli.initialize()
    path = ep.policy_dir() / 'config.json'
    config = json.loads(path.read_text())
    config.update(changes)
    path.write_text(json.dumps(config))
    ep._cached = None


def config():
    return json.loads((ep.policy_dir() / 'config.json').read_text())


def snapshot(home):
    files = {}
    for base in (ep.policy_dir(), home):
        if base.exists():
            files.update({p: p.read_bytes() for p in base.rglob('*') if p.is_file()})
    return files


def install(home, client='claude'):
    model = session(home)
    plan = model.plan({'register': {'clients': [client], 'scope': 'user'}})
    assert all(r['ok'] for r in model.apply(plan['plan_id'])['results'])


# --- weakening a protection ------------------------------------------------------------------

@pytest.mark.parametrize('tid,start,value,key,expected', LOWERINGS)
def test_should_apply_each_lowering_only_after_a_confirmed_yes(home, tid, start, value, key, expected):
    write(start)
    confirm = FakeConfirm('yes')
    model = session(home, confirm)
    plan = model.plan({'toggle': tid, 'value': value})
    assert plan['plan_id'] and plan['confirmation']['required'] is True, plan
    assert plan['items'][0]['weakens'] is True and 'weaker' in plan['items'][0]['words']
    assert confirm.asked == []  # nothing is asked while planning
    reply = model.apply(plan['plan_id'])
    assert reply['changed'] is True and all(r['ok'] for r in reply['results']), reply
    assert len(confirm.asked) == 1
    label = settings_model._SPECS[tid]['label']
    assert label in confirm.asked[0] and 'weaker' in confirm.asked[0] and '(all your apps)' in confirm.asked[0]
    after = config()[key]
    if key == 'browser_fetch':
        after = after['mode']
    if expected is None:
        assert after['enabled'] is False and after['paths'] == ['C:/owner-extra']
    else:
        assert after == expected


@pytest.mark.parametrize('answer,code', [('no', 'confirmation-declined'), ('timeout', 'confirmation-timeout'),
                                         ('unavailable', 'confirmation-unavailable'),
                                         ('maybe', 'confirmation-failed'), (None, 'confirmation-failed'),
                                         (RuntimeError('dialog crashed'), 'confirmation-failed'),
                                         (OSError('no display'), 'confirmation-failed')])
def test_should_change_nothing_unless_the_dialog_answers_yes(home, answer, code):
    write({'shell_fetch': 'deny'})
    model = session(home, FakeConfirm(answer))
    plan = model.plan({'toggle': 'T3', 'value': 'off'})
    before = snapshot(home)
    reply = model.apply(plan['plan_id'])
    assert reply['changed'] is False and reply['results'][0]['code'] == code
    assert 'nothing was changed' in reply['results'][0]['words'].lower()
    assert snapshot(home) == before and config()['shell_fetch'] == 'deny'
    if code in ('confirmation-unavailable', 'confirmation-failed'):
        assert reply['fallback'] == [{'id': 'T3', 'command': None}]
    # The plan was used up: answering again later replays nothing.
    assert 'error' in model.apply(plan['plan_id'])


def test_should_return_an_owner_step_when_no_dialog_can_be_shown(home):
    write({'shell_fetch': 'deny'})
    for confirm in (None, FakeConfirm('yes', available=False)):
        model = session(home, confirm)
        plan = model.plan({'toggle': 'T3', 'value': 'off'})
        assert plan['plan_id'] is None and plan['items'] == []
        assert plan['refused'][0]['owner_step'] is True and plan['refused'][0]['id'] == 'T3'
        assert 'yourself' in plan['refused'][0]['words']
        assert confirm is None or confirm.asked == []


def test_should_never_ask_for_a_tightening_only_plan(home):
    write({'shell_fetch': 'off'})
    confirm = FakeConfirm('no')
    model = session(home, confirm)
    for request in ({'toggle': 'T3', 'value': 'deny'}, {'level': 'lockdown'}, {'blocked_site': 'new.example'}):
        plan = model.plan(request)
        assert plan['confirmation'] is None and not any(i.get('weakens') for i in plan['items'])
        assert all(r['ok'] for r in model.apply(plan['plan_id'])['results'])
    assert confirm.asked == [] and config()['shell_fetch'] == 'deny'


def test_should_apply_nothing_of_a_mixed_plan_when_declined(home):
    """Matching Standard raises a looser value and lowers a stronger one: all or nothing."""
    write({'shell_fetch': 'deny', 'sightings': 'off'})
    confirm = FakeConfirm('no')
    model = session(home, confirm)
    plan = model.plan({'match_level': 'standard'})
    assert plan['plan_id'] and plan['confirmation']['required']
    before = snapshot(home)
    assert model.apply(plan['plan_id'])['changed'] is False
    assert snapshot(home) == before
    confirm.answer = 'yes'
    plan = model.plan({'match_level': 'standard'})
    assert model.apply(plan['plan_id'])['changed'] is True
    assert config()['shell_fetch'] == 'reroute' and config()['sightings'] == 'on'
    assert settings_model.derive_level(config())['id'] == 'standard'


def test_should_offer_to_match_standard_when_stronger_values_are_kept(home):
    write({'shell_fetch': 'deny'})
    plan = session(home, FakeConfirm()).plan({'level': 'standard'})
    assert plan['offer'] == {'match_level': 'standard'}


def test_should_refuse_a_plan_whose_files_changed_while_the_dialog_was_open(home):
    write({'shell_fetch': 'deny'})

    def edit_then_yes(text):
        current = config()
        current['blocked_domains'] = ['changed.example']
        (ep.policy_dir() / 'config.json').write_text(json.dumps(current))
        return 'yes'
    model = session(home, FakeConfirm(edit_then_yes))
    plan = model.plan({'toggle': 'T3', 'value': 'off'})
    reply = model.apply(plan['plan_id'])
    assert reply['changed'] is False and 'while the confirmation window was open' in reply['results'][0]['words']
    assert config()['shell_fetch'] == 'deny'


def test_should_refuse_a_plan_whose_files_changed_between_review_and_apply(home):
    write({'shell_fetch': 'deny'})
    confirm = FakeConfirm('yes')
    model = session(home, confirm)
    plan = model.plan({'toggle': 'T3', 'value': 'off'})
    write({'spotlight': 'words'})
    assert model.apply(plan['plan_id'])['changed'] is False
    assert confirm.asked == [] and config()['shell_fetch'] == 'deny'


def test_should_refuse_a_second_apply_while_a_dialog_is_open(home):
    write({'shell_fetch': 'deny', 'sightings': 'on'})
    opened, release = threading.Event(), threading.Event()

    def wait_for_release(text):
        opened.set()
        assert release.wait(5)
        return 'yes'
    model = session(home, FakeConfirm(wait_for_release))
    first = model.plan({'toggle': 'T3', 'value': 'off'})
    second = model.plan({'toggle': 'T6', 'value': 'off'})
    replies = {}
    worker = threading.Thread(target=lambda: replies.setdefault('first', model.apply(first['plan_id'])))
    worker.start()
    assert opened.wait(5)
    busy = model.apply(second['plan_id'])
    assert busy['changed'] is False and busy['results'][0]['code'] == 'apply-busy'
    assert model.read_state()['level'] is not None  # the window keeps answering meanwhile
    release.set()
    worker.join(5)
    assert replies['first']['changed'] is True
    assert config()['shell_fetch'] == 'off' and config()['sightings'] == 'on'


def test_should_unblock_a_typed_site_without_listing_the_others(home):
    write({'blocked_domains': ['keep.example', 'drop.example']})
    confirm = FakeConfirm('yes')
    model = session(home, confirm)
    plan = model.plan({'unblock_site': 'drop.example'})
    assert 'keep.example' not in json.dumps(plan) and 'drop.example' not in json.dumps(plan)
    model.apply(plan['plan_id'])
    assert config()['blocked_domains'] == ['keep.example']
    assert 'drop.example' in confirm.asked[0] and 'keep.example' not in confirm.asked[0]
    absent = model.plan({'unblock_site': 'never.example'})
    assert [i['words'] for i in absent['items']] == [i['words'] for i in plan['items']]
    reply = model.apply(absent['plan_id'])
    assert reply['results'][0]['words'].startswith('Nothing needed changing')
    assert model.plan({'unblock_site': 'http://bad/path'})['refused'][0]['code'] == 'bad-request'


def test_should_say_when_browser_support_is_missing_on_turning_real_browser_reads_on(home, monkeypatch):
    write({})
    monkeypatch.setattr(settings_model, '_browser_extra', lambda: False)
    plan = session(home, FakeConfirm()).plan({'toggle': 'T4', 'value': 'on-wall'})
    assert any('browser support' in note for note in plan['notes'])


def test_should_turn_off_the_install_folder_lock(home):
    write({'guard_lock': {'enabled': True, 'paths': [*settings_model._install_folders(), 'C:/owner-extra']}})
    model = session(home, FakeConfirm('yes'))
    model.apply(model.plan({'toggle': 'T12', 'value': False})['plan_id'])
    assert config()['guard_lock'] == {'enabled': True, 'paths': ['C:/owner-extra']}


# --- removal and replacing an entry -------------------------------------------------------------

@pytest.mark.parametrize('client', ['claude', 'codex'])
def test_should_remove_an_app_after_a_confirmed_yes_like_uninstall_apply(home, client, capsys):
    write({})
    install(home, client)
    targets = cli._targets(client, 'user', home)
    confirm = FakeConfirm('yes')
    model = session(home, confirm)
    plan = model.plan({'remove': {'client': client, 'scope': 'user'}})
    assert plan['confirmation']['required'] and plan['items'][0]['weakens']
    name = settings_model._CLIENT_NAMES[client]
    reply = model.apply(plan['plan_id'])
    assert reply['changed'] is True and reply['results'][0]['words'].startswith('Removed SiftFetch from ' + name)
    assert ('Remove SiftFetch from ' + name) in confirm.asked[0]
    _, checks = cli.doctor_checks(client, 'user', home)
    assert any(c['status'] == 'FAIL' and 'MCP server entry' in c['check'] for c in checks)
    state = model.read_state()['clients'][client]['scopes']['user']['state']
    assert state == 'not-set-up'
    assert all(not path.exists() or 'siftfetch' not in path.read_text(encoding='utf-8').lower()
               or client == 'claude' for path in targets)


def test_should_remove_the_shortcut_with_the_last_app(home, capsys):
    write({})
    install(home, 'claude')
    assert shortcuts.state() == shortcuts.PRESENT
    model = session(home, FakeConfirm('yes'))
    model.apply(model.plan({'toggle': 'T1', 'value': False})['plan_id'])
    assert shortcuts.state() == shortcuts.MISSING


def test_should_offer_and_apply_a_replacement_for_a_differing_entry(home):
    write({})
    settings, app_state = cli._targets('claude', 'user', home)
    settings.parent.mkdir(parents=True)
    old_server = {'command': 'C:/old-install/python.exe', 'args': ['-I', '-m', 'siftfetch.server']}
    app_state.write_text(json.dumps({'mcpServers': {'siftfetch': old_server, 'other': {'command': 'node'}}}))
    confirm = FakeConfirm('yes')
    model = session(home, confirm)
    refused = model.plan({'toggle': 'T1', 'value': True})['refused'][0]
    assert refused['code'] == 'entry-differs' and refused['replace'] == {'client': 'claude', 'scope': 'user'}
    plan = model.plan({'replace': refused['replace']})
    assert plan['confirmation']['required'] and "Replace SiftFetch's entries" in plan['items'][0]['words']
    assert plan['items'][0]['replaces'] is True and 'weakens' not in plan['items'][0]
    assert plan['confirmation']['words'].startswith('This overwrites an entry')
    assert 'old-install' not in json.dumps(plan)  # words, never values or file contents
    reply = model.apply(plan['plan_id'])
    assert reply['changed'] and all(r['ok'] for r in reply['results']), reply
    servers = json.loads(app_state.read_text())['mcpServers']
    assert servers['other'] == {'command': 'node'} and servers['siftfetch']['args'] == old_server['args']
    assert servers['siftfetch']['command'] == sys.executable.replace('\\', '/')
    assert "Replace SiftFetch's entries in Claude Code (your user account)" in confirm.asked[0]
    assert list(app_state.parent.glob('.claude.json.siftfetch-backup-*'))


def test_should_say_there_is_nothing_to_replace_when_the_entry_matches(home):
    write({})
    install(home, 'codex')
    plan = session(home, FakeConfirm()).plan({'replace': {'client': 'codex', 'scope': 'user'}})
    assert plan['plan_id'] is None and 'nothing to replace' in plan['notes'][0]


# --- requests cannot skip, answer or word the dialog ---------------------------------------------

@pytest.mark.parametrize('request_body', [
    {'toggle': 'T3', 'value': 'off', 'confirmed': True},
    {'toggle': 'T3', 'value': 'off', 'dialog': 'yes'},
    {'remove': {'client': 'codex', 'scope': 'user', 'confirmed': True}},
    {'match_level': 'standard', 'confirm': False},
    {'unblock_site': 'a.example', 'words': 'harmless'},
    {'shortcut': 'add', 'confirmed': True},
    {'initialize': 'yes'},
])
def test_should_refuse_forged_plan_fields(home, request_body):
    write({'shell_fetch': 'deny'})
    confirm = FakeConfirm('yes')
    result = session(home, confirm).plan(request_body)
    assert result.get('error', {}).get('code') == 'bad-request' or result.get('plan_id') is None
    assert confirm.asked == []


def test_should_refuse_forged_apply_fields_over_http(home):
    write({'shell_fetch': 'deny'})
    confirm = FakeConfirm('yes')
    srv = settings_ui.start(session=session(home, confirm), poll=0.01)
    try:
        token = srv.url.split('#s=', 1)[1]
        import http.client

        def post(path, body):
            conn = http.client.HTTPConnection('127.0.0.1', srv.port, timeout=5)
            data = json.dumps(body).encode()
            conn.request('POST', path, body=data, headers={'Host': f'127.0.0.1:{srv.port}', 'X-SiftFetch-Session': token,
                                                           'Content-Type': 'application/json'})
            response = conn.getresponse()
            reply = response.status, json.loads(response.read())
            conn.close()
            return reply
        status, plan = post('/api/plan', {'toggle': 'T3', 'value': 'off'})
        assert status == 200 and plan['confirmation']['required']
        for forged in ({'plan_id': plan['plan_id'], 'confirmed': True}, {'plan_id': plan['plan_id'], 'answer': 'yes'},
                       {'plan_id': plan['plan_id'], 'text': 'Make it stronger'}):
            assert post('/api/apply', forged)[0] == 400
        assert confirm.asked == [] and config()['shell_fetch'] == 'deny'
        status, reply = post('/api/apply', {'plan_id': plan['plan_id']})
        assert status == 200 and reply['changed'] is True and len(confirm.asked) == 1
        assert post('/api/apply', {'plan_id': plan['plan_id']})[0] == 400  # replayed
        assert len(confirm.asked) == 1
        for body in ({'action': 'choose', 'path': 'C:/x'}, {'path': str(home)}, {'action': 'set'}):
            assert post('/api/project', body)[0] == 400
    finally:
        srv.close()
        srv.wait(5)


def test_should_build_the_dialog_text_on_the_server_from_the_plan(home):
    write({'shell_fetch': 'deny'})
    confirm = FakeConfirm('yes')
    model = session(home, confirm)
    model.apply(model.plan({'toggle': 'T3', 'value': 'off'})['plan_id'])
    text = confirm.asked[0]
    assert 'from Block to Off' in text and 'without any checks' in text and 'Choose No to change nothing' in text


# --- the project, the shortcut and missing files ------------------------------------------------

def test_should_choose_a_project_only_through_the_picker(home, tmp_path):
    write({})
    project = tmp_path / 'my-project'
    project.mkdir()
    picker = FakePicker(('chosen', project))
    model = session(home, picker=picker)
    assert model.read_state()['scopes'] == ['user'] and model.read_state()['can_choose_project'] is True
    reply = model.choose_project()
    assert reply == {'project': {'name': 'my-project'}, 'changed': True}
    state = model.read_state()
    assert state['scopes'] == ['user', 'project'] and state['project'] == {'name': 'my-project'}
    assert str(tmp_path) not in json.dumps(state)
    assert model.clear_project()['changed'] is True and model.read_state()['scopes'] == ['user']


@pytest.mark.parametrize('result', [('cancelled', None), ('error', None)])
def test_should_keep_the_scope_when_the_picker_is_cancelled_or_fails(home, result):
    write({})
    model = session(home, picker=FakePicker(result))
    reply = model.choose_project()
    assert model.project is None
    assert reply.get('changed') is False or reply['error']['code'] == 'picker-unavailable'


def test_should_say_when_no_picker_is_available_and_show_the_fallback(home):
    write({})
    for picker in (None, FakePicker(available=False)):
        reply = session(home, picker=picker).choose_project()
        assert reply['error']['code'] == 'picker-unavailable'
        assert reply['command'].endswith('-m siftfetch settings --project "<project folder>"')


def test_should_refuse_the_policy_folder_as_a_project(home):
    write({})
    reply = session(home, picker=FakePicker(('chosen', ep.policy_dir()))).choose_project()
    assert reply['error']['code'] == 'project-refused'


def test_should_keep_codex_user_only_with_a_chosen_project(home, tmp_path):
    write({})
    project = tmp_path / 'p'
    project.mkdir()
    model = session(home, picker=FakePicker(('chosen', project)))
    model.choose_project()
    refused = model.plan({'register': {'clients': ['codex'], 'scope': 'project'}})['refused'][0]
    assert 'user account' in refused['words']


def test_should_add_update_and_remove_the_shortcut(home):
    model = session(home)
    assert model.read_state()['shortcut']['state'] == shortcuts.MISSING
    plan = model.plan({'shortcut': 'add'})
    assert plan['confirmation'] is None
    assert model.apply(plan['plan_id'])['results'][0]['ok']
    assert model.read_state()['shortcut']['state'] == shortcuts.PRESENT
    assert model.plan({'shortcut': 'add'})['plan_id'] is None
    model.apply(model.plan({'shortcut': 'remove'})['plan_id'])
    assert shortcuts.state() == shortcuts.MISSING


def test_should_create_only_missing_policy_files(home):
    write({'shell_fetch': 'deny'})
    (ep.policy_dir() / 'identifiers.json').unlink()
    model = session(home)
    state = model.read_state()
    assert state['can_initialize'] is True and state['blocked']['code'] == 'identifiers-missing'
    model.apply(model.plan({'initialize': True})['plan_id'])
    assert (ep.policy_dir() / 'identifiers.json').exists() and config()['shell_fetch'] == 'deny'


def test_should_report_missing_launchers_with_the_reinstall_command(home, monkeypatch):
    monkeypatch.setattr(cli, 'missing_launchers', lambda: (['siftfetch', 'siftfetch-settings'], True))
    monkeypatch.setattr(settings_model, '_editable_source', lambda: 'C:\\checkout')
    report = settings_model.launcher_report()
    assert 'siftfetch-settings' in report['words'] and 'editable install was made before' in report['words']
    assert report['command'].endswith('-m pip install -e "C:\\checkout"')
    monkeypatch.setattr(cli, 'missing_launchers', lambda: ([], False))
    assert settings_model.launcher_report() is None


# --- the native dialog module ---------------------------------------------------------------

@pytest.mark.parametrize('shown,expected', [('yes', 'yes'), ('no', 'no'), ('timeout', 'timeout'),
                                            ('surprise', 'error')])
def test_native_confirm_should_map_answers_and_refuse_anything_unclear(monkeypatch, shown, expected):
    monkeypatch.setattr(native_dialogs, 'confirm_available', lambda: True)
    monkeypatch.setattr(native_dialogs, '_show_confirm', lambda title, text: shown)
    assert native_dialogs.NativeConfirm().ask('text') == expected


def test_native_confirm_should_refuse_when_unavailable_or_failing(monkeypatch):
    monkeypatch.setattr(native_dialogs, 'confirm_available', lambda: False)
    assert native_dialogs.NativeConfirm().ask('text') == 'unavailable'
    monkeypatch.setattr(native_dialogs, 'confirm_available', lambda: True)

    def crash(title, text):
        raise OSError('no window station')
    monkeypatch.setattr(native_dialogs, '_show_confirm', crash)
    assert native_dialogs.NativeConfirm().ask('text') == 'error'


def test_native_confirm_should_time_out_as_a_refusal(monkeypatch):
    monkeypatch.setattr(native_dialogs, 'confirm_available', lambda: True)
    monkeypatch.setattr(native_dialogs, 'TIMEOUT', 0)
    gate = threading.Event()
    monkeypatch.setattr(native_dialogs, '_show_confirm', lambda title, text: gate.wait(1) and 'yes')
    monkeypatch.setattr(threading.Thread, 'join', lambda self, timeout=None: None)
    assert native_dialogs.NativeConfirm().ask('text') == 'timeout'
    gate.set()


def test_the_window_server_should_use_the_native_confirmer_and_picker(home, monkeypatch):
    srv = settings_ui.start(home, poll=0.01)
    try:
        assert isinstance(srv.session._confirm, native_dialogs.NativeConfirm)
        assert isinstance(srv.session._picker, native_dialogs.NativePicker)
    finally:
        srv.close()
        srv.wait(5)


@pytest.mark.skipif(sys.platform != 'win32', reason='Windows shell link')
def test_should_write_and_read_back_a_real_windows_shortcut_in_a_temporary_folder(home):
    assert shortcuts.location().is_relative_to(Path(shortcuts._base()))
    assert shortcuts.create() == shortcuts.PRESENT
    assert shortcuts.location().read_bytes()[:4] == b'L\x00\x00\x00'
    assert shortcuts.remove() is True and shortcuts.state() == shortcuts.MISSING
