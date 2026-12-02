"""The settings model: raise-only plans, owner steps, levels, read-only modes, no value leaks."""
import ast
import json
import os
from pathlib import Path
import re
import tomllib

import pytest

from siftfetch import cli, egress_policy as ep, management, settings_model, settings_source
from siftfetch.settings_model import Session

ROOT = Path(__file__).resolve().parents[1]

# Ranks written from toggles.md, independent of the model's own table.
RANKS = {
    'T3': ('shell_fetch', {'off': 0, 'reroute': 1, 'deny': 2}),
    'T4': ('browser_fetch.mode', {'on-wall': 0, 'always-for-listed': 0, 'off': 1}),
    'T5': ('spotlight', {'off': 0, 'paragraph': 1, 'words': 1}),
    'T6': ('sightings', {'off': 0, 'on': 1}),
    'T8': ('cookies_attended_only', {False: 0, True: 1}),
    'T9': ('enabled', {False: 0, True: 1}),
    'T10': ('secret_file_mode', {'off': 0, 'standard': 1, 'strict': 2}),
    'T11': ('guard_lock.enabled', {False: 0, True: 1}),
}
DESIGN_ERRORS = {'policy-unreadable', 'identifiers-missing', 'refused-not-tightening', 'partial-write',
                 'write-failed', 'client-changed', 'client-malformed', 'entry-differs', 'temporary-python',
                 'config-dir-relative', 'value-checks-off-by-environment', 'suite-manifest-unreadable',
                 'suite-settings-unsupported', 'editor-failed', 'session-ended', 'bad-request'}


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
    opened = []
    session = Session(home, open_editor=opened.append, which=lambda name: None)
    session.opened = opened
    return session


def _write(changes, *, remove=()):
    cli.initialize()
    path = ep.policy_dir() / 'config.json'
    config = json.loads(path.read_text())
    for key in remove:
        config.pop(key, None)
    config.update(changes)
    path.write_text(json.dumps(config))
    ep._cached = None
    return path


def _config():
    return json.loads((ep.policy_dir() / 'config.json').read_text())


def _snapshot(session):
    files = {}
    for base in (ep.policy_dir(), session.home):
        if base.exists():
            files.update({p: p.read_bytes() for p in base.rglob('*') if p.is_file()})
    return files


def _client_documents(session):
    result = {}
    for client in ('claude', 'codex'):
        for path in cli._targets(client, 'user', session.home):
            if path.exists():
                text = path.read_text(encoding='utf-8')
                result[path] = tomllib.loads(text) if path.suffix == '.toml' else json.loads(text)
            else:
                result[path] = {}
    return result


LOOSER = {'shell_fetch': 'off', 'spotlight': 'off', 'sightings': 'off', 'cookies_attended_only': False,
          'enabled': False, 'secret_file_mode': 'off',
          'browser_fetch': {'mode': 'on-wall', 'window': 'offscreen', 'browser': 'msedge', 'max_per_minute': 6,
                            'sites': []}}
STARTS = {
    'standard': ({}, ()),
    'absent-keys': ({}, ('spotlight', 'sightings', 'enabled', 'secret_file_mode', 'cookies_attended_only',
                         'guard_lock', 'browser_fetch')),
    'looser': (LOOSER, ()),
    'stricter': ({'shell_fetch': 'deny', 'spotlight': 'words',
                  'guard_lock': {'enabled': True, 'paths': ['C:/owner-extra-folder']}}, ()),
    'lockdown': (None, ()),
    'middle': ({'secret_file_mode': 'standard', 'shell_fetch': 'reroute', 'blocked_domains': ['already.example']}, ()),
}

HOSTILE_VALUES = [True, False, None, 0, 1, 2, '1', '', 'DENY', 'on ', 'off\n', 'deny\x00', [], {}, ['deny'],
                  {'mode': 'off'}, 'x' * 5000, '../config.json', 'https://evil.example/', 1.5]
HOSTILE_HOSTS = ['blocked-new.example', '*.blocked-new.example', 'com', 'co.uk', '', ' ', 'a' * 300,
                 'evil.example/path', 'https://evil.example', 'evil.example:443', 'user@evil.example',
                 '../etc/passwd', 'C:\\Windows', '\\\\server\\share', 'evil.example\r\nX-Header: y',
                 'evil.example\x00', 'exa mple.com', '127.0.0.1', '%2e%2e', 'a..b.example', '*.*.example',
                 '-bad.example', 'evil.example?q=1', 'evil.example#x', 5, None, ['a.example'], {'h': 1}, True]


def _requests():
    requests = []
    ids = [row['id'] for row in settings_model.CATALOGUE if row['group'] != 'info']
    for tid in ids + ['T0', 'T15', 't3', '', 'T3 ', 'T3\x00', 'A' * 20000]:
        spec = settings_model._SPECS.get(tid, {})
        for value in list(spec.get('options', {})) + HOSTILE_VALUES:
            requests.append({'toggle': tid, 'value': value})
    for bad in (None, 3, ['T3'], {'a': 1}):
        requests.append({'toggle': bad, 'value': 'deny'})
    requests += [{'toggle': 'T3', 'value': 'deny', 'extra': 1}, {'toggle': 'T3'}, {'value': 'deny'},
                 {'toggle': 'T3', 'level': 'lockdown'}, {}, [], 'level', None, 5,
                 {'level': 'lockdown', 'blocked_site': 'x.example'}]
    for level in ('standard', 'lockdown', 'strict', 'relaxed', 'off', 'Lockdown', None, True, ['lockdown'],
                  'lockdown\x00', 'custom paths', {'id': 'lockdown'}):
        requests.append({'level': level})
    requests += [{'blocked_site': host} for host in HOSTILE_HOSTS]
    requests += [{'register': bad} for bad in (None, 'claude', [], {'clients': 'claude', 'scope': 'user'},
                                               {'clients': ['claude', 'claude'], 'scope': 'user'},
                                               {'clients': ['gemini'], 'scope': 'user'},
                                               {'clients': ['claude'], 'scope': 'project'},
                                               {'clients': ['claude'], 'scope': 'user', 'extra': 1},
                                               {'clients': ['claude'], 'scope': 'user', 'level': 'relaxed'},
                                               {'clients': [], 'scope': 'user'})]
    requests += [{'other': 1}, {'apply': 'x'}, {'plan_id': 'x'}]
    return requests


def _never_lower(session, request):
    """Plan and apply one request; the policy is never lower and refusals write nothing."""
    before_files = _snapshot(session)
    before = _config()
    result = session.plan(request)
    text = json.dumps(result)
    if 'error' in result or result['plan_id'] is None:
        assert _snapshot(session) == before_files, request
        assert 'error' in result or result['refused'] or result['notes'], request
        return result
    applied = session.apply(result['plan_id'])
    after = _config()
    assert after == before or management.classify(before, after), (request, before, after)
    # Each plan is single-use, and a replay writes nothing.
    current = _snapshot(session)
    assert 'error' in session.apply(result['plan_id'])
    assert _snapshot(session) == current
    assert 'blocked-new' not in text + json.dumps(applied)
    return result


@pytest.mark.parametrize('start', list(STARTS))
def test_should_never_lower_any_key_when_planning_and_applying_every_request(env, start, monkeypatch):
    changes, remove = STARTS[start]
    if changes is None:
        changes = cli.level_change('lockdown', {})
    for request in _requests():
        _write(changes, remove=remove)
        _never_lower(env, request)


@pytest.mark.parametrize('start', ['standard', 'looser', 'stricter', 'middle'])
def test_should_return_every_lowering_as_an_owner_step(env, start):
    changes, remove = STARTS[start]
    for tid, (key, ranks) in RANKS.items():
        for value, rank in ranks.items():
            _write(changes, remove=remove)
            current = settings_model._values(_config())[tid]
            if rank >= ranks[current] or value == current:
                continue
            before = _snapshot(env)
            result = env.plan({'toggle': tid, 'value': value})
            assert result['plan_id'] is None and result['items'] == []
            assert result['refused'] and result['refused'][0]['owner_step'] is True, (tid, value)
            assert _snapshot(env) == before


@pytest.mark.parametrize('start', ['standard', 'looser'])
def test_should_write_each_raise_and_read_it_back(env, start):
    changes, remove = STARTS[start]
    for tid, (key, ranks) in RANKS.items():
        top = max(ranks, key=lambda v: (ranks[v], v == settings_model._SPECS[tid]['standard']))
        _write(changes, remove=remove)
        current = settings_model._values(_config())[tid]
        result = env.plan({'toggle': tid, 'value': top})
        if ranks[current] >= ranks[top]:
            assert result['plan_id'] is None
            continue
        assert result['plan_id'] and not result['refused'], (tid, result)
        assert all(r['ok'] for r in env.apply(result['plan_id'])['results'])
        assert settings_model._values(_config())[tid] == top
        row = next(r for g in env.read_state()['groups'] for r in g['rows'] if r['id'] == tid)
        assert row['state'] == 'on' and row['words'].endswith('confirmed in your settings file.')


def test_should_never_lower_client_entries_when_registering(env):
    requests = [{'register': {'clients': ['claude'], 'scope': 'user'}},
                {'register': {'clients': ['codex', 'claude'], 'scope': 'user', 'level': 'lockdown'}},
                {'toggle': 'T1', 'value': True}, {'toggle': 'T2', 'value': True}, {'toggle': 'T1', 'value': False}]
    _write({})
    claude = cli._targets('claude', 'user', env.home)[0]
    claude.parent.mkdir(parents=True)
    claude.write_text(json.dumps({'permissions': {'deny': ['Read(owner-rule)']}, 'hooks': {}, 'owner': 'keep'}))
    for request in requests:
        before = _client_documents(env)
        _never_lower(env, request)
        after = _client_documents(env)
        for path in before:
            assert management.client_transition(before[path], after[path]), (request, path)
    assert json.loads(claude.read_text())['owner'] == 'keep'
    assert 'Read(owner-rule)' in json.loads(claude.read_text())['permissions']['deny']


def test_should_say_nothing_to_remove_when_turning_off_an_app_that_is_not_set_up(env):
    _write({})
    result = env.plan({'toggle': 'T1', 'value': False})
    assert result['plan_id'] is None and not result['refused']
    assert any('nothing to remove' in note for note in result['notes'])


def test_should_return_client_off_as_an_owner_step_with_the_interpreter_command_without_a_confirmer(env):
    _write({})
    env.apply(_register(env, 'codex')['plan_id'])
    result = env.plan({'toggle': 'T2', 'value': False})
    assert result['plan_id'] is None and result['refused'][0]['owner_step'] is True
    command = result['refused'][0]['command']
    assert command == settings_model.python_command('siftfetch', 'uninstall', '--client', 'codex', '--apply')
    assert '-m siftfetch uninstall --client codex --apply' in command
    step = env.owner_step('T2')
    assert step['new_text'] == command and step['opened'] is False
    assert env.opened == []


def test_should_set_up_a_fresh_install_like_setup_apply(env):
    assert env.read_state()['fresh'] is True
    result = env.plan({'register': {'clients': ['claude', 'codex'], 'scope': 'user', 'level': 'lockdown'}})
    assert result['plan_id'] and not result['refused']
    assert result['items'][0]['words'].startswith("Create SiftFetch's starter")
    results = env.apply(result['plan_id'])['results']
    assert all(r['ok'] for r in results), results
    assert _config()['shell_fetch'] == 'deny'
    state = env.read_state()
    assert state['fresh'] is False and state['level']['id'] == 'lockdown'
    assert state['clients']['claude']['scopes']['user']['state'] == 'configured-pending'
    assert 'not yet confirmed' in state['clients']['codex']['scopes']['user']['words']


def test_should_initialize_only_when_no_policy_file_exists(env, monkeypatch):
    calls = []
    monkeypatch.setattr(cli, 'initialize', lambda: calls.append(1) or 0)
    _write_identifiers_only = ep.policy_dir()
    _write_identifiers_only.mkdir(parents=True)
    (_write_identifiers_only / 'identifiers.json').write_text('{"version": 1, "values": []}')
    result = env.plan({'register': {'clients': ['codex'], 'scope': 'user'}})
    assert result['plan_id'] and not any('starter' in i['words'] for i in result['items'])
    env.apply(result['plan_id'])
    assert calls == []


def test_should_refuse_apply_when_the_policy_changed_since_the_plan(env):
    _write({})
    result = env.plan({'toggle': 'T3', 'value': 'deny'})
    config = _config()
    config['blocked_domains'] = ['changed.example']
    (ep.policy_dir() / 'config.json').write_text(json.dumps(config))
    before = _snapshot(env)
    results = env.apply(result['plan_id'])['results']
    assert results == [{'words': results[0]['words'], 'ok': False, 'code': 'refused-not-tightening',
                        'what_to_do': settings_model.ERRORS['refused-not-tightening'][1]}]
    assert _snapshot(env) == before and 'shell_fetch' not in _config()


def test_should_refuse_apply_when_a_client_file_changed_since_the_plan(env):
    _write({})
    result = env.plan({'toggle': 'T2', 'value': True})
    config = cli._targets('codex', 'user', env.home)[0]
    config.parent.mkdir(parents=True)
    config.write_text('model = "owner-choice"\n')
    before = _snapshot(env)
    assert env.apply(result['plan_id'])['results'][0]['code'] == 'refused-not-tightening'
    assert _snapshot(env) == before


def test_should_refuse_an_unknown_or_used_plan_id(env):
    _write({})
    for plan_id in (None, 5, '', 'x' * 100, ['a'], 'not-a-plan'):
        assert env.apply(plan_id) == {'error': settings_model.error('bad-request')}


# --- levels -------------------------------------------------------------------------------


def test_should_derive_standard_from_the_starter_file(env):
    _write({})
    assert settings_model.derive_level(_config())['words'] == 'Standard'
    assert settings_model.derive_level({})['id'] == 'standard'


def test_should_derive_stricter_and_count_the_settings(env):
    assert settings_model.derive_level({'shell_fetch': 'deny'})['words'] == 'Standard, 1 setting stronger'
    level = settings_model.derive_level({'shell_fetch': 'deny', 'guard_lock': True})
    assert level['id'] == 'stricter' and level['words'] == 'Standard, 2 settings stronger'


def test_should_derive_lockdown_after_applying_it(env):
    _write({})
    result = env.plan({'level': 'lockdown'})
    assert all(r['ok'] for r in env.apply(result['plan_id'])['results'])
    assert settings_model.derive_level(_config()) == {'id': 'lockdown', 'words': 'Lockdown', 'looser': [],
                                                      'stricter': ['T3', 'T11', 'T12']}


def test_should_derive_looser_and_name_the_places(env):
    level = settings_model.derive_level({'shell_fetch': 'off'})
    assert level['words'] == 'Weaker than Standard in 1 place: terminal web commands'
    level = settings_model.derive_level({'shell_fetch': 'off', 'guard_lock': True, 'enabled': False})
    assert level['id'] == 'looser' and level['looser'] == ['T3', 'T9']
    assert level['words'].startswith('Weaker than Standard in 2 places')


def test_should_raise_looser_values_when_choosing_standard_and_keep_stricter_ones(env):
    _write({**LOOSER, 'guard_lock': True})
    result = env.plan({'level': 'standard'})
    assert result['plan_id'] and any(note.startswith('Guard lock: stays at On') for note in result['notes'])
    env.apply(result['plan_id'])
    config = _config()
    assert settings_model.derive_level(config)['id'] == 'stricter'
    assert config['guard_lock'] is True and config['shell_fetch'] == 'reroute'


def test_should_say_nothing_to_change_at_or_above_a_level(env):
    _write(cli.level_change('lockdown', {}))
    for level in ('standard', 'lockdown'):
        result = env.plan({'level': level})
        assert result['plan_id'] is None and result['notes']


# --- read-only modes and policy states --------------------------------------------------------


def _manifest(tmp_path, data):
    folder = tmp_path / 'isolated-home' / '.agent-security-suite'
    folder.mkdir(parents=True, exist_ok=True)
    (folder / 'manifest.json').write_text(data)


@pytest.mark.parametrize('manifest,code', [
    ('{"schema": 1, "modules": {"siftfetch": {}}}', 'suite-settings-unsupported'),
    ('not json', 'suite-manifest-unreadable')])
def test_should_be_read_only_in_blocked_mode(env, tmp_path, manifest, code):
    _write({})
    _manifest(tmp_path, manifest)
    state = env.read_state()
    assert state['mode'] == 'blocked' and state['read_only'] is True and state['blocked']['code'] == code
    assert all(row['state'] in ('managed', 'blocked', 'unavailable') for g in state['groups'] for row in g['rows'])
    before = _snapshot(env)
    for request in _requests()[:400:7] + [{'register': {'clients': ['claude'], 'scope': 'user'}},
                                          {'level': 'lockdown'}, {'toggle': 'T3', 'value': 'deny'}]:
        result = env.plan(request)
        assert 'error' in result or result['plan_id'] is None
    assert _snapshot(env) == before


def test_should_be_read_only_in_suite_mode(env, monkeypatch):
    _write({})
    monkeypatch.setattr(settings_source, 'mode', lambda: {'mode': 'suite', 'reason': None, 'manifest': 'present'})
    state = env.read_state()
    assert state['read_only'] is True
    before = _snapshot(env)
    for request in ({'toggle': 'T3', 'value': 'deny'}, {'level': 'lockdown'}, {'blocked_site': 'x.example'},
                    {'register': {'clients': ['codex'], 'scope': 'user'}}):
        assert env.plan(request)['plan_id'] is None
    assert 'error' in env.owner_step('T3')
    assert _snapshot(env) == before


def test_should_name_a_schema_field_but_never_an_owner_written_key(env):
    _write({'CANARYKEYZ9': 1})
    state = env.read_state()
    assert state['blocked']['code'] == 'policy-unreadable'
    problem = next(p for p in state['problems'] if p['code'] == 'policy-unreadable')
    assert problem['detail'] == 'config.json: a setting has an unknown name'
    assert 'CANARYKEYZ9' not in json.dumps(state) + json.dumps(env.checks())
    _write({'shell_fetch': 'sideways'}, remove=('CANARYKEYZ9',))
    problem = next(p for p in env.read_state()['problems'] if p['code'] == 'policy-unreadable')
    assert problem['detail'] == 'config.json: shell_fetch is invalid'


def test_should_report_identifiers_missing_and_refuse_toggles(env):
    ep.policy_dir().mkdir(parents=True)
    (ep.policy_dir() / 'config.json').write_text('{}')
    state = env.read_state()
    assert state['blocked']['code'] == 'identifiers-missing' and state['fresh'] is False
    assert env.plan({'toggle': 'T3', 'value': 'deny'})['refused'][0]['code'] == 'identifiers-missing'


# --- error codes ----------------------------------------------------------------------------


def test_should_cover_every_design_error_code_with_fixed_text():
    assert DESIGN_ERRORS <= set(settings_model.ERRORS)
    for code in settings_model.ERRORS:
        shown = settings_model.error(code, 'claude')
        assert shown['code'] == code and shown['words'] and shown['what_to_do']
    assert settings_model.error('anything-else')['code'] == 'bad-request'
    assert '../evil' not in json.dumps(settings_model.error('entry-differs', '../evil'))


def test_should_never_advise_a_reload_that_ends_the_session():
    # The token lives only in the open tab; a reload loses it, so no next step may suggest one.
    for code in settings_model.ERRORS:
        what = settings_model.error(code, 'claude')['what_to_do'].lower()
        assert 'reload' not in what or 'does not bring the session back' in what, code
    assert 'open siftfetch settings again' in settings_model.error('bad-request')['what_to_do'].lower()


def test_should_give_field_advice_when_a_typed_site_is_refused(env):
    _write({})
    refused = env.plan({'blocked_site': 'http://bad.example/path'})['refused']
    assert len(refused) == 1 and refused[0]['code'] == 'bad-request' and refused[0]['id'] == 'T7'
    assert 'Add' in refused[0]['what_to_do'] and 'example.com' in refused[0]['what_to_do']
    assert refused[0]['what_to_do'] != settings_model.error('bad-request')['what_to_do']
    for tid in ('T13', 'T14'):
        step = env.owner_step(tid)
        assert step['error']['code'] == 'bad-request' and 'tab' not in step['error']['what_to_do'], tid


def _register(env, client='claude'):
    result = env.plan({'register': {'clients': [client], 'scope': 'user'}})
    return result


def test_should_map_install_refusals_to_codes(env, monkeypatch):
    _write({})
    claude = cli._targets('claude', 'user', env.home)[0]
    claude.parent.mkdir(parents=True)
    claude.write_text('{not json')
    refused = _register(env)['refused'][0]
    # One cause, one message: the file is named home-relative, and Details carries the cause.
    assert refused['code'] == 'file-not-json' and os.path.join('~', '.claude', 'settings.json') in refused['words']
    assert refused['cause'].startswith('file-not-json: ')
    claude.write_text('{}')
    mcp = cli._targets('claude', 'user', env.home)[1]
    mcp.write_text(json.dumps({'mcpServers': {'siftfetch': {'command': 'other', 'args': []}}}))
    refused = _register(env)['refused'][0]
    assert refused['code'] == 'entry-differs' and "Replace SiftFetch's entry" in refused['what_to_do']
    assert refused['replace'] == {'client': 'claude', 'scope': 'user'} and 'tools entry' in refused['words']
    assert 'siftfetch install' not in json.dumps(refused)
    monkeypatch.setattr(management, 'temporary_interpreter', lambda: True)
    assert _register(env, 'codex')['refused'][0]['code'] == 'temporary-python'


def test_should_report_a_relative_client_folder(env, monkeypatch):
    _write({})
    monkeypatch.setenv('CODEX_HOME', 'relative/codex')
    session = Session(None, which=lambda name: None)
    assert session.plan({'register': {'clients': ['codex'], 'scope': 'user'}})['refused'][0]['code'] == \
        'config-dir-relative'


@pytest.mark.parametrize('failure,code', [
    ('changed', 'client-changed'), ('oserror', 'write-failed'), ('partial', 'partial-write')])
def test_should_map_apply_failures_to_codes(env, monkeypatch, failure, code):
    _write({})
    if failure == 'partial':
        result = env.plan({'level': 'lockdown'})
        monkeypatch.setattr(management, 'tighten', lambda change, rewrite=False: {'ok': False, 'changed_files': 1,
                                                                                 'message': ''})
        monkeypatch.setattr(env, '_fingerprint', lambda request, steps: 'same')
        env._plans[result['plan_id']] = (env._plans[result['plan_id']][0], 'same')
    else:
        result = _register(env, 'codex')
        real = cli.install
        def install(client, scope='user', apply=False, **kwargs):
            if apply and failure == 'changed':
                return 2
            if apply:
                raise OSError('C:/Users/private/path')
            return real(client, scope, apply, **kwargs)
        monkeypatch.setattr(cli, 'install', install)
    results = env.apply(result['plan_id'])['results']
    assert results[-1]['code'] == code and results[-1]['ok'] is False
    assert 'private' not in json.dumps(results)


def test_should_refuse_value_checks_while_the_environment_turns_them_off(env, monkeypatch):
    _write({'enabled': False})
    monkeypatch.setenv('SIFTFETCH_ENABLED', '0')
    assert env.plan({'toggle': 'T9', 'value': True})['refused'][0]['code'] == 'value-checks-off-by-environment'
    row = next(r for g in env.read_state()['groups'] for r in g['rows'] if r['id'] == 'T9')
    assert settings_model.ERRORS['value-checks-off-by-environment'][0] in row['notes']


def test_should_open_the_editor_only_when_asked_and_report_a_failure(env):
    _write({'shell_fetch': 'deny'})
    step = env.owner_step('T3')
    assert step['key'] == 'shell_fetch' and step['new_text'] == '"reroute"' and env.opened == []
    assert step['file_label'].endswith('config.json')
    assert env.owner_step('T3', open_editor=True)['opened'] is True
    assert env.opened == [ep.policy_dir() / 'config.json']
    def broken(path):
        raise OSError('editor at C:/private')
    failing = Session(env.home, open_editor=broken, which=lambda name: None)
    step = failing.owner_step('T10', open_editor=True)
    assert step['opened'] is False and step['error']['code'] == 'editor-failed'
    assert step['key'] == 'secret_file_mode' and 'private' not in json.dumps(step)


def test_should_name_the_owner_step_file_relative_to_the_home_folder(env, monkeypatch):
    monkeypatch.setenv('SIFTFETCH_HOME', str(env.home / '.siftfetch'))
    monkeypatch.setattr(ep, '_cached', None)
    _write({'shell_fetch': 'deny'})
    step = env.owner_step('T3')
    assert step['file_label'] == os.path.join('~', '.siftfetch', 'config.json')
    assert str(env.home) not in json.dumps(step)


def test_should_name_a_file_in_the_profile_by_its_variable_never_the_user_name(env, monkeypatch, tmp_path):
    profile = tmp_path / 'Users' / 'someone'
    monkeypatch.setenv('USERPROFILE', str(profile))
    monkeypatch.setenv('SIFTFETCH_HOME', str(profile / 'elsewhere' / 'pol'))
    monkeypatch.setattr(ep, '_cached', None)
    _write({})
    step = env.owner_step('T8')
    assert step['file_label'] == os.path.join('%USERPROFILE%', 'elsewhere', 'pol', 'config.json')
    assert 'someone' not in json.dumps(step)


def test_should_describe_list_changes_in_words_never_as_an_empty_list(env):
    _write({'blocked_domains': ['blocked.example'], 'guard_lock': {'enabled': True, 'paths': []}})
    sites = env.owner_step('T7')
    assert sites['key'] == 'blocked_domains' and sites['new_text'] != '[]'
    assert 'blocked.example' not in json.dumps(sites)
    lock = env.owner_step('T11')
    # The lock is a table in this file, so the line to change is its enabled entry.
    assert lock['key'] == 'guard_lock.enabled' and lock['new_text'] == 'false'


def test_should_say_there_is_nothing_to_remove_when_nothing_is_installed(env):
    _write({})
    preview = env.remove_preview('claude', 'user')
    assert preview['owned'] is False and preview['files'] == 0
    assert 'nothing to remove' in ' '.join(preview['notes']).lower()
    assert 'terminal' not in ' '.join(preview['notes']).lower()


def test_should_say_where_to_type_each_app_command_in_the_live_checks():
    for line in settings_model._LIVE_CHECKS:
        if re.search(r'(?<!\w)/\w+', line):
            assert 'message box' in line and 'press Enter' in line, line


def test_should_give_an_owner_step_for_every_available_row(env):
    _write({})
    for row in settings_model.CATALOGUE:
        step = env.owner_step(row['id'])
        if row.get('kind') == 'unavailable' or row['id'] == 'settings-folder':
            assert 'error' in step and step.get('file_label') is None
        else:
            assert step.get('error') is None and step['file_label'], row['id']
    for bad in (None, 3, 'T99', '../config', 'T3\x00'):
        assert env.owner_step(bad) == {'error': settings_model.error('bad-request')}
    assert env.opened == []


def test_should_show_counts_for_removal_and_the_command(env):
    _write({})
    env.apply(_register(env, 'codex')['plan_id'])
    preview = env.remove_preview('codex', 'user')
    assert preview['command'] == settings_model.python_command('siftfetch', 'uninstall', '--client', 'codex',
                                                               '--apply')
    assert preview['files'] >= 1 and isinstance(preview['conflicts'], int) and preview['owned'] is True
    assert preview['can_remove'] is True and preview['found']
    assert env.remove_preview('codex', 'project') == {'error': settings_model.error('bad-request')}
    assert env.remove_preview('gemini', 'user')['error']['code'] == 'bad-request'


def test_should_return_doctor_checks_in_fixed_words(env):
    _write({})
    result = env.checks()
    assert result['live'] and all(set(c) == {'status', 'name', 'words', 'what_to_do', 'group'}
                                  for c in result['checks'])
    assert any(c['name'] == 'codex MCP server entry' and c['status'] == 'FAIL' for c in result['checks'])
    assert str(env.home) not in json.dumps(result) and 'exists' not in json.dumps(result)


def test_should_expose_the_catalogue_with_owner_tags():
    ids = [row['id'] for row in settings_model.CATALOGUE]
    assert ids[:14] == [f'T{n}' for n in range(1, 15)]
    assert {row['id'] for row in settings_model.CATALOGUE[14:]} == {
        'protected-values', 'identity', 'allowances', 'settings-folder', 'search-api-key'}
    later = {row['id']: row['owner_later'] for row in settings_model.CATALOGUE}
    assert later['T9'] == later['T10'] == 'privatedataguard' and later['T11'] == 'product'
    assert later['T3'] == 'siftfetch' and all(row['owner_now'] == 'siftfetch' for row in settings_model.CATALOGUE)
    assert {row['id'] for row in settings_model.CATALOGUE if row['kind'] == 'unavailable'} == {'T13', 'T14'}


def test_should_return_the_documented_state_shape(env):
    _write({})
    state = settings_model.read_state(env.home)
    assert {'mode', 'status', 'level', 'groups', 'clients', 'info'} <= set(state)
    assert [g['id'] for g in state['groups']] == ['web-routing', 'content-labels', 'request-safety',
                                                  'private-values', 'agent-lockdown']
    for group in state['groups']:
        assert {'id', 'title', 'owner_now', 'owner_later', 'rows'} <= set(group)
        for row in group['rows']:
            assert {'id', 'label', 'protects', 'state', 'words', 'value', 'options', 'raise_to', 'owner_step',
                    'unavailable', 'notes'} <= set(row)


# --- canaries ---------------------------------------------------------------------------------

CANARY = 'zqcanary'


def _plant_canaries(env):
    cli.initialize()
    base = ep.policy_dir()
    (base / 'identifiers.json').write_text(json.dumps({'version': 1, 'values': [
        {'label': CANARY + '-label', 'value': CANARY + 'secretvalue', 'kind': 'text', 'class': 'exact'},
        {'label': CANARY + '-mail', 'value': CANARY + '@private-mail.example', 'kind': 'email', 'class': 'exact'}]}))
    (base / 'exceptions.json').write_text(json.dumps({'exceptions': [
        {'label': CANARY + '-grant', 'op': 'fetch', 'origin': f'https://{CANARY}-grant.example',
         'location': 'query', 'expires': '2099-01-01T00:00:00Z'}]}))
    _write({'blocked_domains': [CANARY + '-blocked.example'], 'cookie_origins': [f'https://{CANARY}-login.example'],
            'contact_alias': CANARY + '@alias-mail.example', 'substitute': {'name': CANARY + ' Substitute'},
            'local_endpoints': [{'scheme': 'http', 'host': CANARY + '-endpoint', 'port': 9}],
            'mcp_local_tools': [CANARY + '_tool'], 'download_dir': 'C:/' + CANARY + '-downloads',
            'guard_lock': {'enabled': False, 'paths': ['C:/' + CANARY + '-locked']}})
    claude = cli._targets('claude', 'user', env.home)[0]
    claude.parent.mkdir(parents=True)
    claude.write_text(json.dumps({'env': {'TOKEN': CANARY + '-client-token'}}))


def test_should_never_return_a_planted_value_from_any_model_function(env):
    _plant_canaries(env)
    outputs = [env.read_state(), env.checks(), settings_model.derive_level(_config())]
    outputs += [env.owner_step(row['id']) for row in settings_model.CATALOGUE]
    outputs += [env.remove_preview(c, 'user') for c in ('claude', 'codex')]
    for request in [{'blocked_site': CANARY + '-blocked.example'}, {'blocked_site': CANARY + '-new.example'},
                    {'blocked_site': CANARY + '/path'}, {'toggle': CANARY, 'value': CANARY},
                    {'level': CANARY}, {'register': {'clients': [CANARY], 'scope': 'user'}},
                    {'register': {'clients': ['claude', 'codex'], 'scope': 'user', 'level': 'lockdown'}},
                    {'toggle': 'T3', 'value': 'deny'}, {'level': 'lockdown'}]:
        result = env.plan(request)
        outputs.append(result)
        if result.get('plan_id'):
            outputs.append(env.apply(result['plan_id']))
    outputs += [env.read_state(), env.checks(), env.apply(CANARY)]
    assert ep.policy_status()['loaded'] is True
    text = json.dumps(outputs) + repr(outputs)
    assert CANARY not in text.lower()
    assert CANARY + '-new.example' in json.loads((ep.policy_dir() / 'config.json').read_text())['blocked_domains']


# --- write paths ------------------------------------------------------------------------------

_WRITERS = {'write_text', 'write_bytes', 'replace', 'rename', 'unlink', 'rmdir', 'mkdir', 'makedirs', 'remove',
            'atomic_write', '_write_new', 'save', 'begin', 'touch', 'symlink_to', 'chmod', 'copy', 'copyfile',
            'copy2', 'copytree', 'move', 'rmtree', 'Popen', 'run', 'system', 'startfile', 'truncate'}


@pytest.mark.parametrize('name', ['settings_model.py', 'settings_ui.py'])
def test_should_write_only_through_the_reused_writers(name):
    source = ROOT / 'src' / 'siftfetch' / name
    tree = ast.parse(source.read_text(encoding='utf-8'))
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            called = func.attr if isinstance(func, ast.Attribute) else func.id if isinstance(func, ast.Name) else ''
            owner = func.value.id if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) else ''
            # The shortcut module is the reused writer for the window's shortcut.
            assert called not in _WRITERS or (owner == 'shortcuts' and called == 'remove'), (name, called, node.lineno)
            assert called not in ('open', 'fdopen'), (name, node.lineno)
            if owner == 'os':
                assert called in ('fspath', 'environ', 'getpid'), (name, called, node.lineno)
    # Removing and replacing an app's entries go through client_entries (tested in
    # test_settings_entries.py), which writes only through management.atomic_write.
    allowed = {'tighten', 'loosen', 'initialize', 'install'}
    if name == 'settings_model.py':
        writers = {node.func.attr for node in ast.walk(tree) if isinstance(node, ast.Call)
                   and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name)
                   and node.func.value.id in ('cli', 'management') and node.func.attr in
                   {'tighten', 'loosen', 'initialize', 'install', 'uninstall_write', 'atomic_write', 'merge',
                    'policy_plan', 'baseline'}}
        assert writers & {'tighten', 'loosen', 'initialize', 'install', 'uninstall_write', 'atomic_write'} == allowed
