import json
from pathlib import Path
import sys
import tomllib

import pytest
from siftfetch import cli, egress_policy as ep


@pytest.fixture
def setup(tmp_path, monkeypatch):
    folder = tmp_path / 'policy'
    monkeypatch.setenv('SIFTFETCH_HOME', str(folder))
    monkeypatch.delenv('SIFTFETCH_CONTACT_ALIAS', raising=False)
    monkeypatch.delenv('SIFTFETCH_ENABLED', raising=False)
    monkeypatch.setattr(ep, '_cached', None)
    return tmp_path


def test_init_never_reads_or_overwrites_existing_policy(setup, monkeypatch):
    assert cli.initialize() == 0
    folder = setup / 'policy'
    assert json.loads((folder / 'identifiers.json').read_text())['values'] == []
    original = Path.read_text
    def read(path, *args, **kwargs):
        assert not path.is_relative_to(folder)
        return original(path, *args, **kwargs)
    monkeypatch.setattr(Path, 'read_text', read)
    assert cli.initialize() == 0


def test_init_respects_toml_and_does_not_follow_links(setup):
    folder = setup / 'policy'
    folder.mkdir()
    (folder / 'identifiers.toml').write_text('values = []')
    cli.initialize()
    assert not (folder / 'identifiers.json').exists()


@pytest.mark.parametrize('client,scope', [('claude', 'user'), ('claude', 'project'), ('codex', 'user')])
def test_install_dry_run_apply_preserve_backup_idempotent(setup, capsys, client, scope):
    paths = cli._targets(client, scope, setup / 'home', setup / 'project')
    first = paths[0]
    first.parent.mkdir(parents=True)
    original = {'custom': 'keep', 'hooks': {'SessionStart': [{'matcher': '*', 'hooks': []}]}}
    text = ('custom = "keep"\n[hooks]\nSessionStart = [{matcher = "*", hooks = []}]\n'
            if client == 'codex' else json.dumps(original))
    first.write_text(text, encoding='utf-8')
    before = first.read_bytes()
    kwargs = dict(home=setup / 'home', project=setup / 'project')
    assert cli.install(client, scope, **kwargs) == 0
    assert first.read_bytes() == before
    assert not list(first.parent.glob('*.siftfetch-backup-*'))
    assert 'keep' not in capsys.readouterr().out
    assert cli.install(client, scope, True, **kwargs) == 0
    result = cli._read_settings(first)
    assert result['custom'] == 'keep'
    assert result['hooks']['SessionStart'] == original['hooks']['SessionStart']
    backups = list(first.parent.glob('*.siftfetch-backup-*'))
    assert len(backups) == 1 and backups[0].read_bytes() == before
    after = first.read_bytes()
    cli.install(client, scope, True, **kwargs)
    assert first.read_bytes() == after
    assert len(list(first.parent.glob('*.siftfetch-backup-*'))) == 1


def test_install_conflict_is_no_write(setup):
    target = setup / '.codex/config.toml'
    target.parent.mkdir()
    text = '[mcp_servers.siftfetch]\ncommand = "custom"\n'
    target.write_text(text)
    with pytest.raises(ValueError):
        cli.install('codex', 'user', True, home=setup)
    assert target.read_text() == text
    assert not list(target.parent.glob('*.siftfetch-backup-*'))


def test_doctor_counts_no_values_and_disabled(setup, capsys, monkeypatch):
    cli.initialize()
    folder = setup / 'policy'
    (folder / 'identifiers.json').write_text(json.dumps({'values': [
        {'label': 'email', 'value': 'jane.doe@mail.example', 'kind': 'email', 'class': 'exact'}]}))
    (folder / 'config.json').write_text('{"enabled": false, "substitute": {"name": "Alex Example"}}')
    monkeypatch.setenv('SIFTFETCH_PYTHON', sys.executable)
    cli.install('claude', 'project', True, project=setup)
    capsys.readouterr()
    assert cli.doctor('claude', 'project', project=setup) == 0
    out = capsys.readouterr().out
    assert 'DISABLED' in out and 'identifiers=1' in out
    assert 'jane.doe' not in out and 'Alex Example' not in out
    (folder / 'config.toml').write_text('enabled = true')
    assert cli.doctor('claude', 'project', project=setup) == 1
    assert 'conflicting' in capsys.readouterr().out


def test_doctor_reports_shadowed_json(setup, capsys):
    cli.initialize()
    (setup / 'policy/exceptions.toml').write_text('exceptions = []')
    cli.doctor('claude', 'project', project=setup)
    assert 'exceptions.json is shadowed' in capsys.readouterr().out


def test_install_never_reads_policy_values(setup, monkeypatch):
    monkeypatch.setattr(ep, '_read_policy', lambda *a, **k: pytest.fail('installer read protected policy'))
    assert cli.install('claude', 'project', True, project=setup) == 0


def test_install_rejects_link_before_writing(setup, monkeypatch):
    monkeypatch.setattr(cli.saving, 'is_link', lambda path: path.name == '.codex')
    with pytest.raises(ValueError):
        cli.install('codex', 'user', True, home=setup)
    assert not (setup / '.codex').exists()


def _codex_home(setup, monkeypatch):
    monkeypatch.setattr(Path, 'home', lambda: setup)
    monkeypatch.delenv('CODEX_HOME', raising=False)


def test_cli_error_exit_and_no_values(setup, monkeypatch, capsys):
    _codex_home(setup, monkeypatch)
    folder = setup / '.codex'
    folder.mkdir()
    (folder / 'config.toml').write_text('private = "unclosed-synthetic-value')
    assert cli.main(['install', '--client', 'codex', '--apply']) == 2
    output = capsys.readouterr()
    assert 'unclosed-synthetic-value' not in output.out + output.err
    assert not list(folder.glob('*.siftfetch-backup-*'))


@pytest.mark.parametrize('quoted_headers', [False, True])
def test_codex_preserves_bytes_and_merges_hooks(setup, quoted_headers):
    target, hookfile = cli._targets('codex', 'user', setup)
    target.parent.mkdir()
    server = cli._entries('codex')[1]
    original = ('# owner comment\r\nweb_search  = "live" # keep\r\n\r\n'
                '[unrelated]\r\nvalue = "keep"\r\n\r\n'
                '[mcp_servers.siftfetch]\r\ncommand = ' + json.dumps(server['command']) +
                '\r\nargs = ["-I", "-m", "siftfetch.server"]\r\n\r\n'
                '[shell_environment_policy]\r\n# environment comment\r\ninherit = "core"\r\n')
    if quoted_headers:
        original = original.replace('[shell_environment_policy]', '[ "shell_environment_policy" ]')
        original = original.replace('[mcp_servers.siftfetch]', '[ mcp_servers . "siftfetch" ]')
    target.write_bytes(original.encode())
    hookfile.write_text('{"custom": 1, "hooks": {"SessionStart": []}}')
    assert cli.install('codex', 'user', True, home=setup) == 0
    expected = original.replace('"live"', '"disabled"')
    assert target.read_bytes() == expected.encode()
    hooks = json.loads(hookfile.read_text())
    assert hooks['custom'] == 1 and hooks['hooks']['SessionStart'] == []
    assert hooks['hooks']['PreToolUse'] == cli._entries('codex')[0]['PreToolUse']


@pytest.mark.parametrize('text', [
    'shell_environment_policy.ignore_default_excludes = true\n',
    'shell_environment_policy = {ignore_default_excludes = false}\n',
])
def test_codex_preserves_owner_environment(setup, text):
    target, _ = cli._targets('codex', 'user', setup)
    target.parent.mkdir()
    target.write_text(text)
    assert cli.install('codex', 'user', True, home=setup) == 0
    assert text in target.read_text()


@pytest.mark.parametrize('text', [
    'mcp_servers.siftfetch.command = "custom"\n',
])
def test_codex_unsafe_forms_refuse_without_writes(setup, text):
    target, hookfile = cli._targets('codex', 'user', setup)
    target.parent.mkdir()
    target.write_bytes(text.encode())
    with pytest.raises(ValueError, match='reconcile'):
        cli.install('codex', 'user', True, home=setup)
    assert target.read_bytes() == text.encode()
    assert not hookfile.exists()
    assert not list(target.parent.glob('*.siftfetch-backup-*'))


@pytest.mark.parametrize('client', ['claude', 'codex'])
@pytest.mark.parametrize('command', ['python -I -m siftfetch.hook', '"C:/Other Python/python.exe" "-m" "siftfetch.hook" "--deny"'])
def test_different_hook_refused(setup, client, command):
    scope = 'project' if client == 'claude' else 'user'
    paths = cli._targets(client, scope, setup, setup)
    target = paths[0 if client == 'claude' else 1]
    target.parent.mkdir()
    hooks = cli._entries(client)[0]
    hooks['PreToolUse'][0]['hooks'][0]['command'] = command
    target.write_text(json.dumps({'hooks': hooks}))
    before = target.read_bytes()
    with pytest.raises(ValueError, match='existing siftfetch hook differs; owner must reconcile it manually'):
        cli.install(client, scope, True, home=setup, project=setup)
    assert target.read_bytes() == before


@pytest.mark.parametrize('location', ['json', 'toml'])
def test_codex_doctor_hook_locations(setup, location):
    cli.initialize()
    cli.install('codex', 'user', True, home=setup)
    target, hookfile = cli._targets('codex', 'user', setup)
    if location == 'toml':
        hooks = json.loads(hookfile.read_text())['hooks']
        with target.open('a', encoding='utf-8') as stream:
            stream.write('\n[hooks]\nPreToolUse = ' + cli._toml_value(hooks['PreToolUse']) + '\n')
        hookfile.unlink()
    assert cli.doctor('codex', home=setup) == 0


def test_hook_command_quoting(monkeypatch):
    for python in ('C:/Plain/python.exe', 'C:/Has Space/python.exe', '/usr/plain/python3'):
        monkeypatch.setattr(cli.sys, 'executable', python)
        monkeypatch.setattr(cli, '_short_path', lambda path: None)
        assert cli._entries('codex')[0]['PreToolUse'][0]['hooks'][0]['command'] == (
            f'"{python}" "-I" "-m" "siftfetch.hook" "--deny"')
        bare = cli.os.name == 'nt' and ' ' not in python and python.startswith('C:')
        program = python if bare else f'"{python}"'
        assert cli._entries('claude')[0]['PreToolUse'][0]['hooks'][0]['command'] == f'{program} -I -m siftfetch.hook'


@pytest.mark.parametrize('newline', ['\n', '\r\n'])
def test_codex_only_web_search_line_changes(setup, newline):
    cli.install('codex', 'user', True, home=setup)
    target = cli._targets('codex', 'user', setup)[0]
    text = target.read_text().replace('"disabled"', "'live' # keep")
    text = ('# custom\n\n' + text + '\n[unrelated]\nvalue = "keep"\n').replace('\n', newline)
    target.write_bytes(text.encode())
    cli.install('codex', 'user', True, home=setup)
    assert target.read_bytes() == text.replace("'live'", '"disabled"').encode()


def test_codex_semantic_mismatch_refuses_all_writes(setup, monkeypatch):
    target, hookfile = cli._targets('codex', 'user', setup)
    target.parent.mkdir()
    before = b'# custom\n'
    target.write_bytes(before)
    monkeypatch.setattr(cli, '_toml_value', lambda value: '"wrong"')
    with pytest.raises(ValueError, match='reconcile'):
        cli.install('codex', 'user', True, home=setup)
    assert target.read_bytes() == before
    assert not hookfile.exists()
    assert not list(target.parent.glob('*.siftfetch-backup-*'))


def test_codex_legacy_hook_conflict_cli_message(setup, monkeypatch, capsys):
    target, hookfile = cli._targets('codex', 'user', setup)
    target.parent.mkdir()
    hooks = cli._entries('codex')[0]
    hooks['PreToolUse'][0]['hooks'][0]['command'] = 'python -m siftfetch.hook'
    target.write_text('[hooks]\nPreToolUse = ' + cli._toml_value(hooks['PreToolUse']))
    before = target.read_bytes()
    _codex_home(setup, monkeypatch)
    assert cli.main(['install', '--client', 'codex', '--apply']) == 2
    assert 'existing siftfetch hook differs; owner must reconcile it manually' in capsys.readouterr().err
    assert target.read_bytes() == before and not hookfile.exists()


def test_claude_concurrent_writer_keeps_backup(setup, monkeypatch, capsys):
    target = setup / '.claude.json'
    before = b'{"custom": "before"}'
    concurrent = b'{"custom": "concurrent"}'
    target.write_bytes(before)
    cli.install('claude', home=setup)
    assert 'Close Claude Code before --apply: it rewrites ~/.claude.json while running.' in capsys.readouterr().out
    write = cli.saving._write_new
    def race(path, text):
        result = write(path, text)
        if path.name.startswith('.claude.json.siftfetch-'):
            target.write_bytes(concurrent)
        return result
    monkeypatch.setattr(cli.saving, '_write_new', race)
    monkeypatch.setattr(Path, 'home', lambda: setup)
    assert cli.main(['install', '--client', 'claude', '--apply']) == 2
    assert 'settings changed during install; close the client and retry' in capsys.readouterr().err
    assert target.read_bytes() == concurrent
    backups = list(setup.glob('.claude.json.siftfetch-backup-*'))
    assert len(backups) == 1 and backups[0].read_bytes() == before
    assert list(setup.glob('.claude.json.siftfetch-*')) == backups


# Window tightenings: each name applied to every starting value of its key never
# leaves the key lower. Ranks follow the design table; spotlight words and
# paragraph are both "on" and neither is above the other.
_ABSENT = object()
_TIGHTEN_KEYS = {
    'shell-deny': ('shell_fetch', ('off', 'reroute', 'deny'), {'off': 0, 'reroute': 1, 'deny': 2}, 'reroute'),
    'shell-reroute': ('shell_fetch', ('off', 'reroute', 'deny'), {'off': 0, 'reroute': 1, 'deny': 2}, 'reroute'),
    'spotlight-on': ('spotlight', ('off', 'paragraph', 'words'), {'off': 0, 'paragraph': 1, 'words': 1}, 'paragraph'),
    'sightings-on': ('sightings', ('off', 'on'), {'off': 0, 'on': 1}, 'on'),
    'logins-attended': ('cookies_attended_only', (False, True), {False: 0, True: 1}, True),
}
_TIGHTEN_TARGETS = {'shell-deny': 'deny', 'shell-reroute': 'reroute', 'spotlight-on': 'paragraph',
                    'sightings-on': 'on', 'logins-attended': True}


def _write_config(setup, key, value):
    cli.initialize()
    path = setup / 'policy/config.json'
    config = json.loads(path.read_text())
    config.pop(key, None)
    if value is not _ABSENT:
        config[key] = value
    path.write_text(json.dumps(config))
    return path


@pytest.mark.parametrize('name,start', [(name, start) for name, (_, values, _, _) in _TIGHTEN_KEYS.items()
                                        for start in (_ABSENT, *values)])
def test_should_never_lower_a_key_when_applying_a_window_tightening(setup, capsys, name, start):
    key, _, rank, default = _TIGHTEN_KEYS[name]
    path = _write_config(setup, key, start)
    before = path.read_bytes()
    code = cli.main(['tighten', name])
    result = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    config = json.loads(path.read_text())
    effective_before = default if start is _ABSENT else start
    effective_after = config.get(key, default)
    assert rank[effective_after] >= rank[effective_before]
    if rank[effective_before] >= rank[_TIGHTEN_TARGETS[name]]:
        # Already at or above the target: the value stays; an absent key may
        # only be written out as its default.
        assert effective_after == effective_before
        assert path.read_bytes() == before or (start is _ABSENT and config == {
            **json.loads(before), key: default})
    else:
        assert code == 0 and result['ok'] and effective_after == _TIGHTEN_TARGETS[name]
    assert code == (0 if result['ok'] else 2)


@pytest.mark.parametrize('name', list(_TIGHTEN_TARGETS))
def test_should_offer_each_window_tightening_in_the_cli_tables(setup, capsys, name):
    assert name in cli._TIGHTEN and name in cli._COSTS
    key, replacement, cost = cli._COSTS[name]
    assert key == _TIGHTEN_KEYS[name][0] and cost
    assert cli.configure() == 0
    assert f'{name}: loosening {cost}; owner editor only.' in capsys.readouterr().out
    cli.initialize()
    path = setup / 'policy/config.json'
    before = path.read_bytes()
    assert cli.main(['tighten', name, 'extra']) == 2
    assert path.read_bytes() == before


def test_should_reject_an_unknown_tighten_name(setup, capsys):
    with pytest.raises(SystemExit) as raised:
        cli.main(['tighten', 'shell-off'])
    assert raised.value.code == 2


# Doctor and setup output pins: doctor's printed checks come from doctor_checks
# in a fixed order, and each level prints the same lines it always has.

def _installed_home(setup, monkeypatch):
    home = setup / 'home'
    home.mkdir()
    monkeypatch.setattr(Path, 'home', lambda: home)
    monkeypatch.delenv('CLAUDE_CONFIG_DIR', raising=False)
    monkeypatch.delenv('CODEX_HOME', raising=False)
    cli.initialize()
    for client in ('claude', 'codex'):
        assert cli.install(client, apply=True, home=home) == 0
    return home


def test_should_add_the_settings_shortcut_on_install_and_remove_it_with_the_last_client(setup, monkeypatch, capsys):
    from siftfetch import shortcuts
    home = setup / 'home'
    home.mkdir()
    monkeypatch.setattr(Path, 'home', lambda: home)
    monkeypatch.delenv('CLAUDE_CONFIG_DIR', raising=False)
    monkeypatch.delenv('CODEX_HOME', raising=False)
    cli.initialize()
    assert cli.install('claude', apply=True, home=home) == 0
    assert cli.install('codex', apply=True, home=home) == 0
    out = capsys.readouterr().out
    assert out.count('Added the ' + shortcuts.describe()) == 1 and shortcuts.state() == shortcuts.PRESENT
    assert shortcuts.location().is_relative_to(setup)
    answers = iter(['uninstall', 'n'])
    assert cli.uninstall('claude', apply=True, prompt=lambda text: next(answers), home=home) == 0
    assert shortcuts.state() == shortcuts.PRESENT  # Codex still uses SiftFetch
    answers = iter(['uninstall', 'n'])
    assert cli.uninstall('codex', apply=True, prompt=lambda text: next(answers), home=home) == 0
    assert 'Removed the ' + shortcuts.describe() in capsys.readouterr().out
    assert shortcuts.state() == shortcuts.MISSING


def test_should_report_missing_launchers_in_doctor_as_info(setup, monkeypatch, capsys):
    monkeypatch.setattr(cli, 'missing_launchers', lambda: (['siftfetch', 'siftfetch-settings'], True))
    _, checks = cli.doctor_checks('claude')
    launchers = [c for c in checks if c['check'] == 'launchers']
    assert launchers and launchers[0]['status'] == 'INFO'
    assert 'editable install was made before' in launchers[0]['detail'] and 'pip install -e' in launchers[0]['detail']


def test_missing_launchers_should_name_what_this_python_lacks(monkeypatch, tmp_path):
    import sysconfig
    scripts = tmp_path / 'Scripts'
    scripts.mkdir()
    suffix = '.exe' if sys.platform == 'win32' else ''
    (scripts / ('siftfetch-hook' + suffix)).touch()
    monkeypatch.setattr(sysconfig, 'get_path', lambda name: str(scripts))
    monkeypatch.setattr(sys, 'executable', str(scripts / 'python'))
    missing, _ = cli.missing_launchers()
    assert missing == ['siftfetch', 'siftfetch-server', 'siftfetch-settings']


def _check_lines(out):
    lines = out.splitlines()
    return lines[next(i for i, line in enumerate(lines) if line.startswith('COUNTS ')) + 1:]


def test_should_print_doctor_checks_in_the_pinned_order(setup, monkeypatch, capsys):
    monkeypatch.setattr(cli, 'missing_launchers', lambda: ([], False))
    home = _installed_home(setup, monkeypatch)
    capsys.readouterr()
    assert cli.doctor(home=home) == 0
    claude = cli._command_tokens(cli._entries('claude')[0]['PreToolUse'][0]['hooks'][0]['command'])[0]
    codex = cli._command_tokens(cli._entries('codex')[0]['PreToolUse'][0]['hooks'][0]['command'])[0]
    server = sys.executable.replace('\\', '/')
    lines = _check_lines(capsys.readouterr().out)
    assert lines == [
        'INFO verification: configured; verification pending. Restart clients, re-trust the hook in Codex /hooks, '
        'then run doctor.',
        'INFO gaps by design: Same-user programs, TTY emulation, launch environment overrides, Codex fail-open '
        'errors/timeouts, code-mode exec and hosted tools remain outside complete enforcement. See docs/threat-model.md',
        'PASS install journal: Interrupted intent is never replayed; inspect locally if pending.',
        'INFO install drift: Changed or missing owned edits: 0',
        'PASS package installed',
        'PASS siftfetch importable', 'PASS siftfetch.tools importable', 'PASS siftfetch.hook importable',
        'PASS siftfetch.server importable',
        'PASS policy parse and substitute sanity',
        'PASS data directory: writable local directory required; absent directories use nearest existing parent',
        'PASS download directory: writable local directory required; absent directories use nearest existing parent',
        'INFO guard lock: off',
        'PASS claude hook entry PreToolUse: all required tool names covered',
        f'INFO claude hook interpreter: {claude} exists',
        'PASS claude hook entry PostToolUse: all required tool names covered',
        f'INFO claude hook interpreter: {claude} exists',
        f'PASS claude MCP server entry: {server} exists',
        'PASS Claude deny rules',
        'PASS claude built-in web tools',
        'PASS codex hook entry PreToolUse: all required tool names covered',
        f'INFO codex hook interpreter: {codex} exists',
        f'PASS codex MCP server entry: {server} exists',
        'PASS codex built-in web tools: web_search must be disabled',
        'INFO Codex trust: File deny rules and hook trust require owner live verification',
        'INFO sightings log: no rows yet; rows older than 62 days are dropped; emergency limit 1.0 GiB',
        'Doctor never prints policy values. Live client trust/execution checks remain owner-run.',
    ]


@pytest.mark.parametrize('client,scope,broken', [(None, 'user', False), ('claude', 'user', True),
                                                 ('codex', 'user', False), ('claude', 'project', False)])
def test_should_return_the_checks_doctor_prints_when_listing_doctor_checks(setup, monkeypatch, capsys,
                                                                            client, scope, broken):
    home = _installed_home(setup, monkeypatch)
    project = setup / 'repo'
    project.mkdir()
    if broken:
        (home / '.claude/settings.json').write_text('{broken')
    status, checks = cli.doctor_checks(client, scope, home, project)
    assert status == ep.policy_status()
    capsys.readouterr()
    code = cli.doctor(client, scope, home=home, project=project)
    printed = _check_lines(capsys.readouterr().out)[:-1]
    assert printed == [c['status'] + ' ' + c['check'] + (': ' + c['detail'] if c['detail'] else '') for c in checks]
    assert code == (1 if any(c['status'] == 'FAIL' for c in checks) else 0)
    assert all(set(c) == {'status', 'check', 'detail'} for c in checks)
    assert cli.doctor(client, scope, home=home, project=project, json_output=True) == code
    assert json.loads(capsys.readouterr().out) == json.loads(json.dumps({'policy_status': status, 'checks': checks}))


def test_should_write_nothing_when_listing_doctor_checks(setup, monkeypatch, capsys):
    home = _installed_home(setup, monkeypatch)
    files = {p: p.read_bytes() for p in setup.rglob('*') if p.is_file()}
    capsys.readouterr()
    cli.doctor_checks(None, 'user', home, None)
    assert capsys.readouterr().out == ''
    assert {p: p.read_bytes() for p in setup.rglob('*') if p.is_file()} == files


_LOCKDOWN_LINE = 'Policy tightening: guard_lock, secret_file_mode, browser_fetch, shell_fetch (values redacted).'


@pytest.mark.parametrize('preset,lines', [
    ('standard', ['Policy tightening:  (values redacted).']),
    ('lockdown', [_LOCKDOWN_LINE]),
    ('strict', [_LOCKDOWN_LINE]),
    ('custom guard-lock', ['Policy tightening: guard_lock (values redacted).']),
    ('custom paths', ['Policy tightening: guard_lock (values redacted).']),
    ('custom secret-files,browser-off', ['Policy tightening: secret_file_mode, browser_fetch (values redacted).']),
    ('custom guard-lock,paths,secret-files,browser-off,chrome',
     ['Policy tightening: guard_lock, secret_file_mode, browser_fetch (values redacted).']),
])
def test_should_print_the_pinned_setup_lines_for_each_level(setup, monkeypatch, capsys, preset, lines):
    monkeypatch.setattr(cli.management, 'temporary_interpreter', lambda: False)
    home = setup / 'home'
    cli.initialize()
    capsys.readouterr()
    assert cli.setup(['codex'], 'user', preset, False, home=home) == 0
    out = capsys.readouterr().out.splitlines()
    plan = json.dumps(cli.install('codex', 'user', home=home, preset='standard', _plan_only=True), indent=2)
    first = ['Deprecated preset strict: use lockdown.'] if preset == 'strict' else []
    if preset.startswith('custom'):
        first.append('Custom keeps Standard; omitted items are kept. Loosening requires configure --loosen and an '
                     'owner editor.')
    assert out == [*first, *plan.splitlines(), *lines, 'DRY RUN: no files written; use --apply to write']


def _level_paths():
    return [str(Path(cli.__file__).resolve().parent), str(Path(sys.prefix).resolve())]


@pytest.mark.parametrize('preset,config,expected', [
    ('standard', {}, {}),
    ('standard', {'shell_fetch': 'off', 'guard_lock': False}, {}),
    ('lockdown', {}, {'guard_lock': {'enabled': True, 'paths': _level_paths()}, 'secret_file_mode': 'strict',
                      'browser_fetch': {'mode': 'off'}, 'shell_fetch': 'deny'}),
    ('lockdown', {'shell_fetch': 'deny', 'guard_lock': {'enabled': False, 'paths': ['C:/owner']}},
     {'guard_lock': {'enabled': True, 'paths': ['C:/owner', *_level_paths()]}, 'secret_file_mode': 'strict',
      'browser_fetch': {'mode': 'off'}, 'shell_fetch': 'deny'}),
    ('strict', {'shell_fetch': 'off'}, {'guard_lock': {'enabled': True, 'paths': _level_paths()},
                                        'secret_file_mode': 'strict', 'browser_fetch': {'mode': 'off'},
                                        'shell_fetch': 'deny'}),
    ('custom', {}, {}),
    ('custom guard-lock', {}, {'guard_lock': True}),
    ('custom guard-lock', {'guard_lock': {'enabled': False, 'paths': ['C:/owner']}},
     {'guard_lock': {'enabled': True, 'paths': ['C:/owner']}}),
    ('custom paths', {}, {'guard_lock': {'enabled': True, 'paths': _level_paths()}}),
    ('custom secret-files,browser-off', {'shell_fetch': 'off'},
     {'secret_file_mode': 'strict', 'browser_fetch': {'mode': 'off'}}),
    ('custom guard-lock,paths,secret-files,browser-off,chrome', {},
     {'guard_lock': {'enabled': True, 'paths': _level_paths()}, 'secret_file_mode': 'strict',
      'browser_fetch': {'mode': 'off'}}),
])
def test_should_plan_each_level_as_its_policy_change(preset, config, expected):
    assert cli.level_change(preset, config) == expected


@pytest.mark.parametrize('preset', ['relaxed', 'custom bogus', '', None])
def test_should_refuse_an_unknown_level(preset):
    with pytest.raises(ValueError, match='invalid setup selection'):
        cli.level_change(preset, {})


@pytest.mark.parametrize('start', [None, 'off', 'reroute', 'deny'])
def test_should_leave_shell_fetch_deny_when_applying_lockdown(setup, monkeypatch, start):
    monkeypatch.setattr(cli.management, 'temporary_interpreter', lambda: False)
    path = _write_config(setup, 'shell_fetch', _ABSENT if start is None else start)
    assert cli.setup(['codex'], 'user', 'lockdown', True, home=setup / 'home') == 0
    assert json.loads(path.read_text())['shell_fetch'] == 'deny'


@pytest.mark.parametrize('start', [None, 'off', 'reroute', 'deny'])
def test_should_keep_shell_fetch_when_applying_standard_or_custom(setup, monkeypatch, start):
    monkeypatch.setattr(cli.management, 'temporary_interpreter', lambda: False)
    path = _write_config(setup, 'shell_fetch', _ABSENT if start is None else start)
    assert cli.setup(['codex'], 'user', 'standard', True, home=setup / 'home') == 0
    assert cli.setup(['codex'], 'user', 'custom guard-lock,secret-files', True, home=setup / 'home') == 0
    assert json.loads(path.read_text()).get('shell_fetch') == start


def test_install_docstring_states_entries_are_the_same_at_every_level():
    assert 'same at every level' in cli.install.__doc__


def test_hook_coverage_uses_each_clients_tool_names():
    command = '"' + sys.executable.replace(chr(92), '/') + '" -I -m siftfetch.hook'
    def source(matcher):
        return {'hooks': {'PreToolUse': [{'matcher': matcher, 'hooks': [{'type': 'command', 'command': command}]}]}}
    claude = ['Edit', 'MultiEdit', 'mcp__example__tool']
    missing, _ = cli._hook_checks([source('Edit|Write|mcp__.*')], 'PreToolUse', claude)
    assert missing == ['MultiEdit']  # "Edit" must not cover "MultiEdit"
    codex = ['Bash', 'apply_patch', 'mcp__example__tool']
    missing, _ = cli._hook_checks([source('^Bash$'), source('Edit|Write')], 'PreToolUse', codex)
    assert missing == ['mcp__example__tool']


@pytest.mark.parametrize('argv,expected', [
    (['settings'], []),
    (['settings', '--project', 'C:/work/repo'], ['--project', 'C:/work/repo']),
    (['settings', '--project=rel'], ['--project', 'rel']),
])
def test_should_hand_settings_to_the_window_main(monkeypatch, argv, expected):
    from siftfetch import settings_ui
    seen = []
    monkeypatch.setattr(settings_ui, 'main', lambda args: seen.append(args) or 7)
    assert cli.main(argv) == 7
    assert seen == [expected]


def test_should_pass_the_window_exit_code_for_a_missing_project(setup, monkeypatch, capsys):
    from siftfetch import settings_ui
    opened = []
    monkeypatch.setattr(settings_ui, 'serve', lambda *a, **k: opened.append(a) or 0)
    assert cli.main(['settings', '--project', str(setup / 'absent')]) == 2
    assert opened == []
    assert capsys.readouterr().err.strip() == 'ERROR: --project must name an existing folder.'


def test_should_reject_unknown_settings_arguments(monkeypatch):
    from siftfetch import settings_ui
    monkeypatch.setattr(settings_ui, 'main', lambda args: pytest.fail('window started'))
    for argv in (['settings', '--no-browser'], ['settings', 'extra'], ['settings', '--project']):
        with pytest.raises(SystemExit) as stop:
            cli.main(argv)
        assert stop.value.code == 2


def test_should_import_the_window_only_for_the_settings_command():
    import ast
    tree = ast.parse(Path(cli.__file__).read_text(encoding='utf-8-sig'))
    top = [node for node in tree.body if isinstance(node, (ast.Import, ast.ImportFrom))]
    names = {alias.name for node in top for alias in node.names} | {getattr(node, 'module', None) for node in top}
    assert not names & {'siftfetch.settings_ui', 'settings_ui', 'http.server', 'webbrowser'}


def test_should_declare_the_settings_launcher_and_page_files():
    project = tomllib.loads((Path(__file__).resolve().parents[1] / 'pyproject.toml').read_text(encoding='utf-8'))
    assert project['project']['gui-scripts'] == {'siftfetch-settings': 'siftfetch.settings_ui:main'}
    assert 'siftfetch-settings' not in project['project']['scripts']
    data = project['tool']['setuptools']['package-data']['siftfetch']
    assert {'settings_page/*', 'benchmark_corpus/*', 'injection_patterns.json', 'templates/*.json'} <= set(data)
    module, _, name = project['project']['gui-scripts']['siftfetch-settings'].partition(':')
    import importlib
    assert callable(getattr(importlib.import_module(module), name))


# Search failure tally: doctor INFO lines and the owner-only search-failures command.

_SEARCH_CANARY = 'canary-heron-basalt retry jitter'


def _set_config(setup, monkeypatch, **values):
    path = setup / 'policy/config.json'
    config = json.loads(path.read_text())
    config.update(values)
    path.write_text(json.dumps(config))
    monkeypatch.setattr(ep, '_cached', None)


def _record_searches(setup, monkeypatch, *, case_study='off'):
    from siftfetch import search, search_failures
    _set_config(setup, monkeypatch, failed_sites='on', case_study_sites=case_study)
    blocked = search.Attempt('duckduckgo', 'blocked', 202)
    limited = search.Attempt('duckduckgo', 'rate_limited', 429)
    answered = search.Attempt('brave', 'answered', 200, 3, 1.0)
    rows = [{'title': 'Result title', 'url': 'https://docs.example/a', 'snippet': 'snippet', 'engines': ['brave']}]
    assert search_failures.record(_SEARCH_CANARY, [blocked, answered], rows, 12)
    assert search_failures.record(_SEARCH_CANARY, [limited, answered], rows, 9)
    assert search_failures.record(_SEARCH_CANARY, [answered], rows, 5)
    return search_failures


def _doctor_lines(home, capsys):
    capsys.readouterr()
    assert cli.doctor(home=home) == 0
    # The check lines; the redacted status above them echoes the setting itself.
    return _check_lines(capsys.readouterr().out)


def test_should_keep_doctor_lines_unchanged_when_search_log_is_off_or_empty(setup, monkeypatch, capsys):
    home = _installed_home(setup, monkeypatch)
    baseline = _doctor_lines(home, capsys)
    _set_config(setup, monkeypatch, failed_sites='on')
    assert _doctor_lines(home, capsys) == baseline  # on, no rows yet
    _record_searches(setup, monkeypatch)
    _set_config(setup, monkeypatch, failed_sites='off')
    assert _doctor_lines(home, capsys) == baseline  # rows kept, log off
    assert not any('search failures' in line for line in baseline)


def test_should_show_search_failure_tally_in_doctor_when_log_has_rows(setup, monkeypatch, capsys):
    home = _installed_home(setup, monkeypatch)
    baseline = _doctor_lines(home, capsys)
    records = _record_searches(setup, monkeypatch, case_study='on')
    assert records.recent()[0]['query'] == _SEARCH_CANARY
    lines = _doctor_lines(home, capsys)
    last = records.recent()[0]['observed_at']
    added = ['INFO search failures brave: attempts=3; failures: none',
             f'INFO search failures duckduckgo: attempts=2; failures: blocked=1, rate_limited=1; last failure {last}']
    assert lines == [*baseline[:-1], *added, baseline[-1]]
    capsys.readouterr()
    cli.doctor(home=home, json_output=True)
    out = capsys.readouterr().out
    assert [c for c in json.loads(out)['checks'] if c['check'].startswith('search failures')] == [
        {'status': 'INFO', 'check': line.split(': ', 1)[0][5:], 'detail': line.split(': ', 1)[1]} for line in added]
    assert 'canary-heron' not in out and 'docs.example' not in '\n'.join(lines)


def test_should_report_unreadable_search_records_without_failing_doctor(setup, monkeypatch, capsys):
    from siftfetch import search_failures
    home = _installed_home(setup, monkeypatch)
    _set_config(setup, monkeypatch, failed_sites='on')
    monkeypatch.setattr(search_failures, 'summary', lambda: (_ for _ in ()).throw(OSError('private path')))
    lines = _doctor_lines(home, capsys)
    assert 'INFO search failures: local records unreadable; searches are unaffected' in lines
    assert not any('private path' in line for line in lines)


def test_should_print_search_failure_tally_without_query_unless_recent_asked(setup, monkeypatch, capsys):
    cli.initialize()
    _record_searches(setup, monkeypatch, case_study='on')
    capsys.readouterr()
    assert cli.main(['search-failures']) == 0
    out = capsys.readouterr().out
    assert out.splitlines()[0] == 'SEARCH FAILURES (failed_sites: on; local records only)'
    assert 'duckduckgo: attempts=2; failures: blocked=1, rate_limited=1; last failure ' in out
    assert 'canary-heron' not in out
    assert cli.main(['search-failures', '--json']) == 0
    report = json.loads(capsys.readouterr().out)
    assert set(report) == {'failed_sites', 'engines'}
    assert report['engines']['duckduckgo']['failures'] == {'blocked': 1, 'rate_limited': 1}
    assert cli.main(['search-failures', '--recent', '1']) == 0
    out = capsys.readouterr().out.splitlines()
    assert out[-2].endswith('attempts: duckduckgo=rate_limited/429, brave=answered/200')
    assert out[-1] == '  query: ' + json.dumps(_SEARCH_CANARY)
    assert cli.main(['search-failures', '--json', '--recent', '5']) == 0
    assert [row['outcome'] for row in json.loads(capsys.readouterr().out)['recent']] == ['answered', 'answered']


def test_should_say_no_records_when_search_log_is_off(setup, capsys):
    cli.initialize()
    capsys.readouterr()
    assert cli.main(['search-failures']) == 0
    assert capsys.readouterr().out.splitlines() == [
        'SEARCH FAILURES (failed_sites: off; local records only)',
        'No search records. Recording follows failed_sites.']
    assert cli.main(['search-failures', '--json']) == 0
    assert json.loads(capsys.readouterr().out) == {'failed_sites': 'off', 'engines': {}}


@pytest.mark.parametrize('value', ['0', '-1', '2001', 'ten', '1.5'])
def test_should_reject_an_out_of_range_recent_count(setup, capsys, value):
    with pytest.raises(SystemExit) as stop:
        cli.main(['search-failures', '--recent', value])
    assert stop.value.code == 2
    assert 'N must be a whole number from 1 to 2000' in capsys.readouterr().err


def test_should_exit_2_with_a_fixed_message_when_search_records_are_malformed(setup, monkeypatch, capsys):
    from siftfetch import search_failures
    cli.initialize()
    monkeypatch.setattr(search_failures, 'summary', lambda: (_ for _ in ()).throw(ValueError('private detail')))
    capsys.readouterr()
    assert cli.main(['search-failures']) == 2
    captured = capsys.readouterr()
    assert captured.err.strip() == 'ERROR: local search failure records are unreadable or malformed.'
    assert 'private detail' not in captured.out + captured.err
