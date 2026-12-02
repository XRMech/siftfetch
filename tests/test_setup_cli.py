"""Setup wizard, client config folders and policy-folder deny anchors.

Synthetic homes only: Path.home, the policy folder and the client config
folders all point into tmp_path. No client is launched.
"""
import base64
import io
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tomllib

import pytest

from siftfetch import cli, egress_policy as ep, management as m, receipt


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setattr(Path, 'home', lambda: tmp_path)
    monkeypatch.setenv('SIFTFETCH_HOME', str(tmp_path / 'policy'))
    monkeypatch.delenv('CLAUDE_CONFIG_DIR', raising=False)
    monkeypatch.delenv('CODEX_HOME', raising=False)
    monkeypatch.setattr(m, 'temporary_interpreter', lambda: False)
    monkeypatch.setattr(ep, '_cached', None)
    cli.initialize()
    return tmp_path


def _loose_config(home):
    path = home / 'policy/config.json'
    path.write_text(json.dumps({'guard_lock': False, 'secret_file_mode': 'standard',
                                'browser_fetch': {'mode': 'on-wall'}}))
    return path


def _client_files(home):
    return sorted(p for p in home.rglob('*') if p.is_file() and 'policy' not in p.relative_to(home).parts)


def _old_deny():
    folder = ep.policy_dir().as_posix()
    return [f'Read({folder}/**)', f'Edit({folder}/**)', 'Read(**/.env)', 'Read(**/.env.*)',
            'Read(//**/.env)', 'Read(//**/.env.*)', 'WebFetch', 'WebSearch']


# S2: custom items on the command line

def test_should_apply_custom_items_when_given_with_custom_option(home, capsys):
    path = _loose_config(home)
    assert cli.main(['setup', '--client', 'claude', '--scope', 'user', '--preset', 'custom',
                     '--custom', 'guard-lock,secret-files', '--custom', 'browser-off', '--apply']) == 0
    config = json.loads(path.read_text())
    assert config['guard_lock'] is True or config['guard_lock']['enabled'] is True
    assert config['secret_file_mode'] == 'strict'
    assert config['browser_fetch']['mode'] == 'off'


def test_should_accept_documented_custom_preset_value(home):
    path = _loose_config(home)
    assert cli.main(['setup', '--client', 'codex', '--scope', 'user', '--preset',
                     'custom guard-lock,browser-off', '--apply']) == 0
    config = json.loads(path.read_text())
    assert config['guard_lock']
    assert config['browser_fetch']['mode'] == 'off'
    assert config['secret_file_mode'] == 'standard'


@pytest.mark.parametrize('argv', [
    ['--preset', 'custom', '--custom', 'guard-lock,bogus'],
    ['--preset', 'custom bogus'],
    ['--preset', 'relaxed'],
])
def test_should_reject_unknown_custom_item_naming_valid_items(home, capsys, argv):
    path = _loose_config(home)
    before = path.read_bytes()
    with pytest.raises(SystemExit) as raised:
        cli.main(['setup', '--client', 'claude', '--scope', 'user', *argv, '--apply'])
    assert raised.value.code == 2
    err = capsys.readouterr().err
    for name in ('guard-lock', 'paths', 'secret-files', 'browser-off'):
        assert name in err
    assert path.read_bytes() == before
    assert not _client_files(home)


def test_should_refuse_custom_items_without_custom_preset(home, capsys):
    with pytest.raises(SystemExit) as raised:
        cli.main(['setup', '--client', 'claude', '--scope', 'user', '--preset', 'standard',
                  '--custom', 'guard-lock'])
    assert raised.value.code == 2
    assert '--preset custom' in capsys.readouterr().err
    assert not _client_files(home)


# S3: no terminal or EOF on stdin

def test_should_exit_with_one_clear_line_when_stdin_is_not_a_terminal(home, monkeypatch, capsys):
    monkeypatch.setattr(sys, 'stdin', io.StringIO(''))
    policy = {p: p.read_bytes() for p in (home / 'policy').iterdir()}
    assert cli.main(['setup']) == 2
    output = capsys.readouterr()
    lines = [line for line in output.err.splitlines() if line.strip()]
    assert len(lines) == 1
    assert all(flag in lines[0] for flag in ('--client', '--scope', '--preset', '--apply'))
    assert 'Traceback' not in output.out + output.err
    assert not _client_files(home)
    assert {p: p.read_bytes() for p in (home / 'policy').iterdir()} == policy


@pytest.mark.parametrize('answered', [0, 3, 4])
def test_should_write_nothing_when_a_prompt_hits_eof(home, capsys, answered):
    answers = iter(['claude', 'user', 'lockdown', 'n'][:answered])
    def ask(_):
        try:
            return next(answers)
        except StopIteration:
            raise EOFError from None
    path = _loose_config(home)
    before = path.read_bytes()
    assert cli.setup(prompt=ask, home=home) == 2
    assert '--client' in capsys.readouterr().err
    assert path.read_bytes() == before
    assert not _client_files(home)


# S4: per-answer validation

def test_should_reprompt_with_valid_choices_when_an_answer_is_invalid(home, capsys):
    answers = iter(['claud', 'claude', 'global', 'user', 'relaxed', 'custom paths', 'n', 'n'])
    prompts = []
    def ask(text):
        prompts.append(text)
        return next(answers)
    assert cli.setup(prompt=ask, home=home) == 0
    assert len(prompts) == 8
    out = capsys.readouterr().out
    assert 'claude, codex' in out
    assert 'user, project' in out
    assert 'standard, lockdown, custom' in out and 'guard-lock' in out


@pytest.mark.parametrize('answers,named', [
    (['claud'] * 3, 'client'),
    (['claude', 'global', 'global', 'global'], 'scope'),
    (['claude', 'user', 'relaxed', 'relaxed', 'relaxed'], 'preset'),
])
def test_should_stop_after_bounded_retries_with_specific_error(home, answers, named):
    supply = iter(answers)
    with pytest.raises(ValueError, match='invalid setup selection: ' + named):
        cli.setup(prompt=lambda _: next(supply), home=home)
    assert not _client_files(home)


@pytest.mark.parametrize('args,named', [
    ((['claud'], 'user', 'standard'), 'client'),
    ((['claude'], 'global', 'standard'), 'scope'),
    ((['claude'], 'user', 'relaxed'), 'preset'),
    ((['claude'], 'user', 'custom bogus'), 'custom item'),
])
def test_should_name_the_invalid_selection_when_not_interactive(home, capsys, args, named):
    with pytest.raises(ValueError, match='invalid setup selection: ' + named):
        cli.setup(*args, home=home)


def test_should_print_specific_setup_errors_from_main(home, capsys):
    assert cli.main(['setup', '--client', 'claude', '--scope', 'user']) == 2
    err = capsys.readouterr().err
    assert 'noninteractive setup requires client, scope and preset' in err
    assert 'unsafe path' not in err


# S5: close Claude Code reminder in the setup preview

def test_should_warn_to_close_claude_before_the_apply_question(home, capsys):
    seen = []
    answers = iter(['claude', 'user', 'standard', 'n'])
    def ask(text):
        if text.startswith('Apply this plan'):
            seen.append(capsys.readouterr().out)
            return 'n'
        return next(answers)
    assert cli.setup(prompt=ask, home=home) == 0
    assert 'Close Claude Code before' in seen[0]


@pytest.mark.parametrize('clients,scope,warned', [
    (['claude'], 'user', True), (['codex'], 'user', False), (['claude'], 'project', False)])
def test_should_warn_only_for_claude_user_scope(home, capsys, clients, scope, warned):
    assert cli.setup(clients, scope, 'standard', False, home=home, project=home) == 0
    assert ('Close Claude Code before' in capsys.readouterr().out) is warned


# S6: client config-directory environment variables

def test_should_resolve_codex_home_and_claude_config_dir(home, monkeypatch):
    monkeypatch.setenv('CODEX_HOME', str(home / 'codex-home'))
    monkeypatch.setenv('CLAUDE_CONFIG_DIR', str(home / 'claude-config'))
    assert cli._targets('codex', 'user') == (home / 'codex-home/config.toml', home / 'codex-home/hooks.json')
    assert cli._targets('claude', 'user') == (home / 'claude-config/settings.json', home / '.claude.json')
    explicit = home / 'explicit'
    assert cli._targets('codex', 'user', explicit) == (explicit / '.codex/config.toml', explicit / '.codex/hooks.json')
    assert cli._targets('claude', 'user', explicit)[0] == explicit / '.claude/settings.json'
    assert cli._targets('codex', 'project', project=home / 'repo')[0] == home / 'repo/.codex/config.toml'


@pytest.mark.parametrize('variable', ['CODEX_HOME', 'CLAUDE_CONFIG_DIR'])
def test_should_ignore_empty_and_refuse_relative_config_dirs(home, monkeypatch, variable):
    client = 'codex' if variable == 'CODEX_HOME' else 'claude'
    monkeypatch.setenv(variable, '')
    assert cli._targets(client, 'user')[0].parent == home / ('.' + client)
    monkeypatch.setenv(variable, 'relative/dir')
    with pytest.raises(ValueError, match=variable + ' must be an absolute path'):
        cli._targets(client, 'user')


@pytest.mark.parametrize('client', ['claude', 'codex'])
def test_install_doctor_uninstall_follow_client_config_dir(home, monkeypatch, client):
    variable = 'CODEX_HOME' if client == 'codex' else 'CLAUDE_CONFIG_DIR'
    folder = home / 'moved-config'
    monkeypatch.setenv(variable, str(folder))
    assert cli.install(client, apply=True) == 0
    settings = folder / ('config.toml' if client == 'codex' else 'settings.json')
    assert settings.is_file()
    assert not (home / ('.' + client)).exists()
    files = {item['file'] for tx in receipt.load()['transactions'] for item in tx['files']}
    assert str(settings.absolute()) in files
    assert cli.doctor(client) == 0
    assert receipt.drift(receipt.load(), cli._targets(client, 'user')) == 0
    answers = iter(['uninstall', ''])
    assert cli.uninstall(client, apply=True, prompt=lambda _: next(answers)) == 0
    document = cli._read_settings(settings)
    assert 'siftfetch' not in document.get('mcp_servers', {})
    assert not document.get('hooks') or not any(document['hooks'].values())


# C1: anchored policy-folder deny rules

def test_should_keep_existing_deny_rules_and_add_anchored_forms(home):
    deny = cli._entries('claude')[2]
    folder = ep.policy_dir().as_posix()
    assert deny[:8] == _old_deny()
    assert deny[8:12] == [f'Read(//{folder.lstrip("/")}/**)', f'Edit(//{folder.lstrip("/")}/**)',
                          'Read(~/policy/**)', 'Edit(~/policy/**)']


# D-25: the detection log files are not for agents

def _log_rules():
    from siftfetch import saving
    data = saving.data_dir().absolute().as_posix().lstrip('/')
    return [f'Read(//{data}/sightings*)', f'Edit(//{data}/sightings*)',
            'Read(~/isolated-data/sightings*)', 'Edit(~/isolated-data/sightings*)']


def test_should_add_deny_rules_for_the_detection_log_files(home):
    assert cli._entries('claude')[2][12:] == _log_rules()


def test_should_install_the_log_rules_and_doctor_should_fail_without_them(home, capsys):
    assert cli.install('claude', 'user', True, home=home) == 0
    settings = json.loads(_settings(home).read_text())
    assert set(_log_rules()) <= set(settings['permissions']['deny'])
    _, checks = cli.doctor_checks('claude', 'user', home)
    assert next(c for c in checks if c['check'] == 'Claude deny rules')['status'] == 'PASS'
    settings['permissions']['deny'] = [r for r in settings['permissions']['deny'] if 'sightings' not in r]
    _settings(home).write_text(json.dumps(settings))
    _, checks = cli.doctor_checks('claude', 'user', home)
    rules = next(c for c in checks if c['check'] == 'Claude deny rules')
    assert rules['status'] == 'FAIL' and '(<data folder>/sightings*)' in rules['detail']
    assert str(home) not in rules['detail'] and home.as_posix() not in rules['detail']


def test_should_omit_home_form_when_policy_folder_is_outside_home(home, tmp_path, monkeypatch):
    monkeypatch.setenv('SIFTFETCH_HOME', str(tmp_path / 'elsewhere/policy'))
    deny = cli._entries('claude', home=tmp_path / 'user-home')[2]
    assert not any(rule.startswith(('Read(~/', 'Edit(~/')) for rule in deny)
    assert sum(rule.startswith(('Read(//', 'Edit(//')) and rule.endswith('/policy/**)') for rule in deny) == 2


def _settings(home):
    return home / '.claude/settings.json'


def test_install_made_before_anchors_verifies_upgrades_and_uninstalls(home, monkeypatch, capsys):
    real = cli._entries
    def old(client, home=None):
        hooks, server, _ = real(client, home)
        return hooks, server, _old_deny()
    monkeypatch.setattr(cli, '_entries', old)
    assert cli.install('claude', apply=True, home=home) == 0
    monkeypatch.setattr(cli, '_entries', real)
    assert cli._read_settings(_settings(home))['permissions']['deny'] == _old_deny()
    # The earlier shape lacks the detection-log rules (D-25); doctor names them, masked.
    capsys.readouterr()
    assert cli.doctor('claude', home=home) == 1
    out = capsys.readouterr().out
    assert 'FAIL Claude deny rules: missing: Read(<data folder>/sightings*), Edit(<data folder>/sightings*)' in out
    assert cli.install('claude', apply=True, home=home) == 0
    deny = cli._read_settings(_settings(home))['permissions']['deny']
    assert deny == real('claude', home)[2]
    assert cli.doctor('claude', home=home) == 0
    assert 'Claude deny anchors' not in capsys.readouterr().out
    assert receipt.drift(receipt.load(), cli._targets('claude', 'user', home)) == 0
    answers = iter(['uninstall', ''])
    assert cli.uninstall('claude', apply=True, home=home, prompt=lambda _: next(answers)) == 0
    assert 'permissions' not in cli._read_settings(_settings(home))


def test_uninstall_of_an_install_made_before_anchors(home, monkeypatch):
    real = cli._entries
    monkeypatch.setattr(cli, '_entries', lambda client, home=None: (*real(client, home)[:2], _old_deny()))
    assert cli.install('claude', apply=True, home=home) == 0
    monkeypatch.setattr(cli, '_entries', real)
    target = _settings(home)
    current = cli._read_settings(target)
    current['permissions']['deny'].append('owner-added')
    target.write_text(json.dumps(current))
    assert cli.uninstall('claude', apply=True, home=home, prompt=lambda _: 'uninstall') == 0
    assert cli._read_settings(target)['permissions']['deny'] == ['owner-added']


def test_adopt_and_replace_own_anchored_rules(home, monkeypatch):
    hooks, server, deny = cli._entries('claude')
    hooks['PreToolUse'][0]['hooks'][0]['command'] = '"C:/Legacy/python.exe" -I -m siftfetch.hook'
    hooks['PostToolUse'][0]['hooks'][0]['command'] = '"C:/Legacy/python.exe" -I -m siftfetch.hook'
    target, mcp = cli._targets('claude', 'user', home)
    target.parent.mkdir()
    target.write_text(json.dumps({'hooks': hooks, 'permissions': {'deny': [*deny, 'owner-rule']}}))
    mcp.write_text(json.dumps({'mcpServers': {'siftfetch': {'command': 'C:/Legacy/python.exe',
                                                           'args': ['-I', '-m', 'siftfetch.server']}}}))
    assert cli.install('claude', apply=True, home=home, adopt=True) == 0
    monkeypatch.setattr(cli.sys, 'executable', 'C:/Stable New/python.exe')
    assert cli.install('claude', apply=True, home=home, replace=True) == 0
    assert cli.uninstall('claude', apply=True, home=home, prompt=lambda _: 'uninstall') == 0
    assert cli._read_settings(target)['permissions']['deny'] == ['owner-rule']


# A1: shared project files name no user-specific path

def _private_names(home):
    names = set()
    for value in (sys.executable, ep.policy_dir().absolute(), home.absolute()):
        text = str(value)
        names |= {text, text.replace('\\', '/'), json.dumps(text)[1:-1]}
    return {name.lower() for name in names}


def _shared_files(repo):
    return [p for p in repo.rglob('*') if p.is_file() and p.name != 'settings.local.json'
            and '.siftfetch-backup-' not in p.name]


def test_should_write_no_user_path_to_shared_project_files(home, capsys):
    repo = home / 'repo'
    repo.mkdir()
    assert cli.setup(['claude'], 'project', 'standard', True, home=home, project=repo) == 0
    shared = _shared_files(repo)
    assert shared == [repo / '.mcp.json']
    names = _private_names(home)
    for path in shared:
        text = path.read_text(encoding='utf-8').lower()
        assert not any(name in text for name in names), path
    assert not (repo / '.claude/settings.json').exists()
    assert cli._read_settings(repo / '.mcp.json')['mcpServers']['siftfetch'] == {
        'command': '${SIFTFETCH_PYTHON}', 'args': ['-I', '-m', 'siftfetch.server']}
    local = cli._read_settings(repo / '.claude/settings.local.json')
    assert local['hooks']['PreToolUse'] and set(cli._entries('claude', home)[2]) <= set(local['permissions']['deny'])
    out = capsys.readouterr().out
    assert 'settings.local.json' in out and 'set SIFTFETCH_PYTHON to' in out


def test_should_refuse_codex_project_scope_without_writing(home, monkeypatch, capsys):
    repo = home / 'repo'
    repo.mkdir()
    with pytest.raises(ValueError, match='Codex project scope refused'):
        cli.install('codex', 'project', True, project=repo)
    with pytest.raises(ValueError, match='Codex project scope refused'):
        cli.setup(['claude', 'codex'], 'project', 'standard', True, home=home, project=repo)
    monkeypatch.chdir(repo)
    assert cli.main(['install', '--client', 'codex', '--scope', 'project', '--apply']) == 2
    err = [line for line in capsys.readouterr().err.splitlines() if line.strip()]
    assert len(err) == 1 and '--scope user' in err[0]
    assert not list(repo.rglob('*'))


def test_should_round_trip_project_install_through_uninstall(home, monkeypatch):
    repo = home / 'repo'
    (repo / '.claude').mkdir(parents=True)
    local, mcp = cli._targets('claude', 'project', home, repo)
    local.write_text(json.dumps({'permissions': {'deny': ['owner-rule']}, 'owner': 'keep'}))
    mcp.write_text(json.dumps({'mcpServers': {'other': {'command': 'x'}}}))
    before = {local: cli._read_settings(local), mcp: cli._read_settings(mcp)}
    assert cli.install('claude', 'project', True, home=home, project=repo) == 0
    monkeypatch.setenv('SIFTFETCH_PYTHON', sys.executable)
    assert cli.doctor('claude', 'project', home=home, project=repo) == 0
    assert cli.uninstall('claude', 'project', True, home=home, project=repo, prompt=lambda _: 'uninstall') == 0
    assert {path: cli._read_settings(path) for path in before} == before


def test_should_report_unset_project_interpreter_variable(home, monkeypatch, capsys):
    repo = home / 'repo'
    repo.mkdir()
    assert cli.install('claude', 'project', True, home=home, project=repo) == 0
    monkeypatch.delenv('SIFTFETCH_PYTHON', raising=False)
    capsys.readouterr()
    assert cli.doctor('claude', 'project', home=home, project=repo) == 1
    assert 'FAIL claude MCP server entry: set SIFTFETCH_PYTHON' in capsys.readouterr().out
    monkeypatch.setenv('SIFTFETCH_PYTHON', str(home / 'missing-python.exe'))
    assert cli.doctor('claude', 'project', home=home, project=repo) == 1
    assert 'missing' in capsys.readouterr().out


def test_should_flag_and_uninstall_a_shared_settings_install(home, monkeypatch, capsys):
    repo = home / 'repo'
    repo.mkdir()
    shared = repo / '.claude/settings.json'
    real = cli._claude_local_settings
    monkeypatch.setattr(cli, '_claude_local_settings', lambda base: base / '.claude/settings.json')
    assert cli.install('claude', 'project', True, home=home, project=repo) == 0
    monkeypatch.setattr(cli, '_claude_local_settings', real)
    monkeypatch.setenv('SIFTFETCH_PYTHON', sys.executable)
    assert 'siftfetch.hook' in shared.read_text()
    capsys.readouterr()
    assert cli.doctor('claude', 'project', home=home, project=repo) == 1
    out = capsys.readouterr().out
    assert 'FAIL claude project files' in out and 'PASS claude hook entry PreToolUse' in out
    assert cli.uninstall('claude', 'project', True, home=home, project=repo, prompt=lambda _: 'uninstall') == 0
    assert cli._read_settings(shared) == {}


def test_should_place_local_settings_at_the_git_root_off_windows(home, monkeypatch):
    repo = home / 'repo'
    (repo / '.git').mkdir(parents=True)
    (repo / 'sub').mkdir()
    (home / '.git').mkdir()
    real = os.name
    try:
        cli.os.name = 'posix'
        nested = cli._claude_local_settings(repo / 'sub')
        at_home = cli._claude_local_settings(home / 'other')
        cli.os.name = 'nt'
        windows = cli._claude_local_settings(repo / 'sub')
    finally:
        cli.os.name = real
    assert nested == repo.absolute() / '.claude/settings.local.json'
    assert at_home == home / 'other/.claude/settings.local.json'
    assert windows == repo / 'sub/.claude/settings.local.json'


# S7: hook command valid for the shell Claude Code runs it in

@pytest.mark.parametrize('python,short,expected', [
    ('C:/Plain/python.exe', None, 'C:/Plain/python.exe'),
    ('C:\\Users\\Ann Lee\\venv\\python.exe', 'C:/Users/ANNLEE~1/venv/python.exe', 'C:/Users/ANNLEE~1/venv/python.exe'),
    ('C:/Users/Ann Lee/venv/python.exe', None, '"C:/Users/Ann Lee/venv/python.exe"'),
    ("C:/Users/O'Neil/python.exe", None, '"C:/Users/O\'Neil/python.exe"'),
])
def test_should_write_a_shell_neutral_program_on_windows(monkeypatch, python, short, expected):
    real = os.name
    monkeypatch.setattr(cli.sys, 'executable', python)
    monkeypatch.setattr(cli, '_short_path', lambda path: short)
    try:
        cli.os.name = 'nt'
        windows = cli._hook_program()
        cli.os.name = 'posix'
        posix = cli._hook_program()
    finally:
        cli.os.name = real
    assert windows == expected
    assert posix == '"' + python.replace('\\', '/') + '"'


@pytest.mark.skipif(os.name != 'nt', reason='Windows interpreter paths')
def test_should_warn_when_the_hook_needs_git_bash(home, monkeypatch):
    monkeypatch.setattr(cli.sys, 'executable', 'C:/Has Space/python.exe')
    monkeypatch.setattr(cli, '_short_path', lambda path: None)
    notes = cli._claude_user_notes('user', home)
    assert any(note.startswith('WARNING:') and 'Git Bash' in note for note in notes)
    monkeypatch.setattr(cli.sys, 'executable', 'C:/Plain/python.exe')
    assert not any('Git Bash' in note for note in cli._claude_user_notes('user', home))


def _powershell_parse_errors(commands):
    script = ('$ErrorActionPreference = "Stop"; $in = [Console]::In.ReadToEnd() | ConvertFrom-Json; '
              '$out = foreach ($c in $in) { $e = $null; $t = $null; '
              '[void][System.Management.Automation.Language.Parser]::ParseInput($c, [ref]$t, [ref]$e); $e.Count }; '
              'ConvertTo-Json @($out) -Compress')
    encoded = base64.b64encode(script.encode('utf-16-le')).decode()
    result = subprocess.run(['powershell', '-NoProfile', '-NonInteractive', '-EncodedCommand', encoded],
                            input=json.dumps(commands), capture_output=True, text=True, timeout=60)
    return json.loads(result.stdout)


@pytest.mark.skipif(os.name != 'nt', reason='needs Windows PowerShell')
def test_should_write_a_hook_command_that_parses_in_powershell_and_bash(home):
    command = cli._entries('claude', home)[0]['PreToolUse'][0]['hooks'][0]['command']
    quoted = '"' + sys.executable.replace('\\', '/') + '" -I -m siftfetch.hook'
    if not cli._shell_neutral(command):
        pytest.skip('this interpreter path has no shell-neutral form')
    written, old = _powershell_parse_errors([command, quoted])
    assert written == 0 and old > 0
    assert shlex.split(command) == [command.split(' ')[0], '-I', '-m', 'siftfetch.hook']


def _quoted_install(home, monkeypatch):
    """A user install written with the interpreter path quoted."""
    if not cli._shell_neutral(cli._hook_program()):
        pytest.skip('this interpreter path has no shell-neutral form')
    real = cli._hook_program
    monkeypatch.setattr(cli, '_hook_program', lambda: '"' + sys.executable.replace('\\', '/') + '"')
    assert cli.install('claude', apply=True, home=home) == 0
    monkeypatch.setattr(cli, '_hook_program', real)
    target = home / '.claude/settings.json'
    assert cli._read_settings(target)['hooks']['PreToolUse'][0]['hooks'][0]['command'].startswith('"')
    return target


@pytest.mark.skipif(os.name != 'nt', reason='Windows shell selection')
def test_doctor_should_report_a_hook_command_powershell_cannot_run(home, monkeypatch, capsys):
    _quoted_install(home, monkeypatch)
    monkeypatch.setattr(cli, '_git_bash', lambda: False)
    capsys.readouterr()
    assert cli.doctor('claude', home=home) == 1
    out = capsys.readouterr().out
    assert 'FAIL claude hook command: hook command starts with a quoted path' in out and '--replace' in out
    monkeypatch.setattr(cli, '_git_bash', lambda: True)
    assert cli.doctor('claude', home=home) == 0


@pytest.mark.skipif(os.name != 'nt', reason='Windows shell selection')
def test_should_keep_a_quoted_install_and_fix_it_with_replace(home, monkeypatch):
    target = _quoted_install(home, monkeypatch)
    quoted = target.read_bytes()
    assert cli.install('claude', apply=True, home=home) == 0
    assert target.read_bytes() == quoted
    assert cli.install('claude', apply=True, home=home, replace=True) == 0
    data = cli._read_settings(target)
    assert data['hooks'] == cli._entries('claude', home)[0]
    assert cli.uninstall('claude', apply=True, home=home, prompt=lambda _: 'uninstall') == 0
    assert 'hooks' not in cli._read_settings(target)


# Item 4: CLAUDE_CONFIG_DIR and the MCP entry

def test_should_warn_once_that_the_mcp_entry_stays_home_under_claude_config_dir(home, monkeypatch, capsys):
    monkeypatch.setenv('CLAUDE_CONFIG_DIR', str(home / 'moved'))
    assert cli.setup(['claude'], 'user', 'standard', True) == 0
    lines = [line for line in capsys.readouterr().out.splitlines() if 'CLAUDE_CONFIG_DIR is set' in line]
    assert len(lines) == 1 and lines[0].startswith('WARNING:') and 'home .claude.json' in lines[0]
    assert 'siftfetch' in cli._read_settings(home / '.claude.json')['mcpServers']
    assert not (home / 'moved/.claude.json').exists()
    assert cli.install('claude', apply=True) == 0
    assert 'WARNING: CLAUDE_CONFIG_DIR is set' in capsys.readouterr().out


# Audit leftovers: owner-managed Codex environment settings

def test_should_not_report_owner_environment_as_a_legacy_conflict(home):
    target = home / '.codex/config.toml'
    target.parent.mkdir()
    target.write_text('[mcp_servers.siftfetch]\ncommand = "python"\nargs = ["-m", "siftfetch.server"]\n\n'
                      '[shell_environment_policy]\ninherit = "core"\n')
    _, records, changes, conflicts, _ = receipt.uninstall_plan('codex', home=home)
    assert not records and not conflicts
    assert [tomllib.loads(text) for _, _, text in changes] == [{'shell_environment_policy': {'inherit': 'core'}}]


def test_should_refuse_client_edits_to_the_owner_environment():
    assert not m.client_transition({}, {'shell_environment_policy': {'ignore_default_excludes': False}})
    assert not m.client_transition({'shell_environment_policy': {'ignore_default_excludes': True}},
                                   {'shell_environment_policy': {'ignore_default_excludes': False}})
