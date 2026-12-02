"""Removal from the settings window: what the Remove screen reports, and the removal itself.

Reproduces the owner's two Remove-screen reports with synthetic files in a
temporary home: Claude Code shown as "entries found: none" beside files to
change, and Codex judged invalid by the removal plan while doctor passed it.
"""
import json
import os
from pathlib import Path
import tomllib

import pytest

from siftfetch import cli, egress_policy as ep, management, receipt
from siftfetch.settings_model import Session

# Realistic Codex config.toml shapes, each valid TOML that doctor accepts.
CODEX_SHAPES = {
    'plain': 'model = "gpt-5"\n',
    'comments': '# my codex settings\nmodel = "gpt-5"  # the model\n\n# sandbox\nsandbox_mode = "workspace-write"\n',
    'inline-table': 'model = "gpt-5"\ntui = { theme = "dark" }\n',
    'array-of-tables': 'model = "gpt-5"\n\n[[profiles_list]]\nname = "a"\n\n[[profiles_list]]\nname = "b"\n',
    'dotted-keys': 'model = "gpt-5"\nfeatures.web = false\nshell_environment_policy.inherit = "core"\n',
    'multiline-string': 'model = "gpt-5"\ninstructions = """\nBe careful.\n[not a header]\n"""\n',
    'projects-trust': ("model = \"gpt-5\"\n\n[projects.'C:\\Users\\someone\\proj']\ntrust_level = \"trusted\"\n\n"
                       "[projects.\"/home/someone/x\"]\ntrust_level = \"trusted\"\n"),
    'other-servers': ('[mcp_servers.other]\ncommand = "node"\nargs = ["server.js"]\n\n[mcp_servers.other.env]\n'
                      'TOKEN_NAME = "x"\n'),
    'crlf': 'model = "gpt-5"\r\n\r\n[tui]\r\ntheme = "dark"\r\n',
    'profiles': '[profiles.fast]\nmodel = "gpt-5-mini"\n\n[profiles.slow]\nmodel = "gpt-5"\n',
    'notify-array': 'notify = [\n  "python",\n  "notify.py",\n]\nmodel = "gpt-5"\n',
    'hooks-in-toml': ('model = "gpt-5"\n\n[[hooks.Stop]]\n[[hooks.Stop.hooks]]\ntype = "command"\n'
                      'command = "echo done"\n'),
}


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
    cli.initialize()
    return Session(home, open_editor=lambda path: None, which=lambda name: None)


def _codex_config(session, text):
    path = cli._targets('codex', 'user', session.home)[0]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode('utf-8'))
    return path


def _doctor_passes(session, client):
    _, checks = cli.doctor_checks(client, 'user', session.home)
    own = [c for c in checks if c['status'] != 'INFO' and c['check'].lower().startswith(client)]
    return own and all(c['status'] == 'PASS' for c in own)


@pytest.mark.parametrize('shape', list(CODEX_SHAPES))
def test_should_preview_codex_removal_whenever_doctor_passes_it(env, shape, capsys):
    path = _codex_config(env, CODEX_SHAPES[shape])
    assert cli.install('codex', 'user', True, home=env.home) == 0
    capsys.readouterr()
    assert _doctor_passes(env, 'codex'), shape
    preview = env.remove_preview('codex', 'user')
    assert 'error' not in preview, (shape, preview)
    assert preview['files'] >= 1 and preview['can_remove'] is True
    # The owner's own settings survive the planned removal.
    _, _, changes, _, _ = receipt.uninstall_plan('codex', 'user', home=env.home)
    final = {}
    for target, _, text in changes:
        final[target] = text
    after = tomllib.loads(final.get(path, path.read_text(encoding='utf-8')))
    before = tomllib.loads(CODEX_SHAPES[shape])
    assert 'siftfetch' not in after.get('mcp_servers', {})
    for key in before:
        assert after.get(key) == before[key], (shape, key)


@pytest.mark.parametrize('shape', list(CODEX_SHAPES))
def test_should_plan_codex_uninstall_for_every_shape_install_accepts(env, shape, capsys):
    _codex_config(env, CODEX_SHAPES[shape])
    assert cli.install('codex', 'user', True, home=env.home) == 0
    capsys.readouterr()
    receipt.uninstall_plan('codex', 'user', home=env.home)


def _append(text):
    def edit(session):
        path = cli._targets('codex', 'user', session.home)[0]
        path.write_text(path.read_text(encoding='utf-8') + text, encoding='utf-8')
    return edit


def _hooks_json(change):
    def edit(session):
        path = cli._targets('codex', 'user', session.home)[1]
        data = json.loads(path.read_text(encoding='utf-8'))
        change(data)
        path.write_text(json.dumps(data, indent=2), encoding='utf-8')
    return edit


# Edits Codex or the owner make after SiftFetch registered itself.
LATER_EDITS = {
    'server-timeout': _append('startup_timeout_sec = 30\n'),
    'server-env': _append('\n[mcp_servers.siftfetch.env]\nPYTHONUTF8 = "1"\n'),
    'features-table': _append('\n[features]\nweb_search_request = true\n'),
    'other-hook-event': _hooks_json(lambda d: d['hooks'].update(SessionStart=[{'hooks': [
        {'type': 'command', 'command': 'echo hi'}]}])),
    'other-hook-same-event': _hooks_json(lambda d: d['hooks']['PreToolUse'].append(
        {'matcher': 'Bash', 'hooks': [{'type': 'command', 'command': 'echo hi'}]})),
    'hooks-extra-key': _hooks_json(lambda d: d.update(version=1)),
    'server-inline-table': lambda s: _inline_server(s, '[mcp_servers]\nsiftfetch = {inline}\n'),
    'server-dotted-inline': lambda s: _inline_server(s, 'mcp_servers.siftfetch = {inline}\n'),
}


def _inline_server(session, template):
    """Rewrite SiftFetch's server table in inline form, as an editor or another tool may."""
    path = cli._targets('codex', 'user', session.home)[0]
    data = tomllib.loads(path.read_text(encoding='utf-8'))
    server = data['mcp_servers']['siftfetch']
    inline = '{ command = ' + json.dumps(server['command']) + ', args = ' + json.dumps(server['args']) + ' }'
    text = 'web_search = "disabled"\nmodel = "gpt-5"\n'
    if template.startswith('['):
        text += '\n' + template.replace('{inline}', inline)
    else:
        text = template.replace('{inline}', inline) + text
    path.write_text(text, encoding='utf-8')


@pytest.mark.parametrize('edit', list(LATER_EDITS))
def test_should_plan_codex_uninstall_after_later_edits_doctor_accepts(env, edit, capsys):
    _codex_config(env, 'model = "gpt-5"\n')
    assert cli.install('codex', 'user', True, home=env.home) == 0
    capsys.readouterr()
    LATER_EDITS[edit](env)
    assert _doctor_passes(env, 'codex'), edit
    receipt.uninstall_plan('codex', 'user', home=env.home)
    (ep.policy_dir() / 'install-manifest.json').unlink()
    receipt.uninstall_plan('codex', 'user', home=env.home)


@pytest.mark.parametrize('shape', list(CODEX_SHAPES))
def test_should_preview_a_legacy_codex_registration_whenever_doctor_passes_it(env, shape, capsys):
    """A registration with no install record (hand-wired or from an old version)."""
    assert cli.install('codex', 'user', True, home=env.home) == 0
    capsys.readouterr()
    (ep.policy_dir() / 'install-manifest.json').unlink()
    config = cli._targets('codex', 'user', env.home)[0]
    server = tomllib.loads(config.read_text(encoding='utf-8'))['mcp_servers']['siftfetch']
    newline = '\r\n' if '\r\n' in CODEX_SHAPES[shape] else '\n'
    text = 'web_search = "disabled"' + newline + CODEX_SHAPES[shape]
    text += newline + '[mcp_servers.siftfetch]' + newline + 'command = ' + json.dumps(server['command']) + newline
    text += 'args = ' + json.dumps(server['args']) + newline
    _codex_config(env, text)
    assert _doctor_passes(env, 'codex'), shape
    receipt.uninstall_plan('codex', 'user', home=env.home)
    preview = env.remove_preview('codex', 'user')
    assert 'error' not in preview, (shape, preview)
    assert preview['can_remove'] is True


def test_should_say_what_was_found_for_a_registration_without_an_install_record(env, capsys):
    """Claude Code: entries recognised by their command, deny rules kept; never "found: none"."""
    assert cli.install('claude', 'user', True, home=env.home) == 0
    capsys.readouterr()
    (ep.policy_dir() / 'install-manifest.json').unlink()
    preview = env.remove_preview('claude', 'user')
    assert preview['files'] == 2 and preview['can_remove'] is True
    text = ' '.join(preview['found'] + preview['kept'])
    assert 'none' not in text.lower()
    assert any('recognised' in line for line in preview['found'])
    assert any('deny rules' in line.lower() for line in preview['kept'])
    assert 'differ' not in text


def test_should_say_what_removal_does_with_an_entry_changed_after_install(env, capsys):
    assert cli.install('claude', 'user', True, home=env.home) == 0
    capsys.readouterr()
    settings = cli._targets('claude', 'user', env.home)[0]
    data = json.loads(settings.read_text(encoding='utf-8'))
    data['permissions']['deny'].remove('WebFetch')
    data['permissions']['deny'].append('WebFetch(domain:example.com)')
    settings.write_text(json.dumps(data), encoding='utf-8')
    preview = env.remove_preview('claude', 'user')
    assert preview['conflicts'] == 1
    assert any('changed after SiftFetch wrote' in line and 'leaves it as it is' in line for line in preview['kept'])
    assert any('recorded' in line for line in preview['found'])


def test_should_word_a_preview_failure_as_not_tried_never_as_nothing_written(env):
    path = _codex_config(env, 'model = [unclosed\n')
    assert path.exists()
    preview = env.remove_preview('codex', 'user')
    # A file TOML can't parse at all is the one called invalid, and it is named.
    assert preview['error']['code'] == 'file-not-toml'
    assert os.path.join('~', '.codex', 'config.toml') in preview['error']['words']
    assert 'written' not in preview['error']['words']
