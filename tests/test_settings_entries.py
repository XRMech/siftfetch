"""The settings window completes Replace, Repair, Remove and Set up itself (vision S-3).

One table of synthetic app settings files, each a shape that used to end in a
"do it yourself in your editor" refusal (or a misnamed one) for either app. For
every shape and action: after the confirmation's Yes the action completes and
every entry of another tool is equal to before; after No not one byte changes.
"""
import json
import os
from pathlib import Path
import re
import tomllib

import pytest

from siftfetch import cli, client_entries, egress_policy as ep, management, receipt, settings_model
from siftfetch.settings_model import Session

ROOT = Path(__file__).resolve().parents[1]
OLD_PY = 'C:/Old Install/Python311/python.exe'
OLD_HOOK = f'"{OLD_PY}" -I -m siftfetch.hook'
OLD_CODEX_HOOK = f'"{OLD_PY}" "-I" "-m" "siftfetch.hook" "--deny"'
OTHER_HOOK = {'type': 'command', 'command': 'node C:/sample-bin/format-check.js'}
OTHER_SERVER = {'command': 'npx', 'args': ['-y', 'other-mcp']}


class FakeConfirm:
    def __init__(self, answer):
        self.answer, self.asked = answer, []

    def available(self):
        return True

    def ask(self, text):
        self.asked.append(text)
        return self.answer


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


def policy_rules():
    folder = ep.policy_dir().absolute().as_posix()
    return [f'Read({folder}/**)', f'Edit({folder}/**)']


# --- shapes ------------------------------------------------------------------------------------
# Each builds the app's files in a temporary home; text is written as bytes, exactly.

def claude_files(home, settings, app_state=None):
    path, state = cli._targets('claude', 'user', home)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(settings.encode('utf-8') if isinstance(settings, str) else json.dumps(settings, indent=2).encode())
    if app_state is not None:
        state.write_bytes(json.dumps(app_state, indent=2).encode())


def codex_files(home, config, hooks=None):
    path, hooks_path = cli._targets('codex', 'user', home)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(config.encode('utf-8'))
    if hooks is not None:
        hooks_path.write_bytes(hooks.encode('utf-8') if isinstance(hooks, str) else json.dumps(hooks).encode())


def group(*handlers, matcher='^(WebFetch|Bash)$'):
    return {'matcher': matcher, 'hooks': list(handlers)}


def sift(command=OLD_HOOK):
    return {'type': 'command', 'command': command}


CLAUDE_SHAPES = {
    'older-hook-quoted-interpreter': lambda home: claude_files(home, {
        'hooks': {'PreToolUse': [group(sift())]}}, {'mcpServers': {'siftfetch': {
            'command': OLD_PY, 'args': ['-I', '-m', 'siftfetch.server']}}}),
    'older-hook-other-flags-and-matcher': lambda home: claude_files(home, {
        'hooks': {'PreToolUse': [group(sift('C:/Python39/python.exe -X utf8 -m siftfetch.hook --deny'),
                                       matcher='.*')]}}),
    'launcher-hook': lambda home: claude_files(home, {
        'hooks': {'PreToolUse': [group(sift('C:/venv/Scripts/siftfetch-hook.exe'))]}}),
    'shared-matcher-group': lambda home: claude_files(home, {
        'hooks': {'PreToolUse': [group(OTHER_HOOK, sift())], 'Stop': [group(OTHER_HOOK, matcher='')]}},
        {'mcpServers': {'other': OTHER_SERVER}}),
    'duplicated-entries': lambda home: claude_files(home, {
        'hooks': {'PreToolUse': [group(sift()), group(sift(f'"{OLD_PY}" -I -m siftfetch.hook'))],
                  'PostToolUse': [group(sift(), matcher='mcp__claude-in-chrome__read_page')]}}),
    'older-deny-forms': lambda home: claude_files(home, {
        'hooks': {'PreToolUse': [group(sift())]},
        'permissions': {'deny': [r.replace('/**)', '/*)') for r in policy_rules()] + ['Bash(rm:*)', 'WebFetch'],
                        'allow': ['Read(./docs/**)']}}),
    'non-string-deny-item': lambda home: claude_files(home, {
        'hooks': {'PreToolUse': [group(sift())]}, 'permissions': {'deny': ['Bash(rm:*)', {'tool': 'x'}]}}),
    'mcp-entry-extra-keys': lambda home: claude_files(home, {'hooks': {}}, {'mcpServers': {
        'siftfetch': {'command': OLD_PY, 'args': ['-m', 'siftfetch.server'], 'env': {'SIFTFETCH_X': '1'},
                      'cwd': 'C:/work'}, 'other': OTHER_SERVER}, 'projects': {'C:/work': {'allowedTools': []}}}),
    'mcp-entry-type-stdio-and-empty-env': lambda home: claude_files(home, {
        'hooks': {'PreToolUse': [group(sift())]}}, {'mcpServers': {'siftfetch': {
            'type': 'stdio', 'command': OLD_PY, 'args': ['-I', '-m', 'siftfetch.server'], 'env': {}}}}),
    'no-record-other-settings': lambda home: claude_files(home, {
        'model': 'opus', 'env': {'A': 'b'}, 'hooks': {'PreToolUse': [group(sift())]},
        'statusLine': {'type': 'command', 'command': 'echo hi'}}),
    'crlf-and-bom-json': lambda home: claude_files(home, '\ufeff' + json.dumps({
        'hooks': {'PreToolUse': [group(sift())]}}, indent=2).replace('\n', '\r\n')),
}

SERVER_TABLE = f'[mcp_servers.siftfetch]\ncommand = "{OLD_PY}"\nargs = ["-I", "-m", "siftfetch.server"]\n'
CODEX_HOOKS = {'hooks': {'PreToolUse': [group(sift(OLD_CODEX_HOOK), matcher='^(Bash|apply_patch|mcp__.*)$')]}}
CODEX_SHAPES = {
    'inline-table-server': lambda home: codex_files(home, (
        'model = "gpt-5"  # my model\nweb_search = "disabled"\n\n[mcp_servers]\nsiftfetch = { command = "'
        + OLD_PY + '", args = ["-I", "-m", "siftfetch.server"] }\nother = { command = "npx" }\n'), CODEX_HOOKS),
    'dotted-key-server': lambda home: codex_files(home, (
        'mcp_servers.siftfetch.command = "' + OLD_PY + '"\nmcp_servers.siftfetch.args = ["-m", "siftfetch.server"]\n'
        'model = "gpt-5"\n'), CODEX_HOOKS),
    'web-search-other-value': lambda home: codex_files(home, 'web_search = "live"\n' + SERVER_TABLE, CODEX_HOOKS),
    'web-search-unknown-value': lambda home: codex_files(home, 'web_search = "sometimes"\n' + SERVER_TABLE,
                                                         CODEX_HOOKS),
    'hooks-array-of-tables-in-toml': lambda home: codex_files(home, (
        'web_search = "disabled"\n' + SERVER_TABLE + '\n# guards\n[[hooks.PreToolUse]]\nmatcher = ".*"\n'
        '[[hooks.PreToolUse.hooks]]\ntype = "command"\ncommand = "node C:/sample-bin/other.js"\n'
        '[[hooks.PreToolUse.hooks]]\ntype = "command"\ncommand = ' + json.dumps(OLD_CODEX_HOOK) + '\n')),
    'hooks-inline-in-toml': lambda home: codex_files(home, (
        'web_search = "disabled"\n' + SERVER_TABLE + '\n[hooks]\nPreToolUse = [{ matcher = ".*", hooks = '
        '[{ type = "command", command = ' + json.dumps(OLD_CODEX_HOOK) + ' }] }]\n')),
    'comments-on-changed-lines': lambda home: codex_files(home, (
        'web_search = "live"  # I want live search\n[mcp_servers.siftfetch]  # SiftFetch\ncommand = "' + OLD_PY
        + '"  # old python\nargs = ["-I", "-m", "siftfetch.server"]\n'), CODEX_HOOKS),
    'hooks-in-both-files': lambda home: codex_files(home, (
        'web_search = "disabled"\n' + SERVER_TABLE + '\n[[hooks.PreToolUse]]\nmatcher = ".*"\n'
        '[[hooks.PreToolUse.hooks]]\ntype = "command"\ncommand = ' + json.dumps(OLD_CODEX_HOOK) + '\n'),
        CODEX_HOOKS),
    'hooks-json-other-tools-and-keys': lambda home: codex_files(home, 'web_search = "disabled"\n' + SERVER_TABLE, {
        'version': 1, 'hooks': {'PreToolUse': [group(OTHER_HOOK, sift(OLD_CODEX_HOOK))], 'Notify': {'x': 1}}}),
    'hooks-json-empty-file': lambda home: codex_files(home, 'web_search = "disabled"\n' + SERVER_TABLE, ''),
    'launcher-server-and-env-table': lambda home: codex_files(home, (
        'web_search = "disabled"\n[mcp_servers.siftfetch]\ncommand = "C:/venv/Scripts/siftfetch-server.exe"\n'
        '[mcp_servers.siftfetch.env]\nSIFTFETCH_X = "1"\n'), CODEX_HOOKS),
    'bom-and-crlf-toml': lambda home: codex_files(home, '\ufeff' + (
        'model = "gpt-5"\r\nweb_search = "disabled"\r\n' + SERVER_TABLE.replace('\n', '\r\n')), CODEX_HOOKS),
    # Real layouts the in-place editor refuses (found by searching, not forced): two
    # SiftFetch hook groups as arrays of tables, and a group whose hook list is one
    # inline line followed by another tool's group. Both take the confirmed rewrite.
    'duplicated-sift-groups-as-arrays-of-tables': lambda home: codex_files(home, (
        'web_search = "disabled"  # keep\n' + SERVER_TABLE + ('\n[[hooks.PreToolUse]]\nmatcher = ".*"\n'
        '[[hooks.PreToolUse.hooks]]\ntype = "command"\ncommand = ' + json.dumps(OLD_CODEX_HOOK) + '\n') * 2)),
    'inline-hook-list-then-other-group': lambda home: codex_files(home, (
        'web_search = "disabled"\n' + SERVER_TABLE + '\n[[hooks.PreToolUse]]\nmatcher = ".*"\nhooks = [{ type = '
        '"command", command = ' + json.dumps(OLD_CODEX_HOOK) + ' }]\n\n[[hooks.PreToolUse]]\nmatcher = "x"\n'
        '[[hooks.PreToolUse.hooks]]\ntype = "command"\ncommand = "node C:/sample-bin/other.js"\n')),
    'project-trust-tables': lambda home: codex_files(home, (
        'web_search = "disabled"\n\n[projects.\'C:\\Users\\someone\\proj\']\ntrust_level = "trusted"\n\n'
        + SERVER_TABLE), CODEX_HOOKS),
}

CASES = [('claude', name) for name in CLAUDE_SHAPES] + [('codex', name) for name in CODEX_SHAPES]


def build(home, client, name):
    (CLAUDE_SHAPES if client == 'claude' else CODEX_SHAPES)[name](home)


def snapshot(home, client):
    return {p: (p.read_bytes() if p.exists() else None) for p in cli._owned_targets(client, 'user', home)}


def parsed(path):
    raw = path.read_bytes().decode('utf-8-sig') if path.exists() else ''
    if not raw.strip():
        return {}
    return tomllib.loads(raw) if path.suffix == '.toml' else json.loads(raw)


def foreign_of(home, client, files):
    return {str(p): client_entries.foreign(client, parsed(p) if data is None else data, home)
            for p, data in files.items()}


def plan_until_ready(model, kind, client):
    """Plan the action; when the review offers the whole-file rewrite, choose it."""
    plan = model.plan({kind: {'client': client, 'scope': 'user'}})
    if plan['plan_id'] is None and plan['refused'] and plan['refused'][0].get('rewrite'):
        offer = plan['refused'][0]
        assert 'Rewrite this file' in offer['what_to_do'] and offer['code'] == 'client-layout'
        plan = model.plan(offer['rewrite'])
        assert 'comments and layout' in ' '.join(i['words'] for i in plan['items'])
    return plan


@pytest.mark.parametrize('client,name', CASES)
@pytest.mark.parametrize('kind', ['remove', 'replace'])
def test_should_complete_the_action_after_yes_and_keep_every_other_entry(home, client, name, kind):
    build(home, client, name)
    before = snapshot(home, client)
    others = foreign_of(home, client, {p: None for p in before})
    confirm = FakeConfirm('yes')
    model = Session(home, open_editor=lambda p: None, which=lambda n: None, confirm=confirm)
    plan = plan_until_ready(model, kind, client)
    assert plan['plan_id'], plan
    assert plan['confirmation']['required'] and plan['refused'] == []
    reply = model.apply(plan['plan_id'])
    assert reply['changed'] and all(r['ok'] for r in reply['results']), reply
    assert len(confirm.asked) == 1
    after = {p: parsed(p) for p in before}
    assert foreign_of(home, client, {p: after[p] for p in before}) == others
    remaining = [client_entries.strip(client, doc, home)[1] for doc in after.values()]
    if kind == 'remove':
        assert all(c['hooks'] == 0 and c['servers'] == 0 and c['rules'] == 0 for c in remaining), remaining
    else:
        status, checks = cli.doctor_checks(client, home=home)
        names = {c['check']: c['status'] for c in checks}
        assert names[f'{client} MCP server entry'] == 'PASS'
        assert names[f'{client} hook entry PreToolUse'] == 'PASS'
        assert sum(c['hooks'] for c in remaining) == (2 if client == 'claude' else 1)
        assert receipt.load()['transactions'][-1]['state'] == 'complete'
        # The install record now owns what this replace wrote: Remove takes it all out again.
        model2 = Session(home, open_editor=lambda p: None, which=lambda n: None, confirm=FakeConfirm('yes'))
        again = plan_until_ready(model2, 'remove', client)
        assert model2.apply(again['plan_id'])['changed']
        assert foreign_of(home, client, {p: parsed(p) for p in before}) == others


@pytest.mark.parametrize('client,name', CASES)
@pytest.mark.parametrize('kind', ['remove', 'replace'])
def test_should_change_no_byte_after_no(home, client, name, kind):
    build(home, client, name)
    before = snapshot(home, client)
    model = Session(home, open_editor=lambda p: None, which=lambda n: None, confirm=FakeConfirm('no'))
    plan = plan_until_ready(model, kind, client)
    reply = model.apply(plan['plan_id'])
    assert reply['changed'] is False and reply['results'][0]['code'] == 'confirmation-declined'
    assert snapshot(home, client) == before
    assert not list(home.rglob('*.siftfetch-backup-*'))


@pytest.mark.parametrize('client,name', CASES)
def test_set_up_should_lead_to_replace_never_to_an_editor(home, client, name):
    build(home, client, name)
    model = Session(home, open_editor=lambda p: None, which=lambda n: None, confirm=FakeConfirm('yes'))
    plan = model.plan({'register': {'clients': [client], 'scope': 'user'}})
    if plan['plan_id']:
        return  # set-up merges it as it is
    refused = plan['refused'][0]
    assert refused['code'] == 'entry-differs' and refused['replace'] == {'client': client, 'scope': 'user'}, refused
    assert "Replace SiftFetch's entry" in refused['what_to_do']


@pytest.mark.parametrize('name', ['duplicated-sift-groups-as-arrays-of-tables', 'inline-hook-list-then-other-group'])
@pytest.mark.parametrize('kind', ['remove', 'replace'])
def test_real_layouts_the_in_place_editor_refuses_are_offered_the_rewrite(home, name, kind):
    CODEX_SHAPES[name](home)
    config = cli._targets('codex', 'user', home)[0]
    before = config.read_bytes()
    confirm = FakeConfirm('yes')
    model = Session(home, open_editor=lambda p: None, which=lambda n: None, confirm=confirm)
    first = model.plan({kind: {'client': 'codex', 'scope': 'user'}})
    assert first['plan_id'] is None and first['refused'][0]['code'] == 'client-layout', first
    assert config.read_bytes() == before
    plan = model.plan(first['refused'][0]['rewrite'])
    assert model.apply(plan['plan_id'])['changed'] and 'comments and layout not' in confirm.asked[0]
    groups = tomllib.loads(config.read_text()).get('hooks', {}).get('PreToolUse', [])
    assert all(not client_entries.runs_hook(h) for g in groups for h in g.get('hooks', []))
    if name == 'inline-hook-list-then-other-group':
        assert groups == [group(OTHER_HOOK | {'command': 'node C:/sample-bin/other.js'}, matcher='x')]


def test_should_rewrite_only_when_chosen_and_say_so_in_the_dialog(home, monkeypatch):
    # Every shape above edits in place; a layout the in-place editor refuses is forced here.
    CODEX_SHAPES['comments-on-changed-lines'](home)
    def refuse(text, intended):
        raise ValueError(management.HANDOFF)
    monkeypatch.setattr(management, 'edit_toml', refuse)
    confirm = FakeConfirm('yes')
    model = Session(home, open_editor=lambda p: None, which=lambda n: None, confirm=confirm)
    first = model.plan({'remove': {'client': 'codex', 'scope': 'user'}})
    assert first['plan_id'] is None and first['refused'][0]['code'] == 'client-layout'
    assert os.path.join('~', '.codex', 'config.toml') in first['refused'][0]['words']
    plan = model.plan(first['refused'][0]['rewrite'])
    assert model.apply(plan['plan_id'])['changed']
    assert 'Rewrite ' in confirm.asked[0] and 'comments and layout not' in confirm.asked[0]
    assert list(home.glob('.codex/config.toml.siftfetch-backup-*'))


def test_should_put_the_file_back_when_the_read_back_differs(home, monkeypatch):
    CLAUDE_SHAPES['shared-matcher-group'](home)
    before = snapshot(home, 'claude')
    original = client_entries._parse_text
    monkeypatch.setattr(client_entries, '_parse_text', lambda path, text: {**original(path, text), 'tampered': 1})
    model = Session(home, open_editor=lambda p: None, which=lambda n: None, confirm=FakeConfirm('yes'))
    plan = model.plan({'remove': {'client': 'claude', 'scope': 'user'}})
    reply = model.apply(plan['plan_id'])
    refused = [r for r in reply['results'] if not r['ok']][0]
    assert refused['code'] == 'verify-failed' and 'put the file back' in refused['words']
    assert refused['cause'].startswith('verify-failed: ~')
    assert snapshot(home, 'claude') == before


@pytest.mark.parametrize('setup,code,where', [
    (lambda home: codex_files(home, 'model = [unclosed\n'), 'file-not-toml', ('.codex', 'config.toml')),
    (lambda home: claude_files(home, '{"hooks": '), 'file-not-json', ('.claude', 'settings.json')),
    (lambda home: claude_files(home, '[1, 2]'), 'file-shape', ('.claude', 'settings.json')),
])
def test_remaining_refusals_name_the_file_and_the_cause(home, setup, code, where):
    setup(home)
    client = 'codex' if where[0] == '.codex' else 'claude'
    model = Session(home, open_editor=lambda p: None, which=lambda n: None, confirm=FakeConfirm('yes'))
    for kind in ('remove', 'replace'):
        refused = model.plan({kind: {'client': client, 'scope': 'user'}})['refused'][0]
        assert refused['code'] == code and os.path.join('~', *where) in refused['words'], refused
        assert refused['cause'].startswith(code + ': ~')
        assert "isn't valid" not in refused['words'] or code != 'file-shape'


def test_should_offer_the_backup_for_a_file_that_no_longer_parses(home):
    CLAUDE_SHAPES['older-hook-quoted-interpreter'](home)
    model = Session(home, open_editor=lambda p: None, which=lambda n: None, confirm=FakeConfirm('yes'))
    plan = model.plan({'replace': {'client': 'claude', 'scope': 'user'}})
    assert model.apply(plan['plan_id'])['changed']
    settings = cli._targets('claude', 'user', home)[0]
    good = settings.read_bytes()
    settings.write_text('{"broken": ')
    refused = model.plan({'remove': {'client': 'claude', 'scope': 'user'}})['refused'][0]
    assert refused['code'] == 'file-not-json' and refused['restore']['file'] == 0
    restore = model.plan({'restore': {k: refused['restore'][k] for k in ('client', 'scope', 'file')}})
    assert model.apply(restore['plan_id'])['changed']
    assert settings.read_bytes() != b'{"broken": ' and json.loads(settings.read_bytes())
    assert json.loads(settings.read_bytes()) != json.loads(good)  # the copy saved before the replace


@pytest.mark.parametrize('manifest', [
    '{"version": 1, "transactions": [{"state": "complete"}]}',
    json.dumps({'version': 1, 'transactions': [{'state': 'pending', 'client': 'codex', 'scope': 'user', 'files': []}]}),
])
def test_should_remove_by_recognition_when_the_install_record_is_unreadable_or_interrupted(home, manifest):
    CODEX_SHAPES['hooks-json-other-tools-and-keys'](home)
    (ep.policy_dir() / 'install-manifest.json').write_text(manifest)
    model = Session(home, open_editor=lambda p: None, which=lambda n: None, confirm=FakeConfirm('yes'))
    preview = model.remove_preview('codex', 'user')
    assert 'error' not in preview and preview['can_remove'], preview
    plan = model.plan({'remove': {'client': 'codex', 'scope': 'user'}})
    assert model.apply(plan['plan_id'])['changed']


def test_a_hooks_section_with_another_kind_of_value_no_longer_blocks_removal(home):
    # The owner's Codex report: doctor passed, Remove said the file "isn't valid". The
    # old plan raised 'malformed legacy hooks' for a non-list value under hooks.
    CODEX_SHAPES['hooks-json-other-tools-and-keys'](home)
    _, _, changes, _, _ = receipt.uninstall_plan('codex', 'user', home=home)
    assert changes  # the command line's uninstall now plans it too
    preview = Session(home, open_editor=lambda p: None, which=lambda n: None,
                      confirm=FakeConfirm('yes')).remove_preview('codex', 'user')
    assert preview['can_remove'] and 'error' not in preview


@pytest.mark.parametrize('command', ['C:/venv/Scripts/siftfetch-hook.exe', 'C:/venv/Scripts/siftfetch-hook --deny'])
def test_command_line_uninstall_recognises_the_launcher_hook(home, command):
    claude_files(home, {'hooks': {'PreToolUse': [group(OTHER_HOOK, sift(command))]}})
    _, _, changes, _, _ = receipt.uninstall_plan('claude', 'user', home=home)
    assert len(changes) == 1
    assert json.loads(changes[0][2])['hooks']['PreToolUse'] == [group(OTHER_HOOK)]


def test_command_line_replace_keeps_server_extra_keys_and_launcher_hooks(home, capsys):
    claude_files(home, {'hooks': {'PreToolUse': [group(sift('C:/venv/Scripts/siftfetch-hook.exe'))]}},
                 {'mcpServers': {'siftfetch': {'command': 'C:/venv/Scripts/siftfetch-server.exe', 'env': {'A': '1'}}}})
    try:
        cli.install('claude', 'user', home=home, replace=True, _plan_only=True)
    except ValueError as exc:
        # The command line keeps refusing what it can't prove is a tightening.
        assert str(exc) == management.HANDOFF
    else:
        assert cli.install('claude', 'user', True, home=home, replace=True) == 0
        server = json.loads(cli._targets('claude', 'user', home)[1].read_text())['mcpServers']['siftfetch']
        assert server['env'] == {'A': '1'}


def test_a_read_only_file_is_named(home):
    CLAUDE_SHAPES['older-hook-quoted-interpreter'](home)
    settings = cli._targets('claude', 'user', home)[0]
    os.chmod(settings, 0o444)
    try:
        model = Session(home, open_editor=lambda p: None, which=lambda n: None, confirm=FakeConfirm('yes'))
        refused = model.plan({'remove': {'client': 'claude', 'scope': 'user'}})['refused'][0]
        assert refused['code'] == 'file-read-only' and os.path.join('~', '.claude', 'settings.json') in refused['words']
    finally:
        os.chmod(settings, 0o644)


# --- no refusal sends the owner to an editor or a terminal ---------------------------------------
# Allowed, and why: 'confirmation-unavailable' and 'confirmation-failed' name the
# owner's own step because no native confirmation can be shown, so the window must
# not write; the launchers notice names the package reinstall, the one step that
# runs before SiftFetch exists to do it (D-23); ownerIntro and ownerCommand title
# the owner-step dialog, shown only for those two confirmation codes and for the
# protected values, identity, allowances and grants the window doesn't edit (an
# open owner decision).
_FORBIDDEN = re.compile(r'yourself in your editor|in a terminal|in your own editor', re.IGNORECASE)
_ALLOWED_CODES = {'confirmation-unavailable', 'confirmation-failed'}
_ALLOWED_PAGE_TEXT = ('launchersNote', 'ownerIntro', 'ownerCommand')


def test_no_refusal_text_sends_the_owner_to_an_editor_or_a_terminal():
    texts = [(code, ' '.join(words)) for code, words in settings_model.ERRORS.items() if code not in _ALLOWED_CODES]
    texts += [(code, words) for code, words in settings_model._ENTRY_WORDS.items()]
    assert [code for code, text in texts if _FORBIDDEN.search(text)] == []
    page = (ROOT / 'src' / 'siftfetch' / 'settings_page' / 'app.js').read_text(encoding='utf-8')
    hits = [line.strip() for line in page.splitlines()
            if _FORBIDDEN.search(line) and not line.strip().startswith(_ALLOWED_PAGE_TEXT)]
    assert hits == []
