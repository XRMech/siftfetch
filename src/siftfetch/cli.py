"""Owner setup commands. No network, models, credential discovery or CLI spawning."""
from __future__ import annotations

import argparse
import contextlib
import copy
from datetime import date, datetime, time
import importlib
from importlib import metadata
from importlib import resources
import io
import json
import os
import re
import shlex
import shutil
from pathlib import Path
import sys
import tomllib
import uuid

from siftfetch import egress_policy as policy, saving
from siftfetch import management, receipt


def _safe_path(path):
    for part in (path, *path.absolute().parents):
        if saving.is_link(part):
            raise ValueError('refusing a link or junction; choose a regular local path')


def initialize():
    """Copy packaged examples, exclusively; never read an existing policy file."""
    base = policy.policy_dir()
    _safe_path(base)
    base.mkdir(parents=True, exist_ok=True)
    for stem in ('identifiers', 'exceptions', 'config'):
        if any((base / (stem + ext)).exists() for ext in ('.json', '.toml')):
            print(f'SKIP {stem}: already present; unchanged')
            continue
        text = resources.files('siftfetch').joinpath('templates', stem + '.json').read_text(encoding='utf-8')
        if saving._write_new(base / (stem + '.json'), text):
            print(f'CREATED {stem}.json: example only; owner must configure it')
    print('Owner: edit identifiers in your own editor; never paste protected values into chat.')
    return 0


def _client_dir(client, home=None):
    """User-scope config folder. An explicit home wins over the client's own variable."""
    if home is None:
        variable = 'CLAUDE_CONFIG_DIR' if client == 'claude' else 'CODEX_HOME'
        value = os.environ.get('CLAUDE_CONFIG_DIR') if client == 'claude' else os.environ.get('CODEX_HOME')
        if value:
            if not Path(value).is_absolute():
                raise ValueError(variable + ' must be an absolute path')
            return Path(value)
    return (Path(home) if home is not None else Path.home()) / ('.' + client)


# Project files are shared and often committed, so they never name this
# user's interpreter or policy folder. Claude Code expands ${VAR} in .mcp.json
# command fields; hooks and deny rules go to the personal settings.local.json.
_PROJECT_PYTHON = '${SIFTFETCH_PYTHON}'
_CODEX_PROJECT = ('Codex project scope refused: its hook and server need this user\'s interpreter path and '
                  'Codex has no uncommitted project layer; use --scope user')


def _project_base(project=None):
    return Path(project) if project is not None else Path.cwd()


def _claude_local_settings(base):
    """Claude Code reads settings.local.json at the git root, except on
    Windows, outside git, or when that root is the home folder."""
    if os.name != 'nt':
        for folder in (base.absolute(), *base.absolute().parents):
            if (folder / '.git').exists():
                if folder != Path.home().absolute():
                    return folder / '.claude/settings.local.json'
                break
    return base / '.claude/settings.local.json'


def _targets(client, scope, home=None, project=None):
    if scope == 'project':
        base = _project_base(project)
        if client == 'claude':
            return _claude_local_settings(base), base / '.mcp.json'
        return base / '.codex/config.toml', base / '.codex/hooks.json'
    folder = _client_dir(client, home)
    if client == 'claude':
        # CLAUDE_CONFIG_DIR is documented to move ~/.claude; where it puts
        # .claude.json is not, so the MCP entry stays in the home file.
        return folder / 'settings.json', (Path(home) if home is not None else Path.home()) / '.claude.json'
    return folder / 'config.toml', folder / 'hooks.json'


def _owned_targets(client, scope, home=None, project=None):
    """Install targets plus the shared Claude project settings file: receipts
    may own entries there, and uninstall and doctor still read it."""
    paths = _targets(client, scope, home, project)
    if client == 'claude' and scope == 'project':
        shared = _project_base(project) / '.claude/settings.json'
        if shared not in paths:
            paths = (*paths, shared)
    return paths


def _claude_user_notes(scope, home=None, *, applied=False):
    notes = []
    if scope == 'user':
        if not applied:
            notes.append('Close Claude Code before --apply: it rewrites ~/.claude.json while running.')
        # The client docs do not say where .claude.json goes under this
        # variable, so the entry stays in the documented home file.
        if home is None and os.environ.get('CLAUDE_CONFIG_DIR'):
            notes.append('WARNING: CLAUDE_CONFIG_DIR is set: settings.json goes there; the MCP server entry stays in '
                         'the home .claude.json. After restart, confirm the server with /mcp.')
    else:
        notes.append('Project scope: hooks and deny rules go to the personal .claude/settings.local.json; do not '
                     'commit it.')
        notes.append('Project .mcp.json runs ' + _PROJECT_PYTHON + ': set SIFTFETCH_PYTHON to '
                     + sys.executable.replace('\\', '/') + ' where Claude Code starts.')
    if os.name == 'nt' and not _shell_neutral(_hook_program()):
        notes.append('WARNING: this interpreter path has spaces or quotes, so the hook runs only where Git Bash is '
                     'installed; install SiftFetch at a plain path to run it under PowerShell.')
    return notes


# A bare path of these characters means the same program to Git Bash,
# PowerShell and cmd. Claude Code runs shell-form hooks in PowerShell on
# Windows without Git Bash, where a quoted path followed by arguments is a
# parse error, and onFailure=block then blocks every matched tool call.
_SHELL_NEUTRAL = re.compile(r'[A-Za-z]:/[A-Za-z0-9_./~-]+')


def _short_path(path):
    """The Windows 8.3 form of an existing path, or None."""
    try:
        import ctypes
        buffer = ctypes.create_unicode_buffer(32768)
        if ctypes.windll.kernel32.GetShortPathNameW(str(Path(path)), buffer, len(buffer)):
            return buffer.value.replace('\\', '/')
    except (AttributeError, OSError, ValueError):
        pass
    return None


def _hook_program():
    path = sys.executable.replace('\\', '/')
    if os.name == 'nt':
        if _SHELL_NEUTRAL.fullmatch(path):
            return path
        short = _short_path(path)
        if short and _SHELL_NEUTRAL.fullmatch(short):
            return short
    return '"' + path + '"'


def _shell_neutral(command):
    """True when a hook command string parses the same in Bash and PowerShell."""
    return bool(_SHELL_NEUTRAL.fullmatch(command.split(' ', 1)[0]))


def _entries(client, home=None):
    # -I keeps the working folder off sys.path: a repo holding its own
    # siftfetch package must not be able to replace the guard or server.
    command = _hook_program() + ' -I -m siftfetch.hook'
    if client == 'codex':
        command = '"' + sys.executable.replace('\\', '/') + '" "-I" "-m" "siftfetch.hook" "--deny"'
    hook = {'type': 'command', 'command': command}
    if client == 'claude':
        hook['onFailure'] = 'block'
    matcher = '^(WebFetch|WebSearch|Bash|PowerShell|Edit|Write|MultiEdit|NotebookEdit|apply_patch|mcp__.*)$'
    hooks = {'PreToolUse': [{'matcher': matcher, 'hooks': [hook]}]}
    if client == 'claude':
        hooks['PostToolUse'] = [{'matcher': '^(WebFetch|mcp__claude-in-chrome__(get_page_text|read_page|find|javascript_tool))$',
                                 'hooks': [dict(hook)]}]
    server = {'command': sys.executable.replace('\\', '/'), 'args': ['-I', '-m', 'siftfetch.server']}
    folder = policy.policy_dir().as_posix()
    deny = [f'Read({folder}/**)', f'Edit({folder}/**)', 'Read(**/.env)', 'Read(**/.env.*)',
            'Read(//**/.env)', 'Read(//**/.env.*)', 'WebFetch', 'WebSearch']
    # Claude Code reads //path as absolute and ~/path as home-relative; an
    # unanchored path may be read relative to the project. The original rules
    # stay so existing installs keep their owned entries; anchored forms append.
    absolute = policy.policy_dir().absolute()
    deny += [f'Read(//{absolute.as_posix().lstrip("/")}/**)', f'Edit(//{absolute.as_posix().lstrip("/")}/**)']
    user_home = (Path(home) if home is not None else Path.home()).absolute()
    if absolute != user_home and absolute.is_relative_to(user_home):
        relative = absolute.relative_to(user_home).as_posix()
        deny += [f'Read(~/{relative}/**)', f'Edit(~/{relative}/**)']
    # The detection log (D-25): captured attack text, not for agents. Every
    # rotation name starts with "sightings"; the data folder's other files
    # (saved pages, downloads, case records) stay readable.
    data = saving.data_dir().absolute()
    deny += [f'Read(//{data.as_posix().lstrip("/")}/sightings*)', f'Edit(//{data.as_posix().lstrip("/")}/sightings*)']
    if data != user_home and data.is_relative_to(user_home):
        relative = data.relative_to(user_home).as_posix()
        deny += [f'Read(~/{relative}/sightings*)', f'Edit(~/{relative}/sightings*)']
    return hooks, server, deny


def _read_settings(path, *, raw=None):
    _safe_path(path)
    if not path.exists():
        return {}
    try:
        # A byte-order mark is accepted, as the apps accept it.
        text = (path.read_bytes() if raw is None else raw).decode('utf-8-sig')
        value = tomllib.loads(text) if path.suffix == '.toml' else json.loads(text)
        if not isinstance(value, dict):
            raise ValueError
        return value
    except (ValueError, OSError):
        raise ValueError('client config is unreadable or malformed; repair it before installation') from None


def _merge_hooks(data, wanted, replace=False):
    hooks = data.setdefault('hooks', {})
    if not isinstance(hooks, dict):
        raise ValueError('hooks must be a table/object; repair client config')
    for event, entries in wanted.items():
        existing = hooks.setdefault(event, [])
        if not isinstance(existing, list):
            raise ValueError('hook event must be an array; repair client config')
        if replace and entries:
            for old in existing:
                if not isinstance(old, dict):
                    continue
                for handler in old.get('hooks', []):
                    if not isinstance(handler, dict) or handler.get('type') != 'command':
                        continue
                    from siftfetch import client_entries
                    if not client_entries.runs_hook(handler):
                        continue
                    tokens = _command_tokens(handler.get('command', ''))
                    spelled = shlex.split(entries[0]['hooks'][0]['command'], posix=False)
                    standard = [t.strip('"\'') for t in spelled]
                    if not _module_interpreter(tokens, 'siftfetch.hook') or tokens[1:] == standard[1:]:
                        # The siftfetch-hook launcher form, or the same options: the
                        # installer's command replaces it.
                        handler['command'] = entries[0]['hooks'][0]['command']
                    elif tokens[0] != standard[0] or handler['command'].split(' ', 1)[0] != spelled[0]:
                        # Keep isolation and deny flags from the old invocation;
                        # the program keeps the installer's spelling.
                        handler['command'] = ' '.join([spelled[0], *('"' + t.replace('"', '\\"') + '"' for t in tokens[1:])])
        for entry in entries:
            equivalent = False
            for old in existing:
                if isinstance(old, dict) and any(
                    isinstance(handler, dict) and 'siftfetch.hook' in str(handler.get('command', ''))
                    for handler in old.get('hooks', [])
                ) and old != entry and not replace and not (
                    set(old) <= {'matcher', 'hooks'} and old.get('hooks') == entry['hooks']):
                    # The same invocation spelled with other quoting stays as
                    # it is; doctor reports it when the client shell cannot run it.
                    if _same_invocation(old, entry):
                        equivalent = True
                        continue
                    raise ValueError('existing siftfetch hook differs; owner must reconcile it manually')
            if entry not in existing and not equivalent:
                existing.append(copy.deepcopy(entry))


def _command_tokens(command):
    return [t.strip('"\'') for t in shlex.split(command, posix=False)]


def _same_invocation(old, entry):
    """Equal groups whose handler commands differ only in quoting."""
    if set(old) != set(entry) or old.get('matcher') != entry.get('matcher'):
        return False
    handlers, wanted = old.get('hooks'), entry['hooks']
    if not isinstance(handlers, list) or len(handlers) != len(wanted):
        return False
    for handler, target in zip(handlers, wanted):
        if not isinstance(handler, dict) or set(handler) != set(target) or any(
                handler[key] != target[key] for key in target if key != 'command'):
            return False
        try:
            if _command_tokens(str(handler['command'])) != _command_tokens(target['command']):
                return False
        except ValueError:
            return False
    return True


def _merge_server(data, key, server, replace=False):
    entries = data.setdefault(key, {})
    if not isinstance(entries, dict):
        raise ValueError('MCP server settings must be a table/object')
    if 'siftfetch' in entries and entries['siftfetch'] != server:
        from siftfetch import client_entries
        old = entries['siftfetch']
        if not replace or not client_entries.runs_server(old):
            raise ValueError('existing siftfetch server differs; owner must reconcile it manually')
        # Any form a version wrote (module or launcher); keys such as env or cwd stay.
        extras = {k: v for k, v in old.items() if k not in ('command', 'args')}
        args = old.get('args') if _module_interpreter([old.get('command'), *old.get('args', [])],
                                                      'siftfetch.server') else server['args']
        server = {**extras, **server, 'args': args}
    entries['siftfetch'] = server


def _toml_value(value):
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if type(value) is bool:
        return str(value).lower()
    if isinstance(value, (datetime, date, time)):
        return value.isoformat()
    if type(value) in (int, float):
        return str(value).lower()
    if isinstance(value, list):
        return '[' + ', '.join(_toml_value(v) for v in value) + ']'
    if isinstance(value, dict):
        return '{' + ', '.join(json.dumps(k) + ' = ' + _toml_value(v) for k, v in value.items()) + '}'
    raise ValueError('unsupported TOML value; owner must edit client config manually')


def _serialize(path, value, original_text=''):
    if path.suffix == '.toml':
        return _edit_codex_toml(original_text, value)
    return json.dumps(value, ensure_ascii=False, indent=2) + '\n'


def _edit_codex_toml(text, intended):
    """Edit only simple assignments/tables; validate the complete semantic merge."""
    reconcile = 'existing siftfetch settings differ; owner must reconcile it manually'
    original = tomllib.loads(text)
    newline = '\r\n' if '\r\n' in text else '\n'
    lines = text.splitlines(keepends=True)
    # Headers only count outside multiline values; the result is fully re-parsed below.
    starts = management.statement_starts(lines)
    headers = [index for index, line in enumerate(lines) if starts[index] and line.lstrip().startswith('[')]

    def table(name):
        expected = {}
        for key in reversed(name.split('.')):
            expected = {key: expected}
        return next((i for i in headers if tomllib.loads(lines[i]) == expected), None)

    def set_key(key, value, start, end, present):
        pattern = re.compile(r'([ \t]*(?:' + key + r'|"' + key + r'"|\'' + key +
                             r'\')[ \t]*=[ \t]*)("(?:[^"\\]|\\.)*"|\'[^\']*\'|true|false)([ \t]*(?:#[^\r\n]*)?)(\r?\n)?$')
        if present:
            for i in range(start, end):
                match = pattern.fullmatch(lines[i])
                if match:
                    try:
                        tomllib.loads(''.join(lines[:i]))
                    except ValueError:
                        continue
                    lines[i] = match[1] + _toml_value(value) + match[3] + (match[4] or '')
                    return
            raise ValueError(reconcile)
        insertion = key + ' = ' + _toml_value(value) + newline
        if end and not lines[end - 1].endswith('\n'):
            insertion = newline + insertion
        lines.insert(end, insertion)

    if 'siftfetch' in original.get('mcp_servers', {}) and table('mcp_servers.siftfetch') is None:
        raise ValueError(reconcile)
    set_key('web_search', 'disabled', 0, headers[0] if headers else len(lines), 'web_search' in original)
    result = ''.join(lines)
    def append_table(name, values):
        nonlocal result
        if result and not result.endswith('\n'):
            result += newline
        result += '[' + name + ']' + newline
        result += ''.join(k + ' = ' + _toml_value(v) + newline for k, v in values.items())
    if 'siftfetch' not in original.get('mcp_servers', {}):
        append_table('mcp_servers.siftfetch', intended['mcp_servers']['siftfetch'])
    try:
        if tomllib.loads(result) != intended:
            raise ValueError
    except ValueError:
        raise ValueError(reconcile) from None
    return result


def install(client, scope='user', apply=False, *, home=None, project=None, replace=False,
            preset=None, _plan_only=False, adopt=False, _notes=True):
    """Register SiftFetch's hook, MCP server and deny rules in one client's settings.

    Client entries are the same at every level: a level (see level_change) changes
    only SiftFetch policy values, and preset does not alter what is written here.
    Dry run unless apply; _plan_only returns the planned entries without printing.
    """
    if client == 'codex' and scope == 'project':
        raise ValueError(_CODEX_PROJECT)
    management.baseline(required=False)
    paths = _targets(client, scope, home, project)
    for path in paths:
        if path.absolute().is_relative_to(policy.policy_dir().absolute()):
            raise ValueError('client settings cannot be inside the protected policy folder')
    for path in paths:
        _safe_path(path)
    snapshots = [path.read_bytes() if path.exists() else None for path in paths]
    original = [_read_settings(path, raw=raw) for path, raw in zip(paths, snapshots)]
    updated = copy.deepcopy(original)
    hooks, server, deny = _entries(client, home)
    if scope == 'project':
        server = {**server, 'command': _PROJECT_PYTHON}
    ownership = original
    transition = original
    if adopt:
        updated, ownership = management.adopt_legacy(original, client, hooks, server, deny)
        transition = copy.deepcopy(updated)
        # An adopted entry that already covers an event's tool names needs no
        # standard entry beside it; that would run the guard twice per call.
        sources = updated if client == 'codex' else [updated[0]]
        hooks = {event: entries for event, entries in hooks.items()
                 if _hook_checks(sources, event, _required_tools(client)[event])[0]}
        replace = True
    if client == 'claude':
        _merge_hooks(updated[0], hooks, replace)
        permissions = updated[0].setdefault('permissions', {})
        if not isinstance(permissions, dict) or not isinstance(permissions.setdefault('deny', []), list):
            raise ValueError('permissions.deny must be an array')
        permissions['deny'] += [item for item in deny if item not in permissions['deny']]
        if not all(isinstance(item, str) for item in permissions['deny']):
            raise ValueError(management.HANDOFF)
        _merge_server(updated[1], 'mcpServers', server, replace)
        changes = {'hooks': hooks, 'permissions': {'deny': deny}, 'mcpServers': {'siftfetch': server}}
    else:
        legacy = copy.deepcopy(updated[0])
        _merge_hooks(legacy, hooks, replace)  # Validate legacy entries without duplicating them.
        if replace and 'hooks' in updated[0]:
            updated[0]['hooks'] = legacy['hooks']
        _merge_hooks(updated[1], {event: [entry for entry in entries
                     if entry not in original[0].get('hooks', {}).get(event, [])]
                     for event, entries in hooks.items()}, replace)
        # Validate JSON conflicts even when an identical TOML entry exists.
        _merge_hooks(copy.deepcopy(updated[1]), hooks, replace)
        _merge_server(updated[0], 'mcp_servers', server, replace)
        if not management.classify({'web_search': original[0].get('web_search')}, {'web_search': 'disabled'}, client=True):
            raise ValueError(management.HANDOFF)
        updated[0]['web_search'] = 'disabled'
        changes = {'hooks': hooks, 'mcp_servers': {'siftfetch': server}, 'web_search': 'disabled'}
    if not all(management.client_transition(before, after, replace=replace) for before, after in zip(transition, updated)):
        raise ValueError(management.HANDOFF)
    encoded = [(management.edit_toml((raw or b'').decode('utf-8'), value) if replace and path.suffix == '.toml'
                else _serialize(path, value, (raw or b'').decode('utf-8')))
               for path, value, raw in zip(paths, updated, snapshots)]
    if _plan_only:
        return changes
    print('APPLY' if apply else 'DRY RUN: no files written; use --apply to write')
    print(json.dumps(changes, ensure_ascii=True, indent=2))
    if client == 'codex':
        print('Codex: trust the exact hook in /hooks. Native Read deny rules have no equivalent here; '
              'verify sandbox read restrictions and run the owner live checks.')
    if not apply:
        if client == 'claude' and _notes:
            for note in _claude_user_notes(scope, home):
                print(note)
        return 0
    # Journal intent before the first client write; never replay an interrupted run.
    journal, transaction = receipt.begin(client, scope, paths, ownership, updated, replace=replace and not adopt)
    for index, (path, before, after, text, raw) in enumerate(zip(paths, original, updated, encoded, snapshots)):
        if before == after:
            transaction['files'][index]['state'] = 'complete'
            continue
        try:
            backup = management.atomic_write(path, text, raw)
        except ValueError as exc:
            if str(exc) == 'settings changed during install; close the client and retry':
                print('ERROR: settings changed during install; close the client and retry', file=sys.stderr)
                return 2
            raise
        transaction['files'][index].update(state='complete', backup=backup)
        receipt.save(journal)
    transaction['state'] = 'complete'
    receipt.save(journal)
    print('Settings merged; existing entries retained and changed files backed up. Restart the client.')
    _add_shortcut()
    if client == 'claude' and _notes:
        for note in _claude_user_notes(scope, home, applied=True):
            print(note)
    print('Configured; verification pending. Restart the clients, re-trust the hook in Codex /hooks, then run doctor.')
    return 0


def _module_interpreter(tokens, module):
    if not isinstance(tokens, list) or not all(isinstance(t, str) for t in tokens):
        return None
    if len(tokens) < 3:
        return None
    # Python options may precede -m; a script or -c must not masquerade as one.
    i = 1
    while i < len(tokens):
        token = tokens[i]
        if token == "-m":
            return tokens[0] if i + 1 < len(tokens) and tokens[i + 1] == module else None
        if token in ("-c", "--", "-h", "-V", "--help", "--version") or not token.startswith("-"):
            return None
        i += 2 if token in ("-W", "-X", "--check-hash-based-pycs") else 1
    return None


def _interpreter_exists(command):
    return Path(command).is_file() or shutil.which(command) is not None


def _required_tools(client):
    """Tool names each hook event must cover. Each client's own names: Codex
    has no WebFetch/PowerShell tools, and Claude has no apply_patch."""
    if client == 'claude':
        return {'PreToolUse': ['WebFetch', 'WebSearch', 'Bash', 'PowerShell', 'Edit', 'Write',
                               'MultiEdit', 'NotebookEdit', 'mcp__example__tool'],
                'PostToolUse': ['WebFetch'] + ['mcp__claude-in-chrome__' + name for name in
                                ('get_page_text', 'read_page', 'find', 'javascript_tool')]}
    return {'PreToolUse': ['Bash', 'apply_patch', 'mcp__example__tool']}


def _hook_checks(sources, event, names):
    matches, interpreters = [], []
    for source in sources:
        for entry in source.get('hooks', {}).get(event, []):
            if not isinstance(entry, dict):
                continue
            for handler in entry.get('hooks', []):
                if not isinstance(handler, dict) or handler.get('type') != 'command':
                    continue
                try:
                    tokens = [t.strip('"\'') for t in shlex.split(handler.get('command', ''), posix=False)]
                    interpreter = _module_interpreter(tokens, 'siftfetch.hook')
                    if interpreter is None:
                        continue
                    exists = _interpreter_exists(interpreter)
                    interpreters.append((interpreter, exists))
                    matcher = entry.get('matcher', '*')
                    pattern = re.compile('.*' if matcher == '*' else matcher)
                    if exists:
                        matches.append(pattern)
                except (ValueError, TypeError, re.error):
                    continue
    # A name is covered when any of its spellings fully matches a matcher:
    # Codex reports apply_patch to hooks as apply_patch, Edit and Write.
    spellings = {'apply_patch': ('apply_patch', 'Edit', 'Write')}
    missing = [name for name in names
               if not any(p.fullmatch(alias) for p in matches for alias in spellings.get(name, (name,)))]
    return missing, interpreters


def _deny_equivalent(rule, wanted, home):
    if rule == wanted:
        return True
    def normalized(value):
        match = re.fullmatch(r'(Read|Edit)\((.*)/(\*\*|sightings\*)\)', value)
        if not match:
            return value
        path = match[2].replace('\\', '/')
        if path.startswith('~/'):
            path = Path(home).as_posix() + path[1:]
        return match[1] + '(' + policy.normalize_path_text(path).lstrip('/') + '/' + match[3] + ')'
    return isinstance(rule, str) and normalized(rule) == normalized(wanted)


def _same_file(a, b):
    # realpath expands Windows 8.3 names, so a short-form hook path matches.
    return os.path.normcase(os.path.realpath(a)) == os.path.normcase(os.path.realpath(b))


# git sits in cmd/, mingw64/bin/ or usr/bin/ of a Git for Windows (or
# portable Git) root, so the root is at most two folders above it.
_GIT_ROOT_LEVELS = 2
_GIT_BASH_FILES = ('bin/bash.exe', 'usr/bin/bash.exe')


def _git_bash(which=shutil.which, environ=None):
    """True when Git for Windows' bash.exe is installed, whichever shell started this process.

    Looks for the Git root above the resolved git on PATH (the first git is in
    cmd/ from PowerShell but mingw64/bin/ from Git Bash), then the Git folder
    in Program Files. Resolves real paths and runs nothing. Anything under the
    Windows folder, such as the WSL launcher System32/bash.exe, is not Git Bash.
    """
    environ = os.environ if environ is None else environ
    windows = os.path.normcase(os.path.realpath(environ.get('SystemRoot') or environ.get('windir') or r'C:\Windows'))
    roots = []
    git = which('git')
    if git:
        folder = Path(os.path.realpath(git)).parent
        roots += [folder, *list(folder.parents)[:_GIT_ROOT_LEVELS]]
    roots += [Path(environ[name]) / 'Git' for name in ('ProgramW6432', 'ProgramFiles', 'ProgramFiles(x86)')
              if environ.get(name)]
    for root in roots:
        for name in _GIT_BASH_FILES:
            bash = os.path.normcase(os.path.realpath(root / name))
            if os.path.isfile(bash) and not bash.startswith(windows + os.sep):
                return True
    return False


def _hook_shell_problems(sources):
    """Claude hook commands that its shell cannot parse, as plain fixes."""
    fix = ('; rerun install --client claude --apply --replace, and if the interpreter path has spaces, '
           'install Git Bash or use an interpreter at a plain path')
    for source in sources:
        for groups in source.get('hooks', {}).values():
            for group in groups if isinstance(groups, list) else []:
                for handler in group.get('hooks', []) if isinstance(group, dict) else []:
                    if not isinstance(handler, dict) or 'siftfetch.hook' not in str(handler.get('command', '')):
                        continue
                    command = str(handler['command'])
                    try:
                        _command_tokens(command)
                    except ValueError:
                        yield 'hook command does not parse' + fix
                        continue
                    if os.name == 'nt' and not _shell_neutral(command) and (
                            handler.get('shell') == 'powershell' or not _git_bash()):
                        yield ('hook command starts with a quoted path, which PowerShell cannot run; Claude Code uses '
                               'PowerShell on Windows without Git Bash, and onFailure=block then blocks every '
                               'matched tool call' + fix)


def _names_private_path(paths):
    """True when any file names this user's interpreter, policy folder or home."""
    names = set()
    for value in (sys.executable, policy.policy_dir().absolute(), Path.home().absolute()):
        text = str(value)
        names |= {text, text.replace('\\', '/'), json.dumps(text)[1:-1]}
    for path in paths:
        if path.is_file():
            content = path.read_text(encoding='utf-8', errors='replace')
            if any(name.lower() in content.lower() for name in names if len(name) > 3):
                return True
    return False


def doctor_checks(client=None, scope='user', home=None, project=None):
    """Read-only doctor checks: (policy_status(), [{'status', 'check', 'detail'}]).

    status is PASS, FAIL or INFO; details are fixed text, counts and interpreter
    paths, never policy values. Prints nothing and writes nothing.
    """
    checks = []
    def report(ok, check, detail=''):
        checks.append({'status': 'PASS' if ok else 'FAIL', 'check': check, 'detail': detail})
    def info(check, detail):
        checks.append({'status': 'INFO', 'check': check, 'detail': detail})
    status = policy.policy_status()
    info('verification', 'configured; verification pending. Restart clients, re-trust the hook in Codex /hooks, then run doctor.')
    info('gaps by design', 'Same-user programs, TTY emulation, launch environment overrides, Codex fail-open errors/timeouts, '
         'code-mode exec and hosted tools remain outside complete enforcement. See docs/threat-model.md')
    try:
        journal = receipt.load()
        report(not any(tx['state'] == 'pending' for tx in journal['transactions']), 'install journal',
               'Interrupted intent is never replayed; inspect locally if pending.')
        targets = [path for selected in ([client] if client else ['claude', 'codex'])
                   for path in _owned_targets(selected, scope, home, project)]
        info('install drift', f'Changed or missing owned edits: {receipt.drift(journal, targets)}')
    except (ValueError, OSError, TypeError, KeyError):
        report(False, 'install journal', 'Malformed manifest; owner review required.')
    try:
        metadata.version('siftfetch')
        report(True, 'package installed')
    except metadata.PackageNotFoundError:
        report(False, 'package installed', 'install this repository into the active Python environment')
    for module in ('siftfetch', 'siftfetch.tools', 'siftfetch.hook', 'siftfetch.server'):
        try:
            importlib.import_module(module)
            report(True, module + ' importable')
        except Exception:
            report(False, module + ' importable', 'install this package and its dependencies')
    missing, editable = missing_launchers()
    if missing:
        info('launchers', 'missing: ' + ', '.join(missing) + ('; this editable install was made before they were '
             'declared: reinstall it with python -m pip install -e <checkout>' if editable else
             '; reinstall the package to create them') + '; python -m siftfetch works meanwhile')
    report(status['loaded'], 'policy parse and substitute sanity', status['error'] or '')
    for key in ('data', 'download'):
        report(status['paths'].get(key, {}).get('writable', False), key + ' directory',
               'writable local directory required; absent directories use nearest existing parent')
    lock = status['config'].get('guard_lock')
    info('guard lock', ('on' if lock['enabled'] else 'off') if lock else 'unknown; built-in guards fail closed')
    for selected in ([client] if client else ['claude', 'codex']):
        try:
            paths = _targets(selected, scope, home, project)
            settings = [_read_settings(p) for p in paths]
            _, _, deny = _entries(selected, home)
            # Claude merges hooks and deny lists across its settings files.
            shared = [_read_settings(p) for p in _owned_targets(selected, scope, home, project)[len(paths):]]
            sources = settings if selected == 'codex' else [settings[0], *shared]
            events = _required_tools(selected)
            if selected == 'claude' and not any(s.get('hooks', {}).get('PostToolUse') for s in sources):
                del events['PostToolUse']
                report(False, 'Claude Chrome labeling', 'Standard PostToolUse hook is absent.')
            for event, names in events.items():
                missing, interpreters = _hook_checks(sources, event, names)
                report(not missing, selected + ' hook entry ' + event,
                       'uncovered tool names: ' + ', '.join(missing) if missing else 'all required tool names covered')
                for interpreter, exists in sorted(set(interpreters)):
                    detail = interpreter + (' exists' if exists else ' missing')
                    if not _same_file(interpreter, sys.executable):
                        detail += '; registered with a different interpreter'
                    info(selected + ' hook interpreter', detail)
            if selected == 'claude':
                for problem in sorted(set(_hook_shell_problems(sources))):
                    report(False, 'claude hook command', problem)
                if scope == 'project':
                    exposed = _names_private_path([*paths[1:], *_owned_targets(selected, scope, home, project)[len(paths):]])
                    report(not exposed, 'claude project files',
                           'a shared project file names this user\'s interpreter, policy folder or home; run uninstall '
                           '--scope project --apply, then install again' if exposed else 'no user-specific paths')
            servers = settings[1 if selected == 'claude' else 0].get('mcpServers' if selected == 'claude' else 'mcp_servers', {})
            server = servers.get('siftfetch', {})
            interpreter = _module_interpreter([server.get('command'), *server.get('args', [])], 'siftfetch.server')
            variable = re.fullmatch(r'\$\{([A-Za-z_][A-Za-z0-9_]*)\}', interpreter or '')
            if variable and not os.environ.get(variable[1]):
                report(False, selected + ' MCP server entry', 'set ' + variable[1] + ' to the interpreter SiftFetch is '
                       'installed in, in the environment that starts the client')
            else:
                program = os.environ[variable[1]] if variable else interpreter
                ok = interpreter is not None and _interpreter_exists(program)
                report(ok, selected + ' MCP server entry',
                       (program + (' exists' if ok else ' missing')) if interpreter else 'register siftfetch.server with -m')
            if selected == 'claude':
                configured = [rule for source in sources for rule in source.get('permissions', {}).get('deny', [])]
                missing = [item for item in deny if item not in ('WebFetch', 'WebSearch') and
                           not any(_deny_equivalent(rule, item, home or Path.home()) for rule in configured)]
                # Only canonical rule names, never the configured policy path.
                names = list(dict.fromkeys(re.sub(r'\(.*?/\*\*\)', '(~/.siftfetch/**)',
                                                  re.sub(r'\(.*/sightings\*\)', '(<data folder>/sightings*)', item))
                                           for item in missing))
                report(not missing, 'Claude deny rules', 'missing: ' + ', '.join(names) if names else '')
                anchored = [item for item in deny if item.startswith(('Read(//', 'Read(~/')) and item.endswith('/**)')]
                if not missing and not any(item in configured for item in anchored):
                    info('Claude deny anchors', 'policy-folder rules have no // or ~/ anchored form; rerun install '
                         '--apply to add them, then confirm with /permissions')
                missing = [name for name in ('WebFetch', 'WebSearch') if name not in configured]
                report(not missing, 'claude built-in web tools', 'missing deny rules: ' + ', '.join(missing) if missing else '')
            else:
                report(settings[0].get('web_search') == 'disabled', 'codex built-in web tools',
                       'web_search must be disabled')
                info('Codex trust', 'File deny rules and hook trust require owner live verification')
        except Exception:
            report(False, selected + ' client configuration', 'repair settings syntax and structure; rerun install dry run')
    try:
        from siftfetch import sightings
        info('sightings log', sightings.retention_line())
    except Exception:
        info('sightings log', 'local log unreadable; fetching is unaffected')
    for check, detail in _search_failure_checks(status):
        info(check, detail)
    return status, checks


# Fixed engine and outcome words, as search_failures stores them. A row that
# does not match is left out rather than printed.
_RECORD_WORD = re.compile(r'[a-z0-9_-]{1,40}')
_RECORD_TIME = re.compile(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:[+-]\d{2}:\d{2}|Z)?')


def _engine_line(row):
    failures = ', '.join(f'{kind}={count}' for kind, count in row['failures'].items()
                         if _RECORD_WORD.fullmatch(str(kind)) and type(count) is int)
    last = row['last_failure']
    return (f"attempts={int(row['attempts'])}; failures: {failures or 'none'}"
            + (f'; last failure {last}' if isinstance(last, str) and _RECORD_TIME.fullmatch(last) else ''))


def _search_failure_checks(status):
    """Doctor INFO lines from the search failure tally: (check, detail) per engine.

    Empty unless failed_sites is on and the log has rows, so doctor's other lines
    never change. Counts, outcome words and times only; never query text.
    """
    if not status['loaded'] or status['config'].get('failed_sites') != 'on':
        return []
    try:
        from siftfetch import search_failures
        engines = search_failures.summary()
        return [('search failures ' + engine, _engine_line(row)) for engine, row in sorted(engines.items())
                if _RECORD_WORD.fullmatch(str(engine))]
    except Exception:
        return [('search failures', 'local records unreadable; searches are unaffected')]


def _recent_arg(text):
    from siftfetch.search_failures import MAX_ROWS
    try:
        value = int(text)
    except ValueError:
        value = 0
    if not 1 <= value <= MAX_ROWS:
        raise argparse.ArgumentTypeError(f'N must be a whole number from 1 to {MAX_ROWS}')
    return value


def search_failures_report(json_output=False, recent=None):
    """`siftfetch search-failures`: the local search failure tally, read-only.

    With recent, also the newest rows, which hold the screened query text when
    case_study_sites is on; the hook denies agents this command for that reason.
    """
    from siftfetch import search_failures
    status = policy.policy_status()
    setting = status['config'].get('failed_sites', 'off') if status['loaded'] else 'unknown'
    try:
        engines = search_failures.summary()
        rows = search_failures.recent(recent) if recent else None
    except Exception:
        print('ERROR: local search failure records are unreadable or malformed.', file=sys.stderr)
        return 2
    if json_output:
        report = {'failed_sites': setting, 'engines': engines}
        if rows is not None:
            report['recent'] = rows
        print(json.dumps(report, ensure_ascii=True, indent=2))
        return 0
    print(f'SEARCH FAILURES (failed_sites: {setting}; local records only)')
    lines = [(engine, _engine_line(row)) for engine, row in sorted(engines.items()) if _RECORD_WORD.fullmatch(str(engine))]
    for engine, line in lines:
        print(engine + ': ' + line)
    if not lines:
        print('No search records.' + ('' if setting == 'on' else ' Recording follows failed_sites.'))
    if rows is not None:
        print('RECENT (newest first)')
        def word(value):
            return value if isinstance(value, str) and _RECORD_WORD.fullmatch(value) else '?'
        for row in rows:
            attempts = ', '.join(word(a.get('engine')) + '=' + word(a.get('outcome'))
                                 + (f"/{a['status']}" if type(a.get('status')) is int else '') for a in row['attempts'])
            answered = ','.join(word(name) for name in (row['answered_by'] or '-').split(','))
            when = row['observed_at'] if _RECORD_TIME.fullmatch(str(row['observed_at'])) else '?'
            print(f"{when} {word(row['outcome'])} answered_by={answered} results={int(row['results'])} "
                  f"words={int(row['query_words'])} attempts: {attempts}")
            if row['query'] is not None:
                # Stored only with case_study_sites on; escaped so it cannot drive the terminal.
                print('  query: ' + json.dumps(row['query'], ensure_ascii=True))
    return 0


def doctor(client=None, scope='user', *, home=None, project=None, json_output=False):
    status, checks = doctor_checks(client, scope, home, project)
    if json_output:
        print(json.dumps({'policy_status': status, 'checks': checks}, indent=2))
    else:
        print('EGRESS PROTECTION: ' + ('ENABLED' if status['protection']['enabled'] else 'DISABLED'))
        print('POLICY STATUS (redacted):')
        print(json.dumps(status, indent=2))
        if status['loaded']:
            print(f"COUNTS identifiers={status['identifiers']['total']}")
        for item in checks:
            print(item['status'] + ' ' + item['check'] + (': ' + item['detail'] if item['detail'] else ''))
        print('Doctor never prints policy values. Live client trust/execution checks remain owner-run.')
    return 1 if any(item['status'] == 'FAIL' for item in checks) else 0


# Shared by the CLI and the settings window; management._TIGHTEN_NAMES lists
# the same names for the hook's grammar.
_TIGHTEN = {'enabled': {'enabled': True}, 'guard-lock': {'guard_lock': True},
            'secret-files': {'secret_file_mode': 'strict'}, 'browser-off': {'browser_fetch': {'mode': 'off'}},
            'shell-deny': {'shell_fetch': 'deny'}, 'shell-reroute': {'shell_fetch': 'reroute'},
            'spotlight-on': {'spotlight': 'paragraph'}, 'sightings-on': {'sightings': 'on'},
            'logins-attended': {'cookies_attended_only': True}}
_COSTS = {'enabled': ('enabled', False, 'disables outbound value checks'),
          'guard-lock': ('guard_lock', False, 'permits changes to guard settings'),
          'secret-files': ('secret_file_mode', 'off', 'permits shell dotenv reads'),
          'browser-off': ('browser_fetch.mode', 'on-wall', 'enables browser network access'),
          'shell-deny': ('shell_fetch', 'reroute', 'permits rerouted shell web commands'),
          'shell-reroute': ('shell_fetch', 'off', 'permits unguarded shell web commands'),
          'spotlight-on': ('spotlight', 'off', 'stops marking suspicious instructions in pages'),
          'sightings-on': ('sightings', 'off', 'stops the log of injections found'),
          'logins-attended': ('cookies_attended_only', False, 'permits unattended use of signed-in logins'),
          'blocked-domain': ('blocked_domains', [], 'removes destination blocks'),
          'contact-alias': ('contact_alias', '<enter alias locally>', 'changes approved contact identity'),
          'substitute': ('substitute', '<enter fields locally>', 'changes approved substitute identities')}


def _tightening_change(setting, value=None):
    if setting == 'blocked-domain':
        before = management.baseline()
        return {'blocked_domains': list(dict.fromkeys([*before.get('blocked_domains', []), value]))}
    change = copy.deepcopy(_TIGHTEN[setting])
    if setting == 'guard-lock':
        lock = management.baseline().get('guard_lock')
        if isinstance(lock, dict):
            change['guard_lock'] = {**lock, 'enabled': True}
    # "At least" names keep a stronger current value, so they never refuse
    # a policy that already meets them.
    if setting == 'shell-reroute' and management.baseline().get('shell_fetch') == 'deny':
        change['shell_fetch'] = 'deny'
    if setting == 'spotlight-on' and management.baseline().get('spotlight') == 'words':
        change['spotlight'] = 'words'
    return change


def configure(setting=None, *, loosen=False, editor=False):
    print(json.dumps(policy.policy_status(), indent=2))
    for name, (key, replacement, cost) in _COSTS.items():
        print(f'{name}: loosening {cost}; owner editor only.')
    if setting is None:
        return 0
    path = policy.policy_dir() / ('config.toml' if (policy.policy_dir() / 'config.toml').exists() else 'config.json')
    if loosen or setting in ('contact-alias', 'substitute', 'blocked-domain'):
        key, replacement, _ = _COSTS[setting]
        print(f'Owner edit: {path}; key {key}; replacement text: {_toml_value(replacement)}')
        if editor:
            management.open_editor(path)
        else:
            print('Use --open-editor to open this file in EDITOR or the platform editor.')
        return 0
    result = management.tighten(_tightening_change(setting))
    print(json.dumps(result))
    return 0 if result['ok'] else 2


_CUSTOM_ITEMS = ('guard-lock', 'paths', 'secret-files', 'browser-off')
_CHOICES = {'client': 'claude, codex (comma-separated)', 'scope': 'user, project',
            'preset': 'standard, lockdown, custom [' + ','.join(_CUSTOM_ITEMS) + ']'}
_NO_TERMINAL = ('ERROR: setup prompts need a terminal; pass --client, --scope and --preset '
                '(add --apply to write), e.g. siftfetch setup --client claude --scope user --preset standard')
_RETRIES = 3


def _check_preset(text):
    """Return (normalized preset, None), or (None, 'preset' or 'custom item')."""
    text = text.strip()
    if text in ('standard', 'lockdown', 'strict'):
        return text, None
    word, _, rest = text.partition(' ')
    if word != 'custom':
        return None, 'preset'
    items = [item.strip() for item in rest.split(',') if item.strip()]
    # chrome is accepted as a no-op: Chrome labeling is always installed.
    if any(item not in (*_CUSTOM_ITEMS, 'chrome') for item in items):
        return None, 'custom item'
    return ('custom ' + ','.join(items)).strip(), None


def _preset_arg(text):
    preset, problem = _check_preset(text)
    if problem:
        raise argparse.ArgumentTypeError(f'unknown {problem}; valid presets: standard, lockdown, custom; '
                                         'valid custom items: ' + ', '.join(_CUSTOM_ITEMS))
    return preset


def _custom_arg(text):
    items = [item.strip() for item in text.split(',') if item.strip()]
    if not items or any(item not in _CUSTOM_ITEMS for item in items):
        raise argparse.ArgumentTypeError('unknown custom item; valid custom items: ' + ', '.join(_CUSTOM_ITEMS))
    return items


def _ask(prompt, question, check, field):
    """Re-ask until check accepts the answer; a bounded number of tries."""
    for _ in range(_RETRIES):
        value, ok = check(prompt(question))
        if ok:
            return value
        print(f'Invalid {field}; choose from: {_CHOICES[field]}')
    raise ValueError(f'invalid setup selection: {field} (choose from {_CHOICES[field]})')


def setup(clients=None, scope=None, preset=None, apply=False, *, prompt=input, home=None, project=None):
    if management.temporary_interpreter():
        print('Refused temporary interpreter. Install with pipx or uv tool install in a stable environment.')
        return 2
    interactive = clients is None or scope is None or preset is None
    if interactive and prompt is input and (sys.stdin is None or not sys.stdin.isatty()):
        print(_NO_TERMINAL, file=sys.stderr)
        return 2
    editor = False
    try:
        if interactive:
            detected = [name for name in ('claude', 'codex') if
                        _client_dir(name, home).is_dir() or shutil.which(name)]
            def check_clients(answer):
                chosen = [s.strip() for s in answer.split(',') if s.strip()] or detected
                return chosen, bool(chosen) and all(c in ('claude', 'codex') for c in chosen)
            def check_scope(answer):
                answer = answer.strip() or 'user'
                return answer, answer in ('user', 'project')
            def check_preset(answer):
                value, problem = _check_preset(answer.strip() or 'standard')
                return value, problem is None
            clients = _ask(prompt, 'Clients (claude,codex); detected: ' + ','.join(detected) + ': ',
                           check_clients, 'client')
            scope = _ask(prompt, 'Scope (user = all projects; project = the current folder) [user]: ',
                         check_scope, 'scope')
            preset = _ask(prompt, 'Preset standard/lockdown/custom [standard]; Standard routes all web content '
                          "through SiftFetch's cleaner and checks outbound data; Lockdown optional: also stops "
                          'agents editing their own settings. Custom: append tightened items '
                          '(guard-lock,paths,secret-files,browser-off), e.g. custom paths: ', check_preset, 'preset')
            editor = prompt('Open identifiers and config in the owner editor after apply? [y/N]: ').lower() == 'y'
        return _setup_selected(clients, scope, preset, apply, interactive, editor, prompt, home, project)
    except EOFError:
        print(_NO_TERMINAL, file=sys.stderr)
        return 2


def level_change(preset, config):
    """The policy change a level makes to config: each value it names is raised to the
    level's value and none is lowered. Client entries are not part of a level.

    preset is standard, lockdown (strict is its deprecated alias) or "custom ITEMS";
    config is the current validated policy. The result goes to management.policy_plan,
    which still proves every key is a tightening before anything is written.
    """
    preset, problem = _check_preset(preset) if isinstance(preset, str) else (None, 'preset')
    if problem == 'custom item':
        raise ValueError('invalid setup selection: custom item must be one of ' + ', '.join(_CUSTOM_ITEMS))
    if problem:
        raise ValueError('invalid setup selection: preset must be standard, lockdown or custom')
    lockdown = preset in ('lockdown', 'strict')
    items = set(preset.removeprefix('custom').strip().split(',')) - {''} if preset.startswith('custom') else set()
    lock = config.get('guard_lock', False)
    change = {}
    if 'guard-lock' in items:
        change['guard_lock'] = {**lock, 'enabled': True} if isinstance(lock, dict) else True
    if lockdown or 'paths' in items:
        paths = lock.get('paths', []) if isinstance(lock, dict) else []
        change['guard_lock'] = {'enabled': True, 'paths': list(dict.fromkeys([
            *paths, str(Path(__file__).resolve().parent), str(Path(sys.prefix).resolve())]))}
    if lockdown or 'secret-files' in items:
        change['secret_file_mode'] = 'strict'
    if lockdown or 'browser-off' in items:
        change['browser_fetch'] = {'mode': 'off'}
    if lockdown:
        # deny is the highest shell_fetch value, so this never lowers an existing deny.
        change['shell_fetch'] = 'deny'
    return change


def _setup_selected(clients, scope, preset, apply, interactive, editor, prompt, home, project):
    if isinstance(clients, str):
        clients = [clients]
    if not clients or any(c not in ('claude', 'codex') for c in clients):
        raise ValueError('invalid setup selection: client must be claude or codex')
    if scope not in ('user', 'project'):
        raise ValueError('invalid setup selection: scope must be user or project')
    preset, problem = _check_preset(preset) if isinstance(preset, str) else (None, 'preset')
    if problem == 'custom item':
        raise ValueError('invalid setup selection: custom item must be one of ' + ', '.join(_CUSTOM_ITEMS))
    if problem:
        raise ValueError('invalid setup selection: preset must be standard, lockdown or custom')
    if preset == 'strict':
        print('Deprecated preset strict: use lockdown.')
        preset = 'lockdown'
    change = level_change(preset, management.baseline(required=False))
    if preset.startswith('custom'):
        print('Custom keeps Standard; omitted items are kept. Loosening requires configure --loosen and an owner editor.')
    management.policy_plan(change, required=False)
    selected_preset = 'standard'
    for client in dict.fromkeys(clients):
        plan = install(client, scope, home=home, project=project, preset=selected_preset, _plan_only=True)
        print(json.dumps(plan, indent=2))
    print('Policy tightening: ' + ', '.join(change) + ' (values redacted).')
    if 'claude' in clients:
        for note in _claude_user_notes(scope, home):
            print(note)
    if interactive:
        apply = prompt('Apply this plan? [y/N]: ').lower() == 'y'
    if not apply:
        print('DRY RUN: no files written; use --apply to write')
        return 0
    initialize()
    # Validate every target before the first client mutation.
    for client in dict.fromkeys(clients):
        install(client, scope, home=home, project=project, preset=selected_preset, _plan_only=True)
    result = management.tighten(change)
    if not result['ok']:
        print(result['message'])
        return 2
    for client in dict.fromkeys(clients):
        if install(client, scope, True, home=home, project=project, preset=selected_preset, _notes=False):
            return 2
    if editor:
        for stem in ('identifiers', 'config'):
            base = policy.policy_dir() / stem
            management.open_editor(base.with_suffix('.toml' if base.with_suffix('.toml').exists() else '.json'))
    print('Configured; verification pending. Restart the clients, re-trust the hook in Codex /hooks, then run doctor.')
    return 0


def uninstall_write(data, records, changes):
    """Write one receipt.uninstall_plan() result: revalidate every snapshot, mark
    the records pending, restore the owned entries, then mark them removed.

    The owner's confirmation comes first: the typed word in uninstall, the
    native dialog in the settings window. Backups listed by the install stay.
    """
    # Revalidate all original snapshots before any mutation. Later entries
    # for the same file are sequential stages, with hooks removed last.
    checked = set()
    for path, raw, _ in changes:
        _safe_path(path)
        if path not in checked and (path.read_bytes() if path.exists() else None) != raw:
            raise ValueError('settings changed during uninstall')
        checked.add(path)
    for tx, _ in records:
        tx['state'] = 'pending'
    if records:
        receipt.save(data)
    for path, raw, text in changes:
        management.atomic_write(path, text, raw, backup=False)
    for tx, _ in records:
        tx['state'] = 'removed'
    if records:
        receipt.save(data)


def _add_shortcut():
    """After an applied install: add the settings window's shortcut when it is missing."""
    from siftfetch import shortcuts
    try:
        current, created = shortcuts.ensure()
    except Exception:
        print('NOTE: could not add the ' + shortcuts.describe() + '; open the window with siftfetch settings.')
        return
    if created and current == shortcuts.PRESENT:
        print('Added the ' + shortcuts.describe() + ', which opens the settings window without a terminal.')
    elif current == shortcuts.DIFFERENT:
        print('NOTE: the ' + shortcuts.describe() + ' opens another SiftFetch install; left unchanged.')


def _remove_unused_shortcut():
    """After an applied uninstall: remove the shortcut once no client registration remains."""
    from siftfetch import shortcuts
    try:
        if any(tx['state'] == 'complete' for tx in receipt.load()['transactions']):
            return
        if shortcuts.state() == shortcuts.PRESENT and shortcuts.remove():
            print('Removed the ' + shortcuts.describe() + '.')
    except Exception:
        print('NOTE: the ' + shortcuts.describe() + ' could not be checked; remove it yourself if unwanted.')


# The console and windowless launchers pyproject.toml declares. An editable
# install creates launchers only when it is made, so one made before a launcher
# was declared lacks it until it is reinstalled.
_LAUNCHERS = ('siftfetch', 'siftfetch-hook', 'siftfetch-server', 'siftfetch-settings')


def missing_launchers():
    """(missing names, editable) for this Python's SiftFetch install."""
    import sysconfig
    folders = {Path(sysconfig.get_path('scripts')), Path(sys.executable).parent}
    suffixes = ('.exe',) if os.name == 'nt' else ('',)
    missing = [name for name in _LAUNCHERS
               if not any((folder / (name + suffix)).is_file() for folder in folders for suffix in suffixes)]
    return missing, install_origin() is not None


def install_origin():
    """The checkout an editable install of SiftFetch points at, or None.

    Every siftfetch distribution on the path is read: a source tree's own
    egg-info can come first and has no install record."""
    for dist in metadata.distributions(name='siftfetch'):
        try:
            record = json.loads(dist.read_text('direct_url.json') or '{}')
        except (ValueError, OSError):
            continue
        if isinstance(record, dict) and isinstance(record.get('dir_info'), dict) and \
                record['dir_info'].get('editable') is True and isinstance(record.get('url'), str):
            return record['url']
    return None


def uninstall(client=None, scope='user', apply=False, *, prompt=input, home=None, project=None):
    data, records, changes, conflicts, backups = receipt.uninstall_plan(client, scope, home=home, project=project)
    print('UNINSTALL APPLY' if apply else 'UNINSTALL DRY RUN: no files written')
    print(json.dumps({'files': len({str(p) for p, _, _ in changes}), 'conflicts': conflicts,
                      'backups': backups}, indent=2))
    print('Policy files and policy/data folders are kept. Backups may contain client tokens.')
    if not records:
        print('No active manifest ownership: only unrecorded legacy registrations are eligible; '
              'uncertain denies and scalars remain.')
    if apply:
        if prompt is input and not sys.stdin.isatty():
            print('Uninstall requires an interactive owner confirmation; no --yes option.')
            return 2
        try:
            confirmed = prompt('Type uninstall to restore owned client settings: ') == 'uninstall'
        except EOFError:
            confirmed = False
        if not confirmed:
            print('Uninstall confirmation refused; no files written.')
            return 2
        uninstall_write(data, records, changes)
        print('Owned settings restored; conflicts left untouched.')
        _remove_unused_shortcut()
        if backups:
            try:
                delete = prompt('Backups may contain client tokens. Delete only the manifest-listed '
                                'SiftFetch backup files? [y/N]: ').lower() == 'y'
            except EOFError:
                delete = False
            if delete:
                for name in backups:
                    path = Path(name)
                    _safe_path(path)
                    if path.is_file():
                        path.unlink()
    return 0


# The published call convention, version 1: one JSON request on standard input,
# one JSON reply on standard output and nothing else printed. A request that
# breaks the contract gets this reply and exit 2.
_BAD_REQUEST = {'ok': False, 'error': 'bad-request'}
_CALL_KEYS = ('op', 'args', 'api')
# Far above any version 1 request, which is under 100 bytes.
_CALL_LIMIT = 64 * 1024


def _call_operation(request):
    """The operation a convention request names, checked against the contract:
    exactly op, args and api; op capabilities or status; args empty, since
    neither takes arguments; api [major, minor] with this module's major."""
    from siftfetch import tools
    operations = {'capabilities': tools.capabilities, 'status': tools.status}
    if not isinstance(request, dict) or sorted(request) != sorted(_CALL_KEYS):
        raise ValueError('bad-request')
    op, args, api = request['op'], request['args'], request['api']
    if not isinstance(op, str) or op not in operations or not isinstance(args, dict) or args:
        raise ValueError('bad-request')
    if (not isinstance(api, list) or len(api) != 2 or any(type(n) is not int or n < 0 for n in api)
            or api[0] != tools.API_VERSION[0]):
        raise ValueError('bad-request')
    return operations[op]


def _unique_pairs(pairs):
    keys = [key for key, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError('bad-request')
    return dict(pairs)


def _no_constant(name):
    raise ValueError('bad-request')


def _call(extra):
    """`siftfetch call`: the reply is the operation's JSON object, exit 0; a
    broken request is bad-request, exit 2; a failure inside SiftFetch prints
    nothing and exits 1, which a consumer treats as the gate unable to run."""
    def reply(value, code):
        sys.stdout.write(json.dumps(value, ensure_ascii=True, allow_nan=False) + '\n')
        sys.stdout.flush()
        return code
    try:
        stream = getattr(sys.stdin, 'buffer', None)
        raw = stream.read(_CALL_LIMIT + 1) if stream is not None else sys.stdin.read(_CALL_LIMIT + 1).encode('utf-8')
        if extra or len(raw) > _CALL_LIMIT:
            raise ValueError('bad-request')
        request = json.loads(raw.decode('utf-8-sig'), object_pairs_hook=_unique_pairs, parse_constant=_no_constant)
        operation = _call_operation(request)
    except (ValueError, OSError, AttributeError, RecursionError):
        return reply(_BAD_REQUEST, 2)
    try:
        # Only the reply reaches standard output, whatever the operation prints.
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            result = operation()
        if not isinstance(result, dict):
            raise TypeError('reply is not an object')
        return reply(result, 0)
    except Exception:
        return 1


def _contribution(args):
    """``benchmark --contribution``: the per-part contribution report (docs/contribution-report.md)."""
    from siftfetch import contribution
    if args.html is not None and (args.html.suffix.lower() != '.html' or args.html.is_symlink()
                                  or not args.html.parent.is_dir()):
        print('ERROR: --html needs a .html path in an existing folder.', file=sys.stderr)
        return 2
    try:
        result = contribution.run(args.corpus, args.set or ())
    except (ValueError, OSError, KeyError, TypeError, UnicodeDecodeError):
        print('ERROR: corpus or set missing or malformed; see docs/contribution-report.md.', file=sys.stderr)
        return 2
    if args.html is not None:
        try:
            args.html.write_text(contribution.html_report(result), encoding='utf-8')
        except OSError:
            print('ERROR: could not write the HTML report.', file=sys.stderr)
            return 2
    print(json.dumps(result, ensure_ascii=True) if args.json else contribution.text_report(result))
    return 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == 'get':
        from siftfetch.shell_fetch import main as get
        return get(argv[1:])
    if argv and argv[0] == 'call':
        return _call(argv[1:])
    parser = argparse.ArgumentParser(description='SiftFetch owner setup and diagnostics')
    sub = parser.add_subparsers(dest='action', required=True)
    sub.add_parser('get', help='fetch and label web content; curl-like safe subset')
    benchmark = sub.add_parser('benchmark', help='measure the offline cleaning corpus')
    benchmark.add_argument('--json', action='store_true')
    benchmark.add_argument('--corpus', type=Path)
    benchmark.add_argument('--contribution', action='store_true',
                           help='measure what each detection part contributes per injection type; owner only')
    benchmark.add_argument('--set', type=Path, action='append', metavar='PATH',
                           help='with --contribution: also measure this set (folder, .json or .jsonl); repeatable')
    benchmark.add_argument('--html', type=Path, metavar='PATH', help='with --contribution: write the HTML report here')
    sub.add_parser('init', help='create absent example policy files')
    check = sub.add_parser('doctor', help='read-only structural diagnostics; never prints values')
    check.add_argument('--json', action='store_true', help='redacted report and check results as JSON')
    check.add_argument('--client', choices=('claude', 'codex'))
    check.add_argument('--scope', choices=('user', 'project'), default='user')
    status = sub.add_parser('status', help='read-only doctor alias')
    status.add_argument('--json', action='store_true')
    status.add_argument('--client', choices=('claude', 'codex'))
    status.add_argument('--scope', choices=('user', 'project'), default='user')
    setup = sub.add_parser('install', help='preview client configuration, or apply with backups')
    setup.add_argument('--client', choices=('claude', 'codex'), required=True)
    setup.add_argument('--scope', choices=('user', 'project'), default='user')
    setup.add_argument('--apply', action='store_true')
    setup.add_argument('--replace', action='store_true')
    setup.add_argument('--adopt', action='store_true', help='adopt recognized legacy registrations')
    wizard = sub.add_parser('setup', help='guided tightening-only setup')
    wizard.add_argument('--client', choices=('claude', 'codex'), action='append')
    wizard.add_argument('--scope', choices=('user', 'project'))
    wizard.add_argument('--preset', type=_preset_arg, metavar='{standard,lockdown,custom}',
                        help='"custom ITEMS" is also accepted, e.g. "custom guard-lock,paths"')
    wizard.add_argument('--custom', type=_custom_arg, action='append', metavar='ITEMS',
                        help='with --preset custom: comma-separated ' + ','.join(_CUSTOM_ITEMS) + '; repeatable')
    wizard.add_argument('--apply', action='store_true')
    config = sub.add_parser('configure', help='tighten or hand off to the owner editor')
    config.add_argument('--setting', choices=tuple(_COSTS))
    config.add_argument('--loosen', action='store_true')
    config.add_argument('--open-editor', action='store_true')
    tight = sub.add_parser('tighten', help='apply an allowlisted tightening')
    tight.add_argument('setting', choices=(*_TIGHTEN, 'blocked-domain'))
    tight.add_argument('domain', nargs='?')
    remove = sub.add_parser('uninstall', help='preview owned removals and conflicts')
    remove.add_argument('--client', choices=('claude', 'codex'))
    remove.add_argument('--scope', choices=('user', 'project'), default='user')
    remove.add_argument('--apply', action='store_true')
    window = sub.add_parser('settings', help='open the settings window in your browser; owner only')
    window.add_argument('--project', metavar='PATH', help='also offer project-scope set-up for this folder')
    sub.add_parser('call', help='one published JSON call (capabilities, status) on standard input')
    failures = sub.add_parser('search-failures', help='read-only local search failure tally; owner only')
    failures.add_argument('--json', action='store_true')
    failures.add_argument('--recent', type=_recent_arg, metavar='N', help='also show the N newest rows')
    args = parser.parse_args(argv)
    if args.action == 'settings':
        # Imported here so the other commands never load the window's server.
        from siftfetch import settings_ui
        return settings_ui.main([] if args.project is None else ['--project', args.project])
    if args.action == 'benchmark' and (args.contribution or args.set or args.html):
        if not args.contribution:
            benchmark.error('--set and --html require --contribution')
        return _contribution(args)
    if args.action == 'benchmark':
        from siftfetch.benchmark import run, _report
        try:
            result = run(args.corpus)
        except (ValueError, OSError, KeyError, TypeError):
            print('ERROR: corpus missing or malformed; provide --corpus DIR.', file=sys.stderr)
            return 2
        print(json.dumps(result, ensure_ascii=True) if args.json else _report(result))
        return 0
    try:
        if args.action == 'init':
            return initialize()
        if args.action in ('doctor', 'status'):
            return doctor(args.client, args.scope, json_output=args.json)
        if args.action == 'search-failures':
            return search_failures_report(args.json, args.recent)
        if args.action == 'setup':
            preset = args.preset
            if args.custom:
                if preset is None or not preset.startswith('custom'):
                    wizard.error('--custom requires --preset custom')
                items = preset.removeprefix('custom').strip().split(',') + [i for g in args.custom for i in g]
                preset = 'custom ' + ','.join(dict.fromkeys(i for i in items if i))
            supplied = (args.client is not None, args.scope is not None, preset is not None)
            if (any(supplied) or args.apply) and not all(supplied):
                raise ValueError('noninteractive setup requires client, scope and preset')
            return globals()['setup'](args.client, args.scope, preset, args.apply)
        if args.action == 'configure':
            return configure(args.setting, loosen=args.loosen, editor=args.open_editor)
        if args.action == 'tighten':
            if (args.setting == 'blocked-domain') != (args.domain is not None):
                raise ValueError('domain argument required only for blocked-domain')
            result = management.tighten(_tightening_change(args.setting, args.domain))
            print(json.dumps(result))
            return 0 if result['ok'] else 2
        if args.action == 'uninstall':
            return uninstall(args.client, args.scope, args.apply)
        return install(args.client, args.scope, args.apply, replace=args.replace, adopt=args.adopt)
    except (ValueError, OSError) as exc:
        # No raw OS/parser messages: these can include private paths or values.
        # Fixed, value-free messages only; none of these echo input or paths.
        if str(exc).startswith(('Cannot adopt:', 'invalid setup selection:')) or str(exc) in {
            'existing siftfetch hook differs; owner must reconcile it manually',
            'existing siftfetch server differs; owner must reconcile it manually',
            'existing siftfetch settings differ; owner must reconcile it manually',
            'noninteractive setup requires client, scope and preset',
            'CLAUDE_CONFIG_DIR must be an absolute path',
            'CODEX_HOME must be an absolute path',
            _CODEX_PROJECT,
        }:
            print('ERROR: ' + str(exc), file=sys.stderr)
            return 2
        print('ERROR: unsafe path, conflicting or malformed settings, or write failure. '
              'Owner: inspect settings locally, retain backups, repair structure and retry.', file=sys.stderr)
        return 2
