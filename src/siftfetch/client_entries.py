"""SiftFetch's own entries in an app's settings files, recognised by what they run.

The settings window replaces or removes exactly these after the owner's Yes in a
native confirmation (D-22, vision S-3); `install --replace` and `uninstall` use the
same recognition. Every other tool's entries are kept: JSON files are written
back from the parsed document with every other value equal, TOML files are
edited in place, and a TOML layout that can't be edited in place is rewritten
whole only when the owner chose that in the review. After a write the file is
read back; if anything but SiftFetch's entries differs, the original is restored.
"""
import copy
from datetime import datetime
import json
import os
from pathlib import Path
import re
import shlex
import tomllib

from siftfetch import egress_policy as policy
from siftfetch import management

_HOOK_LAUNCHERS = {'siftfetch-hook', 'siftfetch-hook.exe'}
_SERVER_LAUNCHERS = {'siftfetch-server', 'siftfetch-server.exe'}
_WEB_SEARCH_PRIORS = ('disabled', 'cached', 'indexed', 'live')
BOM = '﻿'


class Refusal(ValueError):
    """One specific reason an action can't go ahead: a code, the file it is about
    (a Path or None) and, for a shape problem, the part of the file by its role."""

    def __init__(self, code, path=None, part=None):
        super().__init__(code)
        self.code, self.path, self.part = code, path, part


# --- recognition ---------------------------------------------------------------------

def _tokens(command):
    if not isinstance(command, str) or not command.strip():
        return None
    try:
        return [t.strip('"\'') for t in shlex.split(command, posix=False)]
    except ValueError:
        return None


def _program_name(program):
    return program.replace('\\', '/').rsplit('/', 1)[-1].lower() if isinstance(program, str) else ''


def runs_hook(handler):
    """True for a hook handler that runs SiftFetch's hook in any form a version wrote:
    an interpreter with options and -m siftfetch.hook (quoted or not, any path or
    ${VARIABLE}), or the siftfetch-hook launcher, with or without --deny."""
    from siftfetch.cli import _module_interpreter
    if not isinstance(handler, dict):
        return False
    tokens = _tokens(handler.get('command'))
    if not tokens:
        return False
    return _module_interpreter(tokens, 'siftfetch.hook') is not None or _program_name(tokens[0]) in _HOOK_LAUNCHERS


def runs_server(entry):
    """True for an MCP server entry that runs SiftFetch's server: an interpreter with
    -m siftfetch.server, or the siftfetch-server launcher; extra keys (env, cwd) allowed."""
    from siftfetch.cli import _module_interpreter
    if not isinstance(entry, dict) or not isinstance(entry.get('command'), str):
        return False
    args = entry.get('args', [])
    if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
        return False
    tokens = [entry['command'], *args]
    if not args and ' ' in entry['command'].strip():
        tokens = _tokens(entry['command']) or tokens
    return _module_interpreter(tokens, 'siftfetch.server') is not None or _program_name(tokens[0]) in _SERVER_LAUNCHERS


def _policy_rules(home):
    from siftfetch.cli import _entries
    _, _, deny = _entries('claude', home)
    return [rule for rule in deny if rule.endswith('/**)')]


def guards_policy_folder(rule, home):
    """True for a deny rule that names SiftFetch's own settings folder, in any spelling
    a version wrote: plain, // anchored, ~/ relative, backslashes, /* or /** or none."""
    from siftfetch.cli import _deny_equivalent
    if not isinstance(rule, str):
        return False
    match = re.fullmatch(r'(Read|Edit)\((.+?)(?:[/\\]\*\*?)?\)', rule.strip())
    if not match:
        return False
    spelled = f'{match[1]}({match[2]}/**)'
    return any(_deny_equivalent(spelled, wanted, home) for wanted in _policy_rules(home))


def canonical_deny(rule, client, home):
    """True for a deny rule this version writes (or an equivalent spelling)."""
    from siftfetch.cli import _deny_equivalent, _entries
    if client != 'claude' or not isinstance(rule, str):
        return False
    _, _, deny = _entries('claude', home)
    return any(_deny_equivalent(rule, wanted, home) for wanted in deny)


def strip(client, document, home, *, rules=True):
    """(document without SiftFetch's entries, counts, server extras).

    Removes hook handlers that run SiftFetch's hook (a hook group that held only
    those goes; one shared with another tool keeps the other handlers), MCP
    servers that run SiftFetch's server, and, when rules, deny rules naming
    SiftFetch's settings folder. Other entries, shapes it can't read included,
    are left exactly as they are. extras holds keys such as env or cwd from a
    removed SiftFetch server entry, so a replacement keeps them.
    """
    result = copy.deepcopy(document)
    counts = {'hooks': 0, 'servers': 0, 'rules': 0}
    extras = {}
    hooks = result.get('hooks')
    if isinstance(hooks, dict):
        for event in list(hooks):
            groups = hooks[event]
            if not isinstance(groups, list):
                continue
            kept = []
            for group in groups:
                handlers = group.get('hooks') if isinstance(group, dict) else None
                if not isinstance(handlers, list):
                    kept.append(group)
                    continue
                others = [h for h in handlers if not runs_hook(h)]
                counts['hooks'] += len(handlers) - len(others)
                if len(others) == len(handlers):
                    kept.append(group)
                elif others:
                    kept.append({**group, 'hooks': others})
            hooks[event] = kept
            if groups and not kept:
                del hooks[event]
        if document.get('hooks') and not hooks:
            del result['hooks']
    for key in ('mcpServers', 'mcp_servers'):
        servers = result.get(key)
        if not isinstance(servers, dict):
            continue
        for name in list(servers):
            if runs_server(servers[name]) or (name == 'siftfetch' and isinstance(servers[name], dict)):
                # Keys such as type ("stdio", which Claude Code's own `mcp add` writes), env or cwd.
                extras.update({k: v for k, v in servers[name].items() if k not in ('command', 'args')}
                              if name == 'siftfetch' or not extras else {})
                del servers[name]
                counts['servers'] += 1
        if document.get(key) and not servers:
            del result[key]
    permissions = result.get('permissions')
    if rules and isinstance(permissions, dict) and isinstance(permissions.get('deny'), list):
        deny = permissions['deny']
        kept = [rule for rule in deny if not guards_policy_folder(rule, home)]
        counts['rules'] += len(deny) - len(kept)
        permissions['deny'] = kept
        if deny and not kept:
            del permissions['deny']
            if not permissions:
                del result['permissions']
    return result, counts, extras


def _pruned(value):
    if isinstance(value, dict):
        pruned = {k: _pruned(v) for k, v in value.items()}
        return {k: v for k, v in pruned.items() if v not in ({}, [])}
    if isinstance(value, list):
        return [_pruned(v) for v in value]
    return value


def foreign(client, document, home):
    """Everything in a document that isn't SiftFetch's: the values a write must keep."""
    others, _, _ = strip(client, document, home)
    permissions = others.get('permissions')
    if isinstance(permissions, dict) and isinstance(permissions.get('deny'), list):
        permissions['deny'] = [r for r in permissions['deny'] if not canonical_deny(r, client, home)]
    if client == 'codex':
        others.pop('web_search', None)
    return _pruned(others)


# --- files ---------------------------------------------------------------------------

def read(path):
    """(raw bytes or None, parsed document). Refusal for a link, an unreadable file,
    text that isn't JSON or TOML, or a document that isn't an object/table."""
    from siftfetch.cli import _safe_path
    try:
        _safe_path(path)
    except ValueError:
        raise Refusal('file-link', path) from None
    if not path.exists():
        return None, {}
    if path.is_dir():
        raise Refusal('file-unreadable', path)
    try:
        raw = path.read_bytes()
    except OSError:
        raise Refusal('file-unreadable', path) from None
    toml = path.suffix == '.toml'
    try:
        text = raw.decode('utf-8-sig')
    except UnicodeDecodeError:
        raise Refusal('file-not-toml' if toml else 'file-not-json', path) from None
    if not text.strip():
        return raw, {}
    try:
        value = tomllib.loads(text) if toml else json.loads(text)
    except ValueError:
        raise Refusal('file-not-toml' if toml else 'file-not-json', path) from None
    if not isinstance(value, dict):
        raise Refusal('file-shape', path, 'the whole file (it must be an object)')
    return raw, value


def dump_toml(document):
    """A whole TOML document for the confirmed rewrite: every value kept, comments and
    layout not. Verified by parsing it back."""
    from siftfetch.cli import _toml_value
    key = management._toml_key
    lines = []

    def is_table(value):
        return isinstance(value, dict)

    def is_array_of_tables(value):
        return isinstance(value, list) and value and all(isinstance(v, dict) for v in value)

    def body(table, prefix):
        for name, value in table.items():
            if not is_table(value) and not is_array_of_tables(value):
                lines.append(key(name) + ' = ' + _toml_value(value))
        for name, value in table.items():
            path = prefix + [key(name)]
            if is_table(value):
                lines.append('')
                lines.append('[' + '.'.join(path) + ']')
                body(value, path)
            elif is_array_of_tables(value):
                for item in value:
                    lines.append('')
                    lines.append('[[' + '.'.join(path) + ']]')
                    body(item, path)

    body(document, [])
    text = '\n'.join(lines).lstrip('\n') + '\n'
    if tomllib.loads(text) != document:
        raise Refusal('rewrite-failed')
    return text


def encode(path, raw, document, *, rewrite=False):
    """(text, needs_rewrite). TOML is edited in place; when its layout can't be,
    needs_rewrite is True and text is the whole-file rewrite (used only if rewrite)."""
    bom = BOM if raw is not None and raw.startswith(BOM.encode('utf-8')) else ''
    if path.suffix != '.toml':
        return bom + json.dumps(document, ensure_ascii=False, indent=2) + '\n', False
    original = (raw or b'').decode('utf-8-sig')
    if not original.strip():
        return dump_toml(document) if document else '', False
    try:
        return bom + management.edit_toml(original, document), False
    except Exception:
        return bom + dump_toml(document), True


def _parse_text(path, text):
    text = text.removeprefix(BOM)
    if not text.strip():
        return {}
    return tomllib.loads(text) if path.suffix == '.toml' else json.loads(text)


def backups(path):
    """SiftFetch's backups of one file, newest first, that still parse: [(Path, datetime)]."""
    found = []
    try:
        candidates = list(path.parent.glob(path.name + '.siftfetch-backup-*'))
    except OSError:
        return []
    for candidate in candidates:
        if not re.fullmatch(re.escape(path.name) + r'\.siftfetch-backup-[0-9a-f]{32}', candidate.name):
            continue
        try:
            _parse_text(path, candidate.read_bytes().decode('utf-8'))
            found.append((candidate, datetime.fromtimestamp(candidate.stat().st_mtime)))
        except (ValueError, OSError, UnicodeDecodeError):
            continue
    return sorted(found, key=lambda item: item[1], reverse=True)


def write(changes):
    """Write [(path, raw, text, expected)] after re-checking every snapshot; each changed
    file gets a backup. Each written file is read back and must equal expected;
    otherwise every file written here is put back and Refusal('verify-failed').
    Returns one backup path (or None for a new file) per change."""
    from siftfetch.cli import _safe_path
    for path, raw, _, _ in changes:
        _safe_path(path)
        if (path.read_bytes() if path.exists() else None) != raw:
            raise Refusal('client-changed', path)
        if path.exists() and not os.access(path, os.W_OK):
            raise Refusal('file-read-only', path)
    written, saved = [], []
    try:
        for path, raw, text, expected in changes:
            try:
                backup = management.atomic_write(path, text, raw)
            except ValueError as exc:
                if 'settings changed' in str(exc):
                    raise Refusal('client-changed', path) from None
                raise Refusal('file-link', path) from None
            except OSError:
                raise Refusal('file-read-only' if path.exists() and not os.access(path, os.W_OK)
                              else 'write-failed', path) from None
            written.append((path, raw, text))
            saved.append(backup)
            try:
                back = _parse_text(path, path.read_bytes().decode('utf-8'))
            except (ValueError, OSError, UnicodeDecodeError):
                back = None
            if back is None or management._without_empty_tables(back) != management._without_empty_tables(expected):
                raise Refusal('verify-failed', path)
    except Refusal:
        for path, raw, text in reversed(written):
            try:
                if raw is None:
                    path.unlink(missing_ok=True)
                else:
                    management.atomic_write(path, raw.decode('utf-8'), text.encode('utf-8'), backup=False)
            except (ValueError, OSError):
                pass
        raise
    return saved


def make_writable(path):
    """Clear a file's read-only setting (the owner confirmed it in a native dialog)."""
    import stat
    from siftfetch.cli import _safe_path
    try:
        _safe_path(path)
    except ValueError:
        raise Refusal('file-link', path) from None
    try:
        os.chmod(path, path.stat().st_mode | stat.S_IWRITE | stat.S_IWUSR)
    except OSError:
        raise Refusal('write-failed', path) from None


def _writable_check(changes, writable_ok):
    """Refuse at planning time when a file to change is read-only, unless the owner
    chose to make that file writable first."""
    allowed = {Path(p).absolute() for p in writable_ok}
    for path, raw, _, _ in changes:
        if raw is not None and path.exists() and not os.access(path, os.W_OK) and path.absolute() not in allowed:
            raise Refusal('file-read-only', path)


def restore(path, backup):
    """Put a SiftFetch backup back in place of the file; the current file, which may not
    parse at all, is backed up first."""
    from siftfetch.cli import _safe_path
    try:
        _safe_path(path)
        _safe_path(backup)
    except ValueError:
        raise Refusal('file-link', path) from None
    try:
        raw = path.read_bytes() if path.exists() else None
        text = backup.read_bytes().decode('utf-8')
    except (OSError, UnicodeDecodeError):
        raise Refusal('file-unreadable', path) from None
    expected = _parse_text(path, text)
    write([(path, raw, text, expected)])


# --- plans ---------------------------------------------------------------------------

class Plan:
    """What replacing or removing SiftFetch in one app would write."""

    def __init__(self):
        self.changes = []        # (path, raw, text, expected)
        self.rewrite = []        # paths whose TOML layout needs the whole-file rewrite
        self.counts = {'hooks': 0, 'servers': 0, 'rules': 0}
        self.kept = []           # plain words for what stays
        self.conflicts = []      # recorded entries changed since SiftFetch wrote them (left as they are)
        self.records = []        # (tx, item) receipt records this action ends
        self.journal = None      # the receipt data, or None when it can't be read
        self.record_problem = None  # 'record-unreadable' or 'record-interrupted'
        self.receipt_tx = None   # the new transaction a replace records


def _journal(client, scope, targets):
    """(data or None, records for these files, problem)."""
    from siftfetch import receipt
    try:
        data = receipt.load()
    except (ValueError, OSError, TypeError, KeyError):
        return None, [], 'record-unreadable'
    names = {str(path.absolute()) for path in targets}
    records = [(tx, item) for tx in reversed(data['transactions'])
               if tx['client'] == client and tx['scope'] == scope and tx['state'] in ('complete', 'pending')
               for item in tx['files'] if item['file'] in names]
    problem = 'record-interrupted' if any(tx['state'] == 'pending' for tx, _ in records) else None
    return data, records, problem


def _reverted(document, path, records, conflicts=None):
    """The document with the receipt's owned entries taken out (scalars restored).
    Owned deny rules or settings changed since they were written stay, and are
    added to conflicts; changed hooks and servers are caught by strip()."""
    from siftfetch import receipt
    result = document
    for hooks in (False, True):
        for _, item in records:
            if item['file'] == str(path.absolute()):
                result, problems = receipt.revert(result, item, hooks=hooks)
                if conflicts is not None:
                    conflicts.extend(p for p in problems if not p.startswith(('hooks', 'mcpServers', 'mcp_servers')))
    return result


def plan_remove(client, scope, *, home=None, project=None, rewrite=False, writable_ok=()):
    """Plan removing SiftFetch from one app: entries the install record owns, then every
    remaining entry that runs SiftFetch, from every file the app reads."""
    from siftfetch.cli import _owned_targets
    targets = _owned_targets(client, scope, home, project)
    _inside_policy(targets)
    plan = Plan()
    plan.journal, plan.records, plan.record_problem = _journal(client, scope, targets)
    home = home if home is not None else Path.home()
    for path in targets:
        raw, before = read(path)
        after = _reverted(before, path, [r for r in plan.records if r[0]['state'] == 'complete'], plan.conflicts)
        after, counts, _ = strip(client, after, home)
        for name in counts:
            plan.counts[name] += counts[name]
        if after == before:
            continue
        _check_foreign(client, before, after, home, path)
        text, needs = encode(path, raw, after)
        if needs:
            plan.rewrite.append(path)
        plan.changes.append((path, raw, text, after))
    _writable_check(plan.changes, writable_ok)
    if not any(tx['state'] == 'complete' for tx, _ in plan.records):
        plan.kept.append("Deny rules for the app's own web tools and .env files, and Codex's web_search setting, "
                         "stay as they are: without an install record SiftFetch can't tell whether it added them.")
    return plan


def plan_replace(client, scope, *, home=None, project=None, rewrite=False, writable_ok=()):
    """Plan replacing SiftFetch's entries in one app with the ones this version writes."""
    from siftfetch import receipt
    from siftfetch.cli import _PROJECT_PYTHON, _entries, _owned_targets, _targets
    targets = _owned_targets(client, scope, home, project)
    _inside_policy(targets)
    installs = _targets(client, scope, home, project)
    plan = Plan()
    plan.journal, plan.records, plan.record_problem = _journal(client, scope, targets)
    user_home = home if home is not None else Path.home()
    hooks, server, deny = _entries(client, home)
    if scope == 'project':
        server = {**server, 'command': _PROJECT_PYTHON}
    documents, stripped, ownership, extras_all = [], [], [], {}
    for path in targets:
        raw, before = read(path)
        after, counts, extras = strip(client, before, user_home, rules=False)
        for name in counts:
            plan.counts[name] += counts[name]
        extras_all.update(extras)
        documents.append((path, raw, before))
        stripped.append(after)
        owned = _reverted(after, path, [r for r in plan.records if r[0]['state'] == 'complete'])
        if owned.get('web_search') not in (None, *_WEB_SEARCH_PRIORS):
            owned.pop('web_search', None)  # A prior the install record can't hold.
        ownership.append(owned)
    hook_doc = 0 if client == 'claude' else 1
    server_doc = 1 if client == 'claude' else 0
    target = stripped[hook_doc]
    if 'hooks' in target and not isinstance(target['hooks'], dict):
        raise Refusal('file-shape', installs[hook_doc], 'its hooks section (it must be an object)')
    for event, entries in hooks.items():
        groups = target.setdefault('hooks', {}).setdefault(event, [])
        if not isinstance(groups, list):
            raise Refusal('file-shape', installs[hook_doc], f'its {event} hooks (they must be a list)')
        groups.extend(copy.deepcopy(entries))
    servers_key = 'mcpServers' if client == 'claude' else 'mcp_servers'
    holder = stripped[server_doc]
    if servers_key in holder and not isinstance(holder[servers_key], dict):
        raise Refusal('file-shape', installs[server_doc], 'its MCP servers section (it must be an object)')
    holder.setdefault(servers_key, {})['siftfetch'] = {**extras_all, **server}
    if client == 'claude':
        permissions = stripped[0].setdefault('permissions', {})
        if not isinstance(permissions, dict) or not isinstance(permissions.setdefault('deny', []), list):
            raise Refusal('file-shape', installs[0], 'its permissions deny list (it must be a list)')
        permissions['deny'] += [rule for rule in deny if rule not in permissions['deny']]
    else:
        stripped[0]['web_search'] = 'disabled'
    files = []
    for (path, raw, before), after, owned in zip(documents, stripped, ownership):
        if after == before:
            continue
        _check_foreign(client, before, after, user_home, path)
        text, needs = encode(path, raw, after)
        if needs:
            plan.rewrite.append(path)
        plan.changes.append((path, raw, text, after))
    _writable_check(plan.changes, writable_ok)
    plan.receipt_tx = {'state': 'pending', 'client': client, 'scope': scope, 'files': [
        dict(zip(('edits', 'containers'), receipt.edits(owned, after)), file=str(path.absolute()), state='pending',
             backup=None)
        for (path, _, _), after, owned in zip(documents, stripped, ownership) if path in installs]}
    return plan


def _inside_policy(targets):
    base = policy.policy_dir().absolute()
    for path in targets:
        if path.absolute().is_relative_to(base):
            raise Refusal('inside-policy-folder', path)


def _check_foreign(client, before, after, home, path):
    if foreign(client, before, home) != foreign(client, after, home):
        raise Refusal('verify-failed', path)


def apply(plan, *, removing):
    """Write a plan made by plan_remove or plan_replace. The record is updated around the
    writes: the records it ends become removed, and a replace records what it wrote."""
    from siftfetch import receipt
    if plan.rewrite and not getattr(plan, 'rewrite_chosen', False):
        raise Refusal('rewrite-needed', plan.rewrite[0])
    data = plan.journal
    recording = data is not None and not removing and plan.receipt_tx and plan.receipt_tx['files']
    if recording:
        # Intent first, as install does: a pending record is never replayed.
        data['transactions'].append(plan.receipt_tx)
        receipt.save(data)
    try:
        saved = write(plan.changes)
    except Refusal:
        if recording:
            data['transactions'].remove(plan.receipt_tx)
            receipt.save(data)
        raise
    if data is not None:
        for tx, _ in plan.records:
            tx['state'] = 'removed'
        if recording:
            by_file = {str(change[0].absolute()): backup for change, backup in zip(plan.changes, saved)}
            for item in plan.receipt_tx['files']:
                item['state'] = 'complete'
                item['backup'] = by_file.get(item['file'])
            plan.receipt_tx['state'] = 'complete'
        if plan.records or recording:
            receipt.save(data)
    return saved
