"""The settings window's model: toggle catalogue, state, level, plans and owner steps.

Every write goes through the reused writers: ``management.tighten`` and
``management.loosen``, ``cli.initialize``, ``cli.install`` (``replace`` too),
``cli.uninstall_write`` and the ``shortcuts`` module. A raise or a registration
is applied after the page's review. A weakening, a removal or a replaced entry
is applied only after a native operating-system dialog, raised by this process
through the injected confirmer, returned Yes; the request cannot skip, answer or
word that dialog. With no confirmer, or none that can show a dialog, such a
change is returned as an owner step instead. This module opens no file for writing.

Every returned structure holds fixed words, option names, counts and booleans.
Protected values, blocked sites, allowances, client file contents, exception or
OS text never appear; the one path returned is the policy file an owner step
names, as the design allows, in its home-relative form (never the account name). A host the owner adds is validated and kept only
in the in-memory plan.
"""
from __future__ import annotations

import contextlib
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import sys
import threading

from siftfetch import cli, client_entries, egress_policy as policy, management, receipt, settings_source, shortcuts, tools

# --- fixed text -----------------------------------------------------------------

# Every "what to do" names a step that works from where the person is. Reloading
# the page never does: the session lives only in the open tab's memory.
_START_AGAIN = 'Close this tab, then open SiftFetch settings again.'
# The page's button for a change the window won't write is named "How to change it yourself".
_YOURSELF = 'Choose How to change it yourself.'
_NOTHING_HERE = 'Nothing to change here.'
ERRORS = {
    'policy-unreadable': ("SiftFetch can't read its settings file, so web access through SiftFetch is blocked "
                          "until it is fixed.",
                          "Choose Open in editor, fix the setting the details name, save, then choose Check again."),
    'identifiers-missing': ("There is no protected-values file, so web access through SiftFetch is blocked.",
                            "Choose Go to Set up, or Create the missing files: either adds only the files that "
                            "are missing and changes none that exist."),
    'refused-not-tightening': ("SiftFetch couldn't confirm that this change only makes protection stronger, so "
                               "nothing was written.",
                               "Choose Check again. If it happens again, SiftFetch's settings file is laid out in a "
                               "way it can't edit in place; the details name the cause."),
    'partial-write': ("Some files were written before a failure. Backups were kept.",
                      "Run checks to see what changed, and keep the backups."),
    'write-failed': ("A file could not be written (unsafe path, link or disk error). Nothing changed.",
                     "Check that the folder exists and you can save files in it, then choose Apply again."),
    'client-changed': ("Claude Code changed its settings file while SiftFetch was writing.",
                       "Close Claude Code completely, then choose Apply again."),
    'client-malformed': ("An app's settings file isn't valid, so nothing was written.",
                         "Repair the file or restore it from its backup, then try again."),
    'entry-differs': ("SiftFetch's entry in the app's settings differs from the one this version writes "
                      "(an older install, or an edit by hand).",
                      "Choose Replace SiftFetch's entry. A system confirmation window asks you first, and a "
                      "backup of the file is kept."),
    'client-layout': ("An app's settings file is laid out in a way SiftFetch can't edit in place.",
                      'Choose Rewrite this file: your settings are kept, comments and layout in it are not; a backup '
                      'is saved first.'),
    'policy-layout': ("SiftFetch's own settings file is laid out in a way SiftFetch can't edit in place.",
                      'Choose Rewrite this file: your settings are kept, comments and layout in it are not; a backup '
                      'is saved first.'),
    'reveal-unavailable': ("This window can't open a file manager here.",
                           'The problem above names the file and its folder.'),
    'reveal-failed': ("The file manager didn't open.", 'The problem above names the file and its folder.'),
    'file-link': ("An app's settings file is a link or junction, so SiftFetch won't write through it.",
                  "Replace the link with the file it points to, then choose Check again."),
    'file-unreadable': ("SiftFetch can't open an app's settings file.",
                        "Close any program that has the file open, then choose Check again."),
    'file-not-json': ("An app's settings file isn't valid JSON, so the app can't read it either.",
                      'Choose Restore the backup when one is offered; otherwise correct the file, then choose Check '
                      'again.'),
    'file-not-toml': ("An app's settings file isn't valid TOML, so the app can't read it either.",
                      'Choose Restore the backup when one is offered; otherwise correct the file, then choose Check '
                      'again.'),
    'file-shape': ("Part of an app's settings file isn't the kind of value the app expects, so SiftFetch can't add "
                   'its entry without replacing it.', 'Correct the part the problem names, then choose Check again.'),
    'file-read-only': ("An app's settings file is read-only, so SiftFetch can't change it.",
                       "Clear Read-only in the file's Properties, then choose Check again."),
    'verify-failed': ("SiftFetch read the file back and found a setting it didn't mean to change, so it put the "
                      'file back as it was. Nothing was changed.',
                      'Choose Check again. The details name the file, so you can report it.'),
    'rewrite-failed': ("SiftFetch couldn't rewrite the file with every setting kept, so nothing was changed.",
                       'Choose Check again. The details name the file, so you can report it.'),
    'inside-policy-folder': ("An app's settings file is inside SiftFetch's own settings folder, which SiftFetch "
                             'never writes for an app.',
                             'Point CLAUDE_CONFIG_DIR or CODEX_HOME somewhere else, then open SiftFetch settings '
                             'again.'),
    'confirmation-declined': ("You answered No (or Cancel) in the system confirmation window, so nothing was "
                              "changed.", "Nothing more to do. To make the change, choose it again and answer Yes."),
    'confirmation-timeout': ("The system confirmation window got no answer within 2 minutes, so nothing was "
                             "changed.", "Choose the change again, and answer the confirmation window when it "
                                         "appears."),
    'confirmation-unavailable': ("No system confirmation window can be shown here (no desktop, or the dialog "
                                 "tool is missing), so nothing was changed.",
                                 "Make the change yourself with the steps shown."),
    'confirmation-failed': ("The system confirmation window failed to open, so nothing was changed.",
                            "Make the change yourself with the steps shown."),
    'apply-busy': ("Another change is waiting for its system confirmation window, so this one was not applied.",
                   "Answer the open confirmation window first, then choose Apply again."),
    'picker-unavailable': ("No folder picker can be shown here.",
                           "Start the window for one project instead, with the command shown."),
    'project-refused': ("That folder can't be used as a project here.",
                        "Choose a regular folder outside SiftFetch's settings folder."),
    'shortcut-failed': ("The shortcut could not be written.",
                        "Check that you can save files in your Start Menu or applications folder, then try again."),
    'temporary-python': ("SiftFetch is running from a temporary Python, so it can't set itself up in an app.",
                         "Install SiftFetch with pipx or uv tool install, then open SiftFetch settings again."),
    'config-dir-relative': ("CLAUDE_CONFIG_DIR or CODEX_HOME is set to a relative path.",
                            "Make it an absolute path, then open SiftFetch settings again."),
    'value-checks-off-by-config': ("Checks for your private values are turned off in your settings file.",
                                   "Turn them on under Your private values; that makes protection stronger."),
    'value-checks-off-by-environment': ("SIFTFETCH_ENABLED=0 is set where this window started, which turns "
                                        "private-value checks off.",
                                        "Remove it from the environment that starts your apps. This window never "
                                        "changes it."),
    'suite-manifest-unreadable': ("The security-suite manifest (~/.agent-security-suite/manifest.json) can't be "
                                  "read, so these settings are read-only and checked web access is blocked.",
                                  "If you installed a security suite, repair or reinstall it. If you didn't, "
                                  "rename that file in File Explorer. Then choose Check again."),
    'suite-settings-unsupported': ("Your security suite manages these settings, and this SiftFetch version can't "
                                   "read them.", "Update SiftFetch, then change these settings in your security "
                                                 "suite."),
    'editor-failed': ("The editor didn't start.", "Open the file shown above yourself."),
    'session-ended': ("The session ended: the window was closed, sat idle for 15 minutes, or this tab has no "
                      "valid session.", _START_AGAIN + ' Reloading this tab does not bring the session back.'),
    'bad-request': ("The page sent a request the settings window refuses.", _START_AGAIN),
}

_CLIENT_NAMES = {'claude': 'Claude Code', 'codex': 'Codex'}


def _display_path(path):
    """The path as the owner-step dialog shows it: ~\\... under the home folder,
    %USERPROFILE%\\... under the profile, so the account name never appears."""
    path = Path(path)
    for base, label in ((Path.home(), '~'), (os.environ.get('USERPROFILE'), '%USERPROFILE%')):
        if not base:
            continue
        try:
            return os.path.join(label, path.relative_to(Path(base)))
        except ValueError:
            continue
    return str(path)


def error(code, client=None):
    """``{code, words, what_to_do}`` from fixed text; unknown codes become bad-request."""
    if code not in ERRORS:
        code = 'bad-request'
    words, what = ERRORS[code]
    return {'code': code, 'words': words, 'what_to_do': what}


def python_command(module, *args):
    """A command that runs with this window's own Python, for the few steps the
    window can't take. The siftfetch launcher may not be on PATH, so the
    interpreter is named; under the home folder it is written from $HOME, so
    the account name never appears. PowerShell form on Windows, sh elsewhere."""
    executable = Path(sys.executable)
    try:
        shown = '$HOME' + os.sep + str(executable.relative_to(Path.home()))
    except ValueError:
        shown = str(executable)
    words = ' '.join(['-m', module, *args])
    return ('& "' + shown + '" ' + words) if os.name == 'nt' else ('"' + shown + '" ' + words)


_COMMAND_NOTE = ('This runs SiftFetch with the Python this window uses. Type it in '
                 + ('PowerShell.' if os.name == 'nt' else 'a terminal.'))


GROUPS = (
    {'id': 'web-routing', 'title': 'How your agents reach the web', 'owner_now': 'siftfetch',
     'owner_later': 'siftfetch'},
    {'id': 'content-labels', 'title': 'Warnings inside web pages', 'owner_now': 'siftfetch',
     'owner_later': 'siftfetch'},
    {'id': 'request-safety', 'title': 'Sites and logins', 'owner_now': 'siftfetch', 'owner_later': 'siftfetch'},
    {'id': 'private-values', 'title': 'Your private values', 'owner_now': 'siftfetch',
     'owner_later': 'privatedataguard'},
    {'id': 'agent-lockdown', 'title': 'Keep agents from changing SiftFetch', 'owner_now': 'siftfetch',
     'owner_later': 'product'},
)
_OWNER_LATER = {group['id']: group['owner_later'] for group in GROUPS}

_ON_OFF = {True: 'On', False: 'Off'}

# kind: client, choice, switch, add or unavailable. rank orders protection
# (higher is stricter); raises maps each value the window may write to its
# cli._TIGHTEN name (T12 uses the setup "custom paths" item). lowers maps the
# current value to the cli._COSTS entry whose replacement text an owner step shows.
_SPECS = {
    'T1': {'group': 'web-routing', 'kind': 'client', 'client': 'claude',
           'label': "Route Claude Code's web access through SiftFetch",
           'protects': ('The agent reading web pages without SiftFetch checking them first (WebFetch, WebSearch '
                        'and similar tools)'),
           'short': 'Claude Code routing'},
    'T2': {'group': 'web-routing', 'kind': 'client', 'client': 'codex',
           'label': "Route Codex's web access through SiftFetch",
           'protects': "The agent reading web pages without SiftFetch checking them first (Codex's built-in web tools)",
           'short': 'Codex routing'},
    'T3': {'group': 'web-routing', 'kind': 'choice', 'key': 'shell_fetch', 'short': 'terminal web commands',
           'label': 'Terminal web commands: send through SiftFetch, or block',
           'protects': 'Commands such as curl or Invoke-WebRequest reading web pages without any checks',
           'options': {'off': 'Off', 'reroute': 'Send through SiftFetch', 'deny': 'Block'},
           'rank': {'off': 0, 'reroute': 1, 'deny': 2}, 'standard': 'reroute', 'lockdown': 'deny',
           'raises': {'reroute': 'shell-reroute', 'deny': 'shell-deny'},
           'lowers': {'deny': 'shell-deny', None: 'shell-reroute'}},
    'T4': {'group': 'web-routing', 'kind': 'choice', 'key': 'browser_fetch.mode', 'short': 'real-browser reads',
           'label': 'Real-browser reads', 'protects': 'A real browser opening pages, which can reach more of your network',
           'options': {'off': 'Off', 'on-wall': 'On when a page is walled', 'always-for-listed': 'Always for listed sites'},
           'rank': {'off': 1, 'on-wall': 0, 'always-for-listed': 0}, 'standard': 'off', 'lockdown': 'off',
           'raises': {'off': 'browser-off'}, 'lowers': {None: 'browser-off'}},
    'T5': {'group': 'content-labels', 'kind': 'choice', 'key': 'spotlight', 'short': 'suspicious-instruction marks',
           'label': 'Mark suspicious instructions inside pages',
           'protects': 'The agent following an instruction hidden in a web page',
           'options': {'paragraph': 'Mark paragraphs', 'words': 'Mark words', 'off': 'Off'},
           'rank': {'paragraph': 1, 'words': 1, 'off': 0}, 'standard': 'paragraph', 'lockdown': 'paragraph',
           'raises': {'paragraph': 'spotlight-on'}, 'lowers': {None: 'spotlight-on'}},
    'T6': {'group': 'content-labels', 'kind': 'choice', 'key': 'sightings', 'short': 'findings log',
           'label': 'Keep a log of suspicious instructions found',
           'protects': 'Losing the record of suspicious instructions SiftFetch found in pages',
           'options': {'on': 'On', 'off': 'Off'}, 'rank': {'on': 1, 'off': 0}, 'standard': 'on', 'lockdown': 'on',
           'raises': {'on': 'sightings-on'}, 'lowers': {None: 'sightings-on'}},
    'T7': {'group': 'request-safety', 'kind': 'add', 'key': 'blocked_domains', 'short': 'blocked sites',
           'label': 'Blocked sites', 'protects': 'Requests to destinations you chose to block',
           'lowers': {None: 'blocked-domain'}},
    'T8': {'group': 'request-safety', 'kind': 'switch', 'key': 'cookies_attended_only', 'short': 'signed-in logins',
           'label': 'Use signed-in logins only while you are present',
           'protects': "Unattended agents using your logins", 'options': _ON_OFF,
           'rank': {True: 1, False: 0}, 'standard': True, 'lockdown': True,
           'raises': {True: 'logins-attended'}, 'lowers': {None: 'logins-attended'}},
    'T9': {'group': 'private-values', 'kind': 'switch', 'key': 'enabled', 'short': 'private-value checks',
           'label': 'Check outgoing requests for your private values',
           'protects': 'The agent sending one of your private values, or a password or key, to a website',
           'options': _ON_OFF,
           'rank': {True: 1, False: 0}, 'standard': True, 'lockdown': True,
           'raises': {True: 'enabled'}, 'lowers': {None: 'enabled'}},
    'T10': {'group': 'private-values', 'kind': 'choice', 'key': 'secret_file_mode', 'short': '.env file reads',
            'label': 'Block terminal commands that read .env files',
            'protects': 'The agent showing or using the secrets kept in a .env file',
            'options': {'strict': 'Block every way of reading them', 'standard': 'Block printing them only',
                        'off': 'Off'},
            'rank': {'strict': 2, 'standard': 1, 'off': 0}, 'standard': 'strict', 'lockdown': 'strict',
            'raises': {'strict': 'secret-files'}, 'lowers': {None: 'secret-files'}},
    'T11': {'group': 'agent-lockdown', 'kind': 'switch', 'key': 'guard_lock.enabled', 'short': 'guard lock',
            'label': "Guard lock: stop agents editing SiftFetch's protection settings",
            'protects': "An agent editing settings files to switch SiftFetch's checks off", 'options': _ON_OFF,
            'rank': {True: 1, False: 0}, 'standard': False, 'lockdown': True,
            'raises': {True: 'guard-lock'}, 'lowers': {None: 'guard-lock'}},
    'T12': {'group': 'agent-lockdown', 'kind': 'switch', 'key': 'guard_lock.paths', 'short': 'install-folder lock',
            'label': "Also lock SiftFetch's install folders",
            'protects': "An agent changing SiftFetch's own program files", 'options': _ON_OFF,
            'rank': {True: 1, False: 0}, 'standard': False, 'lockdown': True,
            'raises': {True: 'custom paths'}, 'lowers': {None: 'paths'}},
    'T13': {'group': 'agent-lockdown', 'kind': 'unavailable', 'short': 'Claude Code settings-file block',
            'label': "Claude Code: block edits of its own settings files",
            'protects': "Edits that SiftFetch's checks cannot see",
            'unavailable': ("You can't turn this on from this window. Guard lock, above, still stops agents "
                            "editing SiftFetch's protection settings in ways SiftFetch can see.")},
    'T14': {'group': 'agent-lockdown', 'kind': 'unavailable', 'short': "Codex settings-folder block",
            'label': "Codex: block its file tools from reading SiftFetch's settings folder",
            'protects': "Codex reading SiftFetch's settings with its built-in file tools",
            'unavailable': ("Codex has no setting for this, so it can't be turned on. SiftFetch still refuses "
                            "terminal commands that name its settings folder.")},
}
_TOGGLES = tuple(_SPECS)
_LEVEL_TOGGLES = ('T3', 'T4', 'T5', 'T6', 'T8', 'T9', 'T10', 'T11', 'T12')
# The order standard raises are merged in; a level's own values are merged last.
_STANDARD_ORDER = ('T9', 'T10', 'T4', 'T3', 'T5', 'T6', 'T8')
_LEVELS = {'standard': 'Standard', 'lockdown': 'Lockdown'}

_INFO = (
    {'id': 'protected-values', 'label': 'Your protected values', 'file': 'identifiers'},
    {'id': 'identity', 'label': 'Stand-in identity and contact alias', 'file': 'config'},
    {'id': 'allowances', 'label': 'Allowances you granted', 'file': 'config'},
    {'id': 'settings-folder', 'label': "SiftFetch's own settings folder", 'file': None},
    {'id': 'search-api-key', 'label': 'Search API key', 'file': 'search-api'},
)
# What the owner types into search-api.json; the window shows only whether a key is set.
_SEARCH_KEY_TEMPLATE = '{"version": 1, "providers": {"brave_api": {"key": "your Brave Search API key"}}}'
_SEARCH_KEY_WORDS = {
    'key_rejected': 'Set, but Brave rejected it: searches use the free engines. Replace the key in your editor.',
    'quota_exhausted': "Set. This month's search quota is used up, so searches use the free engines for now.",
    'rate_limited': 'Set. Brave asked SiftFetch to slow down; searches use the free engines for a moment.',
}

CATALOGUE = tuple(
    {'id': tid, 'group': spec['group'], 'owner_now': 'siftfetch', 'owner_later': _OWNER_LATER[spec['group']],
     'label': spec['label'], 'protects': spec['protects'], 'kind': spec['kind'], 'key': spec.get('key'),
     'options': list(spec.get('options', {})), 'standard': spec.get('standard'), 'lockdown': spec.get('lockdown'),
     'unavailable': spec.get('unavailable')}
    for tid, spec in _SPECS.items()
) + tuple({'id': row['id'], 'group': 'info', 'owner_now': 'siftfetch', 'owner_later': 'siftfetch',
           'label': row['label'], 'kind': 'info'} for row in _INFO)

# Each line for one app starts with its name and a colon; the page lists those
# under that app's row.
_LIVE_CHECKS = (
    "Claude Code: restart it, type /permissions in its message box and press Enter. Good result: the list "
    "shows rules that deny reading SiftFetch's settings folder (.siftfetch).",
    'Claude Code: type /mcp in its message box and press Enter. Good result: siftfetch is in the list of '
    'servers.',
    'Claude Code: ask it to use WebFetch on any page. Good result: the request is refused.',
    "Codex: restart it, type /hooks in its message box and press Enter, then trust the SiftFetch hook. Good "
    "result: the SiftFetch hook is listed as trusted. This window can't check that for you.",
    'Ask your agent to fetch example.com through SiftFetch and check that the reply is marked as web content.',
    'Add a made-up test value to your protected values in your editor, then check that a request containing it '
    'is blocked.',
    'Block example.com and check that its subdomains, and redirects into it, are refused.',
)

# "Confirmed" always means the window read the value back from the file after
# any write; the hook and server read the same file on every call.
_CONFIRMED = 'confirmed in your settings file.'
_STATE_WORDS = {
    'on': 'On: ' + _CONFIRMED,
    'off': 'Off. Turning it on makes protection stronger.',
    'configured-pending': 'Set up, not yet confirmed. Restart {client}, then run checks.',
    'files-checked': 'Settings files checked. Finish with the checks you do yourself.',
    'not-set-up': 'Not set up.',
    'managed': "Managed by your security suite. Change it there.",
}

# What lowering each setting gives up, in the words the owner-step dialog shows.
_PLAIN_COSTS = {
    'enabled': 'Requests are no longer checked for your private values.',
    'guard-lock': "Agents can edit SiftFetch's protection settings again.",
    'secret-files': 'Terminal commands can read .env files again.',
    'browser-off': 'A real browser can open pages, with wider reach into your network.',
    'shell-deny': 'Terminal web commands are sent through SiftFetch instead of being blocked.',
    'shell-reroute': 'Terminal web commands reach web pages without any checks.',
    'spotlight-on': 'Suspicious instructions in pages are no longer marked.',
    'sightings-on': 'Suspicious instructions found in pages are no longer logged.',
    'logins-attended': 'Agents can use your signed-in logins while you are away.',
    'blocked-domain': 'Requests to that site are no longer blocked.',
    'paths': "Agents can change SiftFetch's own program files again.",
    'secret-files-standard': 'Terminal commands can load .env files again; printing them stays blocked.',
    'spotlight-words': 'Suspicious instructions are marked word by word instead of by paragraph.',
}

# --- level ------------------------------------------------------------------------


def _install_folders():
    """SiftFetch's package and interpreter folders, as Lockdown adds them."""
    return cli.level_change('lockdown', {})['guard_lock']['paths']


def _same_folder(a, b):
    return os.path.normcase(os.path.normpath(a)) == os.path.normcase(os.path.normpath(b))


def _values(config):
    """Each policy toggle's current value; defaults stand in for absent keys."""
    lock = config.get('guard_lock', False)
    lock_on = (lock.get('enabled', True) if isinstance(lock, dict) else lock) is True
    paths = lock.get('paths', []) if isinstance(lock, dict) else []
    paths = [p for p in paths if isinstance(p, str)] if isinstance(paths, list) else []
    folders = sum(any(_same_folder(p, f) for p in paths) for f in _install_folders())
    browser = config.get('browser_fetch', {})
    blocked = config.get('blocked_domains', [])
    return {'T3': config.get('shell_fetch', 'reroute'),
            'T4': browser.get('mode', 'off') if isinstance(browser, dict) else None,
            'T5': config.get('spotlight', 'paragraph'), 'T6': config.get('sightings', 'on'),
            'T7': len(blocked) if isinstance(blocked, list) else 0,
            'T8': config.get('cookies_attended_only', True), 'T9': config.get('enabled', True),
            'T10': config.get('secret_file_mode', 'strict'), 'T11': lock_on, 'T12': folders == 2,
            '_folders': folders}


def _valid(tid, value):
    """True when value is one of the toggle's options, with its exact type."""
    options = _SPECS[tid].get('options', {})
    if options is _ON_OFF:
        return type(value) is bool
    return type(value) is str and value in options


def _rank(tid, value):
    # An unknown value ranks lowest: shown as looser, never as protected.
    return _SPECS[tid]['rank'][value] if _valid(tid, value) else 0


def derive_level(config):
    """``{id, words, looser: [toggle ids], stricter: [toggle ids]}`` from policy values.

    id is standard, stricter, lockdown or looser; never stored, derived each time.
    """
    values = _values(config if isinstance(config, dict) else {})
    looser = [t for t in _LEVEL_TOGGLES if _rank(t, values[t]) < _SPECS[t]['rank'][_SPECS[t]['standard']]]
    stricter = [t for t in _LEVEL_TOGGLES if _rank(t, values[t]) > _SPECS[t]['rank'][_SPECS[t]['standard']]]
    lockdown = all(_rank(t, values[t]) >= _SPECS[t]['rank'][_SPECS[t]['lockdown']] for t in _LEVEL_TOGGLES)
    if looser:
        places = 'place' if len(looser) == 1 else 'places'
        words = f"Weaker than Standard in {len(looser)} {places}: " + ', '.join(_SPECS[t]['short'] for t in looser)
        level = 'looser'
    elif lockdown:
        level, words = 'lockdown', 'Lockdown'
    elif stricter:
        level = 'stricter'
        words = f"Standard, {len(stricter)} setting{'' if len(stricter) == 1 else 's'} stronger"
    else:
        level, words = 'standard', 'Standard'
    return {'id': level, 'words': words, 'looser': looser, 'stricter': stricter}


def _level_change(level, config):
    """Raise every value below the level and keep every value above it.

    Standard's raises use the shared cli._TIGHTEN names; the level's own values
    come from cli.level_change, merged last.
    """
    values = _values(config)
    change = {}
    for tid in _STANDARD_ORDER:
        spec = _SPECS[tid]
        if _rank(tid, values[tid]) < spec['rank'][spec['standard']]:
            change = management.merge(change, copy.deepcopy(cli._TIGHTEN[spec['raises'][spec['standard']]]))
    return management.merge(change, cli.level_change(level, config))


# --- policy and client reading ----------------------------------------------------

_POLICY_STEMS = ('identifiers', 'exceptions', 'config')
_SCHEMA_WORDS = frozenset(policy.CONFIG_KEYS | policy.SUBSTITUTE_KEYS | {
    'root', 'version', 'values', 'exceptions', 'label', 'value', 'kind', 'class', 'public_search', 'match',
    'mode', 'window', 'browser', 'max_per_minute', 'sites', 'enabled', 'paths', 'scheme', 'host', 'port',
    'service', 'allowed_ops'})
_FIELD = re.compile(r'(identifiers|exceptions|config)\.(json|toml): ([A-Za-z_]+)((?:\[\d{1,6}\])?(?:\.[A-Za-z_]+)?)'
                    r' is invalid')


def _policy_detail(text):
    """The file and schema field a policy error names, or fixed words; never owner text."""
    if not isinstance(text, str):
        return 'a settings file could not be read'
    if text.startswith('product settings: '):
        return 'the product manifest blocks these settings'
    match = _FIELD.fullmatch(text)
    if match and match[3] in _SCHEMA_WORDS:
        tail = match[4].split('.')[-1] if '.' in match[4] else ''
        if not tail or tail in _SCHEMA_WORDS:
            return f'{match[1]}.{match[2]}: {match[3]}{match[4]} is invalid'
    found = re.match(r'(identifiers|exceptions|config)(\.json|\.toml)?\b', text)
    if found and 'unknown key' in text:
        return found[0] + ': a setting has an unknown name'
    if found and 'missing' in text:
        return found[0] + ': the file is missing'
    if found and 'conflicting' in text:
        return found[1] + ': the JSON and TOML files disagree'
    if found:
        return found[0] + ': the file or a setting is invalid'
    return 'a settings file could not be read'


def _label_files(paths):
    return ['SiftFetch settings file (' + Path(p).name + ')' for p in paths]


_TARGET_LABELS = {
    ('claude', 'user'): ('Claude Code user settings', 'Claude Code app state (.claude.json)'),
    ('claude', 'project'): ('Claude Code personal project settings (settings.local.json)', 'Project MCP file (.mcp.json)'),
    ('codex', 'user'): ('Codex settings (config.toml)', 'Codex hooks file (hooks.json)'),
}

_CHECK_WORDS = {
    'hook entry': ("{client} isn't sending these tools to SiftFetch{names}", 'Repair'),
    'MCP server entry': ('{client} has no SiftFetch tools registered', 'Repair'),
    'Claude deny rules': ("Some of the rules that block Claude Code's own web and file tools are missing", 'Repair'),
    'built-in web tools': ('The built-in web tools are still allowed', 'Repair'),
    'Claude Chrome labeling': ("Pages read through Claude in Chrome aren't labelled", 'Repair'),
    'claude hook command': ("Claude Code's shell can't run SiftFetch's hook command", 'Repair'),
    'claude project files': ("A shared project file names this computer's paths",
                             'On the Remove screen, remove SiftFetch from Claude Code for this project, then turn '
                             'it on again'),
    'client configuration': (ERRORS['client-malformed'][0], ERRORS['client-malformed'][1]),
    'install journal': ('An earlier install stopped part-way. Nothing will be replayed.',
                        "Choose Repair for the app (it replaces SiftFetch's entries) or remove SiftFetch from it on "
                        'the Remove screen; either completes the stopped change and closes its record'),
    'package installed': ("SiftFetch isn't fully installed in this Python", 'Reinstall with pipx or uv'),
    'importable': ("SiftFetch isn't fully installed in this Python", 'Reinstall with pipx or uv'),
    'data directory': ("SiftFetch can't write its data folder", "Fix the folder's permissions"),
    'download directory': ("SiftFetch can't write its download folder", "Fix the folder's permissions"),
    'policy parse and substitute sanity': ("SiftFetch can't read its settings: {detail}",
                                           'Open it in your editor, fix the named setting, then choose Check again'),
}
_INFO_WORDS = {
    'verification': 'Set up, not yet confirmed until you do the checks yourself.',
    'gaps by design': "Some ways of reaching the web stay outside SiftFetch's checks; the threat model in the "
                      "docs lists them.",
    'guard lock': 'Guard lock setting read from your settings file.',
    'Codex trust': 'Whether Codex trusts the SiftFetch hook is a check you do yourself.',
    'Claude deny anchors': ("Claude Code's rules that keep its file tools out of SiftFetch's settings folder are in "
                            "an older form. Choose Repair Claude Code on this screen to add the current form, then "
                            "type /permissions in Claude Code to check them."),
}
_CHECK_NAMES = re.compile(r'(claude|codex) (hook entry (PreToolUse|PostToolUse)|MCP server entry|built-in web tools|'
                          r'hook command|project files|client configuration)|Claude (deny rules|Chrome labeling)|'
                          r'install journal|package installed|siftfetch(\.tools|\.hook|\.server)? importable|'
                          r'(data|download) directory|policy parse and substitute sanity')


def _check_words(check, policy_error=None):
    """Fixed words for one doctor check; never its detail text, which holds paths."""
    name = check['check']
    client = next((c for c in _CLIENT_NAMES if name.lower().startswith(c)), None)
    for marker, (words, what) in _CHECK_WORDS.items():
        if marker in name:
            names = ''
            if marker == 'hook entry':
                listed = check['detail'].removeprefix('uncovered tool names: ').split(', ')
                event = name.rsplit(' ', 1)[-1]
                known = cli._required_tools(client).get(event, []) if client else []
                if check['detail'].startswith('uncovered tool names: ') and all(n in known for n in listed):
                    names = ': ' + ', '.join(listed)
            return (words.format(client=_CLIENT_NAMES.get(client, 'The client'), names=names,
                                 detail=_policy_detail(policy_error)),
                    what.format(doctor=python_command('siftfetch', 'doctor')))
    return ('A check did not pass', "The details name the check; Troubleshooting in SiftFetch's docs explains it")


def launcher_report():
    """``{missing, words, what_to_do, command}`` when this Python lacks SiftFetch's launchers, else None."""
    missing, editable = cli.missing_launchers()
    if not missing:
        return None
    words = ('These SiftFetch launchers are missing from the Python this window runs from: ' + ', '.join(missing)
             + '. ' + ('This editable install was made before they were added, and an editable install creates '
                       'launchers only when it is installed. ' if editable else '')
             + 'The Start Menu shortcut and this window work without them.')
    if editable:
        source = _editable_source()
        command = python_command('pip', 'install', '-e', '"' + source + '"') if source else None
    else:
        command = python_command('pip', 'install', '--force-reinstall', '--no-deps', 'siftfetch')
    what = ('Reinstall SiftFetch to create them' + (': ' + command if command else '.')
            + ' Installing the package is the one step that stays in a terminal.')
    return {'missing': missing, 'words': words, 'what_to_do': what, 'command': command}


def _editable_source():
    """The checkout an editable install points at, in display form, or None."""
    from urllib.parse import unquote, urlparse
    parsed = urlparse(cli.install_origin() or '')
    if parsed.scheme != 'file':
        return None
    path = unquote(parsed.path)
    if os.name == 'nt' and re.match(r'/[A-Za-z]:', path):
        path = path[1:]
    folder = Path(path)
    try:
        return '$HOME' + os.sep + str(folder.relative_to(Path.home()))
    except ValueError:
        return str(folder)


# --- the session --------------------------------------------------------------------

_MAX_PLANS = 16  # plans waiting for Apply; older ones are dropped and must be planned again
_MAX_HOST = 253


class Session:
    """One window's model. Holds plans, the chosen project and this launch's
    registrations in memory only.

    home and project are passed to cli.install and cli.doctor_checks as the CLI
    does; open_editor and which are injectable so tests launch nothing.
    confirm is the native confirmer (``available()``, ``ask(text)`` returning
    yes, no, timeout, unavailable or error); None means no weakening can be
    confirmed here, so each one is an owner step. picker (``available()``,
    ``pick(prompt)``) chooses a project folder; None means none can be chosen.
    """

    def __init__(self, home=None, project=None, *, open_editor=None, which=None, confirm=None, picker=None,
                 reveal=None):
        self.home = Path(home) if home is not None else None
        self.project = Path(project).absolute() if project is not None else None
        self._open_editor = open_editor or management.open_editor
        self._which = which or shutil.which
        self._confirm = confirm
        self._picker = picker
        self._reveal = reveal
        # Refusals this session issued about one file: id -> (path, request). The page
        # sends an id back to show the file or make it writable; never a path.
        self._issued = {}
        # While drafting: the request being planned (for a rewrite offer), whether
        # the owner chose to rewrite SiftFetch's own TOML settings file, and a file
        # the owner chose to make writable first.
        self._offer_request = None
        self._policy_rewrite = False
        self._writable_ok = ()
        self._lock = threading.RLock()
        # Held from the start of an apply to its end, including the time its
        # confirmation window is open; a second apply meanwhile is refused.
        self._applying = threading.Lock()
        self._plans = {}
        self._configured = set()

    # --- reading -------------------------------------------------------------------

    @property
    def scopes(self):
        return ('user', 'project') if self.project is not None else ('user',)

    def _read_only(self):
        """The fixed error code that makes the window read-only, or None."""
        state = settings_source.mode()
        if state['mode'] == 'standalone':
            return None
        reason = state.get('reason')
        return reason if reason in (settings_source.UNREADABLE, settings_source.UNSUPPORTED) else (
            settings_source.UNSUPPORTED)

    def _config(self):
        """The validated config, or None when it can't be read. Only read after the mode check."""
        try:
            return management.baseline(required=False)
        except (ValueError, OSError, TypeError):
            return None

    def _fresh(self):
        return len(self._missing_stems()) == len(_POLICY_STEMS)

    def _missing_stems(self):
        base = policy.policy_dir()
        return [stem for stem in _POLICY_STEMS if not any((base / (stem + ext)).exists() for ext in ('.json', '.toml'))]

    def _can_confirm(self):
        try:
            return self._confirm is not None and self._confirm.available() is True
        except Exception:
            return False

    def _shortcut_state(self):
        try:
            current = shortcuts.state()
        except Exception:
            current = shortcuts.UNAVAILABLE
        where = shortcuts.describe()
        words = {shortcuts.PRESENT: f'The {where} opens this window without a terminal.',
                 shortcuts.MISSING: f'There is no {where} yet. Add one to open this window without a terminal.',
                 shortcuts.DIFFERENT: f'The {where} opens a different SiftFetch install. Update it to open this one.',
                 shortcuts.UNAVAILABLE: f"The {where} can't be read on this computer."}[current]
        return {'state': current, 'words': words}

    def _detected(self, client):
        try:
            return cli._client_dir(client, self.home).is_dir() or bool(self._which(client))
        except (ValueError, OSError):
            return bool(self._which(client))

    def _client_state(self, client, scope):
        if client == 'codex' and scope == 'project':
            return {'state': 'unavailable', 'words': "Codex can only be set up for your user account.", 'failed': []}
        _, checks = cli.doctor_checks(client, scope, self.home, self.project)
        own = [c for c in checks if c['status'] != 'INFO' and c['check'].lower().startswith(client)]
        failed = [c for c in own if c['status'] == 'FAIL']
        if any('client configuration' in c['check'] for c in failed):
            words, _ = ERRORS['client-malformed']
            return {'state': 'partly', 'words': 'Partly set up: ' + words, 'failed': [words],
                    'code': 'client-malformed'}
        entries = [c for c in own if 'hook entry PreToolUse' in c['check'] or 'MCP server entry' in c['check']]
        if entries and all(c['status'] == 'FAIL' for c in entries):
            return {'state': 'not-set-up', 'words': _STATE_WORDS['not-set-up'], 'failed': []}
        if failed:
            words = [_check_words(c)[0] for c in failed]
            return {'state': 'partly', 'words': 'Partly set up: ' + '; '.join(words) + '.', 'failed': words}
        if (client, scope) in self._configured:
            return {'state': 'configured-pending', 'failed': [],
                    'words': _STATE_WORDS['configured-pending'].format(client=_CLIENT_NAMES[client])}
        return {'state': 'files-checked', 'words': _STATE_WORDS['files-checked'], 'failed': []}

    def _clients(self, blocked):
        result = {}
        for client in _CLIENT_NAMES:
            entry = {'name': _CLIENT_NAMES[client], 'detected': self._detected(client), 'scopes': {}}
            for scope in self.scopes:
                try:
                    entry['scopes'][scope] = self._client_state(client, scope)
                except Exception:
                    words, _ = ERRORS['client-malformed']
                    entry['scopes'][scope] = {'state': 'partly', 'words': 'Partly set up: ' + words,
                                              'failed': [words], 'code': 'client-malformed'}
                if blocked:
                    entry['scopes'][scope]['read_only'] = True
            result[client] = entry
        return result

    def read_state(self):
        """The whole window state, as /api/state returns it."""
        with self._lock:
            mode = settings_source.mode()
            status = tools.status()
            report = policy.policy_status()
            read_only = self._read_only()
            config = None if read_only else self._config()
            loaded = report['loaded'] is True and config is not None
            blocked_code = read_only or (None if loaded else (
                'identifiers-missing' if 'identifiers-missing' in status['reasons'] else 'policy-unreadable'))
            values = _values(config) if loaded else None
            clients = self._clients(read_only is not None)
            groups = []
            for group in GROUPS:
                rows = [self._row(tid, values, blocked_code, report, clients)
                        for tid, spec in _SPECS.items() if spec['group'] == group['id']]
                groups.append({**group, 'rows': rows})
            problems = [error(code) for code in status['reasons'] if code in ERRORS]
            if blocked_code == 'policy-unreadable' and report.get('error'):
                for problem in problems:
                    if problem['code'] == 'policy-unreadable':
                        problem['detail'] = _policy_detail(report['error'])
            level = derive_level(config) if loaded else None
            missing = self._missing_stems()
            try:
                picker = self._picker is not None and self._picker.available() is True
            except Exception:
                picker = False
            return {'mode': mode['mode'], 'status': status, 'read_only': read_only is not None,
                    'blocked': error(blocked_code) if blocked_code else None,
                    'fresh': read_only is None and self._fresh(), 'scopes': list(self.scopes),
                    'can_initialize': read_only is None and 0 < len(missing) < len(_POLICY_STEMS),
                    'project': {'name': self.project.name or str(self.project)} if self.project else None,
                    'can_choose_project': picker and read_only is None,
                    'project_command': python_command('siftfetch', 'settings', '--project', '"<project folder>"'),
                    'confirm_available': self._can_confirm(),
                    'shortcut': self._shortcut_state(), 'launchers': launcher_report(),
                    'temporary_python': bool(management.temporary_interpreter()),
                    'level': level, 'levels': [{'id': k, 'words': v} for k, v in _LEVELS.items()],
                    'groups': groups, 'clients': clients, 'info': self._info(report),
                    'problems': problems, 'live_checks': list(_LIVE_CHECKS),
                    'never_asks': 'SiftFetch settings never ask you to type a private value.'}

    def _row(self, tid, values, blocked_code, report, clients):
        spec = _SPECS[tid]
        row = {'id': tid, 'label': spec['label'], 'protects': spec['protects'], 'kind': spec['kind'],
               'state': None, 'words': None, 'value': None,
               'options': [{'value': v, 'words': w} for v, w in spec.get('options', {}).items()],
               'raise_to': [], 'owner_step': spec['kind'] != 'unavailable', 'unavailable': spec.get('unavailable'),
               'notes': []}
        if spec['kind'] == 'unavailable':
            row.update(state='unavailable', words=spec['unavailable'], owner_step=False)
            return row
        if spec['kind'] == 'client':
            state = clients[spec['client']]['scopes']['user']
            row.update(state=state['state'], words=state['words'], value=state['state'])
            if blocked_code in (settings_source.UNREADABLE, settings_source.UNSUPPORTED):
                row.update(state='managed' if blocked_code == settings_source.UNSUPPORTED else 'blocked',
                           words=error(blocked_code)['words'])
            else:
                row['raise_to'] = [True] if state['state'] != 'files-checked' else []
            if not clients[spec['client']]['detected']:
                row['notes'].append(f"{_CLIENT_NAMES[spec['client']]} wasn't found on this computer. Turning "
                                    'SiftFetch on still writes the settings it will read once installed.')
            row['notes'].append(('Close Claude Code before Apply; restart it after.' if spec['client'] == 'claude'
                                 else 'Restart Codex after Apply, then type /hooks in its message box, press Enter '
                                      'and trust the SiftFetch hook.'))
            return row
        if blocked_code:
            state = 'managed' if blocked_code == settings_source.UNSUPPORTED else 'blocked'
            row.update(state=state, words=error(blocked_code)['words'])
            return row
        value = values[tid]
        if spec['kind'] == 'add':
            row.update(state='on' if value else 'off', value=value,
                       words=f"{value} blocked site{'' if value == 1 else 's'}: {_CONFIRMED}")
            row['raise_to'] = ['add']
            return row
        row['value'] = value if _valid(tid, value) else None
        rank = _rank(tid, value)
        row['state'] = 'on' if rank >= 1 else 'off'
        row['words'] = _STATE_WORDS[row['state']]
        row['raise_to'] = [v for v in spec['raises'] if _rank(tid, v) > rank]
        if tid == 'T4' and row['state'] == 'on':
            row['words'] = 'Off, the safer choice: ' + _CONFIRMED
        if tid == 'T4' and not _browser_extra():
            row['notes'].append("Real-browser reads also need SiftFetch's optional browser support, which isn't "
                                'installed in this Python.')
        if tid == 'T9' and report['protection'].get('env_disabled'):
            row['notes'].append(error('value-checks-off-by-environment')['words'])
        if tid == 'T12' and 0 < values['_folders'] < 2:
            row['notes'].append('1 of the 2 install folders is locked.')
        if tid == 'T12':
            row['notes'].append('Turning this on also turns on Guard lock.')
        return row

    def _info(self, report):
        identifiers = report.get('identifiers') or {}
        config = report.get('config') or {}
        grants = {'active': 0, 'expired': 0}
        for bucket in (report.get('exceptions') or {}).values():
            grants['active'] += int(bucket.get('active', 0))
            grants['expired'] += int(bucket.get('expired', 0))
        total = identifiers.get('total')
        alias = config.get('contact_alias', {}).get('status') if isinstance(config.get('contact_alias'), dict) else None
        substitute = [k for k in config.get('substitute', []) if k in policy.SUBSTITUTE_KEYS]
        return [
            {'id': 'protected-values', 'label': _INFO[0]['label'], 'action': 'owner-step',
             'words': ('Unknown until your settings can be read.' if total is None else
                       f"{total} protected value{'' if total == 1 else 's'}. Values are never shown."),
             'total': total, 'by_kind_class': identifiers.get('by_kind_class')},
            {'id': 'identity', 'label': _INFO[1]['label'], 'action': 'owner-step',
             'substitute': 'set' if substitute else 'unset', 'substitute_fields': substitute,
             'contact_alias': alias or 'unset',
             'words': ('Stand-in identity: ' + ('set' if substitute else 'not set') + '. Contact alias: '
                       + ('not set' if alias in (None, 'unset') else alias) + '.')},
            {'id': 'allowances', 'label': _INFO[2]['label'], 'action': 'owner-step',
             'counts': {'login_sites': config.get('cookie_origins'), 'local_endpoints': config.get('local_endpoints'),
                        'local_mcp_tools': config.get('mcp_local_tools'), 'disclosure_grants': grants},
             'words': 'Counts only; edit allowances in your editor.'},
            self._search_key_row(config),
            {'id': 'settings-folder', 'label': _INFO[3]['label'], 'action': None,
             'words': ("Always protected: SiftFetch refuses agent commands that touch it, and Claude Code's "
                       "settings keep its file tools out. To check, type /permissions in Claude Code's message box "
                       'and press Enter: the list shows rules that deny reading this folder.')},
        ]

    @staticmethod
    def _search_key_row(config):
        """Set or not set, and why searches skip the key; never the key itself."""
        entry = (config.get('search_api') or {}).get('brave_api') if isinstance(config.get('search_api'), dict) \
            else None
        key = entry.get('key') if isinstance(entry, dict) else None
        state = None
        if key == 'set':
            try:
                from siftfetch import search
                state = search.keyed_status().get('brave_api')
            except Exception:
                state = None
        if key is None:
            words = 'Unknown until your settings can be read.'
        elif key == 'set':
            words = _SEARCH_KEY_WORDS.get(state, 'Set. Brave Search API is available as a last resort.')
        else:
            words = ('Not set. Searches use the free engines, which can block automated searches. '
                     'A Brave Search API key makes search dependable.')
        return {'id': 'search-api-key', 'label': _INFO[4]['label'], 'action': 'owner-step',
                'key': key or 'unknown', 'state': state, 'words': words}

    def checks(self):
        """``{checks: [{status, name, words, what_to_do, group}], live: [...]}``; fixed words only."""
        with self._lock:
            result, seen = [], set()
            for client, scope in [(c, s) for c in _CLIENT_NAMES for s in self.scopes
                                  if not (c == 'codex' and s == 'project')]:
                status, checks = cli.doctor_checks(client, scope, self.home, self.project)
                for check in checks:
                    name = check['check']
                    group = (client + (' project' if scope == 'project' else '')
                             if name.lower().startswith(client) else 'general')
                    if (group, name) in seen:
                        continue
                    seen.add((group, name))
                    if check['status'] == 'INFO':
                        launchers = launcher_report() if name == 'launchers' else None
                        if launchers:
                            result.append({'status': 'INFO', 'name': name, 'words': launchers['words'],
                                           'what_to_do': launchers['what_to_do'], 'group': group})
                        elif name in _INFO_WORDS:
                            result.append({'status': 'INFO', 'name': name, 'words': _INFO_WORDS[name],
                                           'what_to_do': '', 'group': group})
                        continue
                    shown = name if _CHECK_NAMES.fullmatch(name) else 'other check'
                    if check['status'] == 'PASS':
                        result.append({'status': 'PASS', 'name': shown, 'words': 'Passed.', 'what_to_do': '',
                                       'group': group})
                        continue
                    words, what = _check_words(check, status.get('error'))
                    result.append({'status': 'FAIL', 'name': shown, 'words': words, 'what_to_do': what,
                                   'group': group})
            return {'checks': result, 'live': list(_LIVE_CHECKS)}

    def _uninstall_command(self, client, scope):
        args = ['uninstall', '--client', client] + (['--scope', 'project'] if scope == 'project' else []) + ['--apply']
        return python_command('siftfetch', *args)

    def _entry_plan(self, kind, client, scope, rewrite=False):
        """``(client_entries.Plan, None)`` or ``(None, refusal)`` naming the cause: one
        cause, one code and message, with the file in home-relative form."""
        planner = client_entries.plan_remove if kind == 'remove' else client_entries.plan_replace
        request = {kind: {'client': client, 'scope': scope, **({'rewrite': True} if rewrite else {})}}
        try:
            plan = planner(client, scope, home=self.home, project=self.project, writable_ok=self._writable_ok)
        except client_entries.Refusal as exc:
            return None, self._file_offers(_entry_refusal(exc, client, scope, self.home, self.project), exc, request)
        except policy.PolicyError:
            return None, error('policy-unreadable')
        except Exception as exc:  # A cause not foreseen still gets its own name in Details.
            refusal = error('write-failed')
            refusal['words'] = "SiftFetch couldn't work out what to change, so nothing was changed."
            refusal['what_to_do'] = 'Choose Check again. The details name the cause, so you can report it.'
            refusal['cause'] = 'unexpected: ' + type(exc).__name__
            return None, refusal
        plan.rewrite_chosen = bool(rewrite)
        return plan, None

    def _entry_words(self, plan, client):
        """(found, kept) lines for a removal or replacement plan."""
        found, kept = [], []
        parts = []
        if plan.counts['hooks']:
            parts.append(f"its hook ({plan.counts['hooks']} entr{'ies' if plan.counts['hooks'] != 1 else 'y'})")
        if plan.counts['servers']:
            parts.append("its tools entry (MCP server)")
        if plan.counts['rules']:
            parts.append(f"{plan.counts['rules']} rule{'s' if plan.counts['rules'] != 1 else ''} guarding its "
                         'settings folder')
        recorded = any(tx['state'] == 'complete' for tx, _ in plan.records)
        if parts:
            found.append('SiftFetch found ' + ', '.join(parts) + (
                ', recognised by what they run, in any form a SiftFetch version wrote.' if not recorded else
                '; its install record lists what it added.'))
        elif recorded:
            found.append("SiftFetch's entries, recorded when SiftFetch set them up.")
        if plan.conflicts:
            many = len(plan.conflicts) != 1
            kept.append(f"{len(plan.conflicts)} entr{'ies' if many else 'y'} changed after SiftFetch wrote "
                        f"{'them' if many else 'it'}; removal leaves {'them' if many else 'it'} as "
                        f"{'they are' if many else 'it is'}.")
        kept.extend(plan.kept)
        if plan.record_problem == 'record-unreadable':
            kept.append("SiftFetch's install record can't be read, so entries are found by what they run; the record "
                        'is left as it is.')
        elif plan.record_problem == 'record-interrupted':
            kept.append('An earlier SiftFetch change to this app stopped part-way; this change completes it and '
                        'closes that record.')
        for path in plan.rewrite:
            kept.append(f"{client_entries_label(path, self.home)} can't be edited in place: it is rewritten only if "
                        'you choose Rewrite this file.')
        return found, kept

    def remove_preview(self, client, scope):
        """What removing SiftFetch from one app would do, in counts and fixed words; writes nothing.

        ``{files, conflicts, backups, owned, found, kept, can_remove, notes, command}``;
        command is the owner-step fallback for when no confirmation window can be shown.
        """
        with self._lock:
            if client not in _CLIENT_NAMES or scope not in self.scopes:
                return {'error': error('bad-request')}
            if client == 'codex' and scope == 'project':
                return {'error': error('bad-request')}
            command = self._uninstall_command(client, scope)
            plan, problem = self._entry_plan('remove', client, scope)
            if problem:
                return {'error': problem, 'command': command}
            files = len(plan.changes)
            found, kept = self._entry_words(plan, client)
            name = _CLIENT_NAMES[client] + (' for this project' if scope == 'project' else '')
            recorded = any(tx['state'] == 'complete' for tx, _ in plan.records)
            notes = []
            if not files:
                notes = [f"SiftFetch isn't set up in {name}, so there is nothing to remove." if not recorded else
                         f"Nothing of SiftFetch's is left to take out of {name}."]
                found, kept = [], []
            elif client == 'claude' and scope == 'user':
                notes.append('Close Claude Code before you remove it: it rewrites its settings while running.')
            return {'files': files, 'conflicts': len(plan.conflicts), 'backups': 0, 'command': command,
                    'owned': recorded, 'found': found, 'kept': kept, 'can_remove': bool(files),
                    'rewrite': bool(plan.rewrite), 'notes': notes}

    # --- planning --------------------------------------------------------------------

    def plan(self, request):
        """Plan one request. ``{plan_id, items, refused, notes}``, or ``{error}`` for a malformed request.

        plan_id is None when there is nothing to apply. Nothing is written here.
        """
        with self._lock:
            self._offer_request = copy.deepcopy(request)
            try:
                draft = self._draft(request)
            except Exception:
                draft = _Draft()
                draft.refuse(None, 'refused-not-tightening')
            if draft.malformed:
                return {'error': error('bad-request')}
            if draft.weakens and not draft.refused and not self._can_confirm():
                # No native confirmation here: the weakening is the owner's own step.
                for fallback in draft.fallbacks:
                    draft.refuse(fallback['id'], None, owner_step=True, command=fallback['command'],
                                 words=_NO_CONFIRM_WORDS)
                draft.items = []
            plan_id = None
            if draft.steps and not draft.refused:
                plan_id = secrets.token_urlsafe(16)
                self._plans[plan_id] = (copy.deepcopy(request), draft.fingerprint)
                while len(self._plans) > _MAX_PLANS:
                    self._plans.pop(next(iter(self._plans)))
            confirmation = None
            if plan_id and draft.weakens:
                weaker = any(item.get('weakens') for item in draft.items)
                lead = _CONFIRM_WEAKER if weaker else draft.confirm_lead or _CONFIRM_REPLACE
                confirmation = {'required': True, 'words': lead + _CONFIRM_PAGE_WORDS}
            return {'plan_id': plan_id, 'items': draft.items, 'refused': draft.refused, 'notes': draft.notes,
                    'confirmation': confirmation, 'offer': draft.offer}

    _KINDS = ('level', 'match_level', 'register', 'blocked_site', 'unblock_site', 'remove', 'replace', 'initialize',
              'shortcut', 'restore', 'policy_rewrite', 'make_writable')

    def _draft(self, request):
        draft = _Draft()
        if isinstance(request, dict) and set(request) == {'toggle', 'value'}:
            return self._toggle_draft(request, draft)
        if not isinstance(request, dict) or len(request) != 1:
            draft.malformed = True
            return draft
        kind, body = next(iter(request.items()))
        if kind not in self._KINDS:
            draft.malformed = True
            return draft
        if kind == 'shortcut':
            return self._draft_shortcut(body, draft)
        if kind in ('policy_rewrite', 'make_writable'):
            return self._draft_wrapped(kind, body, draft)
        read_only = self._read_only()
        if read_only:
            draft.refuse(None, read_only)
            return draft
        if kind in ('level', 'match_level'):
            return self._draft_level(body, draft, match=kind == 'match_level')
        if kind == 'register':
            return self._draft_register(body, draft)
        if kind in ('remove', 'replace'):
            return self._draft_client_change(kind, body, draft)
        if kind == 'restore':
            return self._draft_restore(body, draft)
        if kind == 'initialize':
            return self._draft_initialize(body, draft)
        if kind == 'unblock_site':
            return self._draft_unblock_site(body, draft)
        return self._draft_blocked_site(body, draft)

    def _finish(self, draft, request):
        draft.fingerprint = self._fingerprint(request, draft.steps)
        return draft

    def _fingerprint(self, request, steps):
        """A digest of everything apply would write from: the request, the planned
        steps, the policy files and every client file a step touches."""
        digest = hashlib.sha256()
        digest.update(json.dumps(request, sort_keys=True, default=str).encode())
        digest.update(json.dumps(settings_source.mode(), sort_keys=True).encode())
        digest.update(policy.policy_fingerprint().encode())
        digest.update(json.dumps([str(self.project)], sort_keys=True).encode())

        def files(entries):
            for path, raw, text in entries:
                digest.update(str(path).encode())
                digest.update(hashlib.sha256(raw or b'').digest())
                digest.update(hashlib.sha256(text.encode('utf-8')).digest())
        for step in steps:
            digest.update(json.dumps(step, sort_keys=True, default=str).encode())
            if step[0] == 'tighten':
                # A fresh install's level is proved against the empty folder here
                # and against the starter files when apply runs it.
                files(management.policy_plan(step[1], required=step[2] is True, rewrite=step[3]))
            if step[0] == 'loosen':
                files(management.policy_plan(step[1], weaken=True, rewrite=step[2]))
            if step[0] == 'make-writable':
                path, _ = self._issued_file(step[1])
                digest.update(str(path).encode())
            if step[0] in ('install', 'validate', 'replace', 'validate-replace'):
                replace = step[0] in ('replace', 'validate-replace')
                planned = cli.install(step[1], step[2], home=self.home, project=self.project, replace=replace,
                                      _plan_only=True)
                digest.update(json.dumps(planned, sort_keys=True).encode())
                for path in cli._targets(step[1], step[2], self.home, self.project):
                    cli._safe_path(path)
                    digest.update(hashlib.sha256(path.read_bytes() if path.exists() else b'absent').digest())
            if step[0] == 'client':
                plan, problem = self._entry_plan(step[1], step[2], step[3], step[4])
                if problem:
                    raise ValueError(problem['code'])
                files([(path, raw, text) for path, raw, text, _ in plan.changes])
                digest.update(json.dumps([str(p) for p in plan.rewrite]).encode())
            if step[0] == 'restore':
                path, backup = self._restore_source(step[1], step[2], step[3])
                digest.update(str(backup).encode())
                digest.update(hashlib.sha256(path.read_bytes() if path.exists() else b'absent').digest())
            if step[0] == 'initialize-missing':
                digest.update(json.dumps(self._missing_stems()).encode())
            if step[0] == 'shortcut':
                digest.update(json.dumps([str(shortcuts.location()), shortcuts.state()]).encode())
        return digest.hexdigest()

    def _policy_refusal(self):
        """The code that explains why the policy can't take a tightening right now."""
        reasons = tools.status()['reasons']
        if 'identifiers-missing' in reasons:
            return 'identifiers-missing'
        if 'policy-unreadable' in reasons:
            return 'policy-unreadable'
        return 'refused-not-tightening'

    def _tighten_step(self, change, draft, words, tid=None, *, required=True):
        """Add a proved policy change to the draft, or refuse it. True when added."""
        try:
            plan = management.policy_plan(change, required=required, rewrite=self._policy_rewrite)
        except (ValueError, OSError, TypeError) as exc:
            self._policy_problem(draft, tid, exc)
            return False
        draft.steps.append(('tighten', change, required, self._policy_rewrite))
        draft.items.append({'words': words, 'files': _label_files(path for path, _, _ in plan) or
                            ['SiftFetch settings file (no change needed)']})
        return True

    def _toggle_draft(self, request, draft):
        if set(request) != {'toggle', 'value'}:
            draft.malformed = True
            return draft
        tid, value = request['toggle'], request['value']
        if type(tid) is not str or tid not in _SPECS:
            draft.refuse(None, 'bad-request')
            return draft
        spec = _SPECS[tid]
        if spec['kind'] == 'unavailable':
            draft.refuse(tid, 'bad-request', words=spec['unavailable'], what=_NOTHING_HERE)
            return draft
        if spec['kind'] == 'add':
            draft.refuse(tid, 'bad-request', words='Blocked sites are added one at a time.',
                         what='Type a site name in the Site to block field, then choose Add.')
            return draft
        read_only = self._read_only()
        if read_only:
            draft.refuse(tid, read_only)
            return draft
        if spec['kind'] == 'client':
            if type(value) is not bool:
                draft.refuse(tid, 'bad-request')
            elif value is False:
                return self._draft_client_change('remove', {'client': spec['client'], 'scope': 'user'}, draft,
                                                 request=request)
            else:
                scope = 'project' if self.project is not None and spec['client'] == 'claude' else 'user'
                return self._draft_register({'clients': [spec['client']], 'scope': scope}, draft)
            return draft
        if not _valid(tid, value):
            draft.refuse(tid, 'bad-request')
            return draft
        config = self._config()
        if config is None or policy.policy_status()['loaded'] is not True:
            draft.refuse(tid, self._policy_refusal())
            return draft
        current = _values(config)[tid]
        if value == current and type(value) is type(current):
            draft.notes.append('Already set; nothing to change.')
            return draft
        if value in spec['raises'] and _rank(tid, value) > _rank(tid, current):
            name = spec['raises'][value]
            if name == 'custom paths':
                change = cli.level_change('custom paths', config)
                words = spec['label'] + ' — On (this also turns on Guard lock)'
            else:
                change = cli._tightening_change(name)
                # A dash, not a colon: some labels already hold one ("Guard lock: ...").
                words = spec['label'] + ' — ' + spec['options'][value]
            if tid == 'T9' and os.environ.get('SIFTFETCH_ENABLED') == '0':
                draft.refuse(tid, 'value-checks-off-by-environment')
                return draft
            self._tighten_step(change, draft, words, tid)
            return self._finish(draft, request)
        lowering = _lowering(tid, value, config)
        if lowering is None:
            draft.refuse(tid, None, owner_step=True,
                         words="This change isn't one this window makes. You can make it yourself.")
            return draft
        change, cost = lowering
        before = spec['options'][current] if _valid(tid, current) else 'its current value'
        words = f"{spec['label']} — {spec['options'][value]}. This makes protection weaker: {cost}"
        line = f"{spec['label']} (all your apps): from {before} to {spec['options'][value]}. {cost}"
        if tid == 'T4' and not _browser_extra():
            draft.notes.append("SiftFetch's optional browser support isn't installed in this Python, so real-browser "
                               'reads stay unavailable until you install it.')
        if not self._weaken_step(change, draft, words, line, tid):
            return draft
        return self._finish(draft, request)

    def _weaken_step(self, change, draft, words, line, tid):
        """Add a confirmed-only policy change to the draft, or refuse it. True when added."""
        try:
            plan = management.policy_plan(change, weaken=True, rewrite=self._policy_rewrite)
        except (ValueError, OSError, TypeError) as exc:
            self._policy_problem(draft, tid, exc)
            return False
        draft.steps.append(('loosen', change, self._policy_rewrite))
        draft.items.append({'words': words, 'weakens': True,
                            'files': _label_files(path for path, _, _ in plan) or
                            ['SiftFetch settings file (no change needed)']})
        draft.weaken(line, tid, None)
        return True

    def _draft_level(self, level, draft, *, match=False):
        if type(level) is not str or level not in _LEVELS:
            draft.refuse(None, 'bad-request')
            return draft
        config = self._config()
        if config is None or policy.policy_status()['loaded'] is not True:
            draft.refuse(None, self._policy_refusal())
            return draft
        if match:
            return self._draft_match_level(level, config, draft)
        change = self._level_items(level, config, draft)
        if derive_level(config)['stricter'] and level == 'standard':
            draft.offer = {'match_level': level}
        if change:
            self._tighten_step(change, draft, 'Change the protection level to ' + _LEVELS[level], None)
        else:
            draft.notes.append(f'Already at {_LEVELS[level]} or stronger; nothing to change.')
            return draft
        return self._finish(draft, {'level': level})

    def _draft_match_level(self, level, config, draft):
        """Set every level setting to exactly the level's value: raises below it, and
        (after confirmation) lowers each setting stronger than it."""
        raises = self._level_items(level, config, _Draft())
        target = config if not raises else management.merge(config, raises)
        change = copy.deepcopy(raises)
        lowered = []
        for tid in _LEVEL_TOGGLES:
            spec = _SPECS[tid]
            current = _values(target)[tid]
            if _rank(tid, current) <= spec['rank'][spec[level]]:
                continue
            lowering = _lowering(tid, spec[level], target)
            if lowering is None:
                continue
            step_change, cost = lowering
            change = management.merge(change, step_change)
            target = management.merge(target, step_change)
            before = spec['options'][current] if _valid(tid, current) else 'its current value'
            lowered.append((tid, f"{spec['label']} (all your apps): from {before} to {spec['options'][spec[level]]}. "
                                 f'{cost}'))
        if not change:
            draft.notes.append(f'Every setting already matches {_LEVELS[level]}; nothing to change.')
            return draft
        for tid in _LEVEL_TOGGLES:
            spec = _SPECS[tid]
            name = spec['short'][:1].upper() + spec['short'][1:]
            before, after = _values(config)[tid], _values(target)[tid]
            if before != after and _valid(tid, after):
                draft.notes.append(f"{name}: changes to {spec['options'][after]}.")
        words = f'Make every protection setting match {_LEVELS[level]}'
        if lowered:
            words += '. This makes protection weaker in ' + str(len(lowered)) + (' place.' if len(lowered) == 1
                                                                                  else ' places.')
            if not self._weaken_step(change, draft, words, lowered[0][1], lowered[0][0]):
                return draft
            for tid, line in lowered[1:]:
                draft.weaken(line, tid, None)
        else:
            self._tighten_step(change, draft, words, None)
        return self._finish(draft, {'match_level': level})

    def _level_items(self, level, config, draft):
        """The level's policy change; adds a line per raise and per stricter value kept."""
        change = _level_change(level, config)
        if 'enabled' in change and os.environ.get('SIFTFETCH_ENABLED') == '0':
            change.pop('enabled')
            draft.notes.append(error('value-checks-off-by-environment')['words'])
        before = _values(config)
        after = _values(management.merge(config, change))
        target = 'lockdown' if level == 'lockdown' else 'standard'
        for tid in _LEVEL_TOGGLES:
            spec = _SPECS[tid]
            name = spec['short'][:1].upper() + spec['short'][1:]
            if _rank(tid, after[tid]) > _rank(tid, before[tid]):
                draft.notes.append(f"{name}: changes to {spec['options'][after[tid]]}.")
            elif _rank(tid, before[tid]) > spec['rank'][spec[target]]:
                shown = spec['options'][before[tid]] if _valid(tid, before[tid]) else 'its current value'
                draft.notes.append(f"{name}: stays at {shown}, already stronger than {_LEVELS[level]}.")
        if before == after:
            return {}
        return change

    def _draft_register(self, body, draft):
        if not isinstance(body, dict) or not set(body) <= {'clients', 'scope', 'level'} or \
                not {'clients', 'scope'} <= set(body):
            draft.malformed = True
            return draft
        clients, scope, level = body['clients'], body['scope'], body.get('level')
        if (not isinstance(clients, list) or not 1 <= len(clients) <= 2 or
                not all(type(c) is str and c in _CLIENT_NAMES for c in clients) or len(set(clients)) != len(clients)
                or type(scope) is not str or scope not in self.scopes or
                ('level' in body and (type(level) is not str or level not in _LEVELS))):
            draft.refuse(None, 'bad-request')
            return draft
        if scope == 'project' and 'codex' in clients:
            draft.refuse('T2', 'bad-request', words='Codex can only be set up for your user account, not a project.',
                         what='Choose Your user account for Codex, or set up Claude Code alone for this project.')
            return draft
        read_only = self._read_only()
        if read_only:
            draft.refuse(None, read_only)
            return draft
        if management.temporary_interpreter():
            draft.refuse(None, 'temporary-python')
            return draft
        fresh = self._fresh()
        if fresh:
            draft.steps.append(('initialize',))
            draft.items.append({'words': "Create SiftFetch's starter settings files.",
                                'files': ['SiftFetch settings folder (starter files)']})
        installs = []
        for client in clients:
            tid = 'T1' if client == 'claude' else 'T2'
            try:
                cli.install(client, scope, home=self.home, project=self.project, _plan_only=True)
            except policy.PolicyError:
                draft.refuse(tid, 'policy-unreadable')
                continue
            except ValueError as exc:
                code = _install_code(exc)
                if code in ('config-dir-relative', 'client-changed'):
                    draft.refuse(tid, code, client=client)
                    continue
                # Anything else set-up can't merge (an older SiftFetch entry, one shared
                # with another tool, a deny list holding a non-text item, another
                # web_search value) is what Replace handles; a file it can't touch at
                # all gets its own refusal from the same planner.
                plan, problem = self._entry_plan('replace', client, scope)
                if problem:
                    draft.refused.append({'id': tid, 'owner_step': False, **problem})
                    continue
                part = _differing_part(exc) if code == 'entry-differs' else 'entries'
                draft.refuse(tid, 'entry-differs', client=client, replace={'client': client, 'scope': scope},
                             words=f"SiftFetch's {part} in {_CLIENT_NAMES[client]} differ{'s' if part != 'entries' else ''} "
                                   'from what this version writes (an older install, an edit by hand, or a '
                                   'setting this version would change).')
                continue
            except OSError:
                draft.refuse(tid, 'write-failed')
                continue
            draft.steps.append(('validate', client, scope))
            installs.append(('install', client, scope))
            where = 'for this project' if scope == 'project' else 'for your user account'
            draft.items.append({'words': f"Set up SiftFetch in {_CLIENT_NAMES[client]} {where}, so its web access "
                                         'goes through SiftFetch. Settings already there are kept.',
                                'files': list(_TARGET_LABELS[(client, scope)])})
            if client == 'claude' and scope == 'user':
                draft.notes.append('Close Claude Code before Apply: it rewrites its settings while running.')
            if scope == 'project':
                draft.notes.append("These project files hold this computer's paths; do not commit them.")
            draft.notes.append(f'Restart {_CLIENT_NAMES[client]} after Apply, then run checks.')
        if draft.refused:
            return draft
        if level is not None:
            config = {} if fresh else self._config()
            if config is None:
                draft.refuse(None, 'policy-unreadable')
                return draft
            change = self._level_items(level, config, draft)
            if change:
                loaded = fresh or policy.policy_status()['loaded'] is True
                if not loaded:
                    draft.refuse(None, self._policy_refusal())
                    return draft
                if not self._tighten_step(change, draft, 'Change the protection level to ' + _LEVELS[level], None,
                                          required=not fresh):
                    return draft
                if fresh:
                    # The proof ran against the empty folder; apply proves it again
                    # against the starter files, before any client is written.
                    draft.steps[-1] = ('tighten', change, 'after-initialize', False)
        draft.steps.extend(installs)
        return self._finish(draft, {'register': body})

    def _draft_blocked_site(self, host, draft):
        pattern = _host_pattern(host)
        if pattern is None:
            draft.refuse('T7', 'bad-request', words="That isn't a site name SiftFetch can block.",
                         what='Type just the name, such as example.com, without http:// or a path, then choose Add.')
            return draft
        config = self._config()
        if config is None or policy.policy_status()['loaded'] is not True:
            draft.refuse('T7', self._policy_refusal())
            return draft
        change = cli._tightening_change('blocked-domain', pattern)
        # The same words whether or not the site is listed already, so a plan
        # never tells a caller what the list holds.
        self._tighten_step(change, draft, 'Add the site you typed to your blocked sites.', 'T7')
        return self._finish(draft, {'blocked_site': pattern})

    def _draft_unblock_site(self, host, draft):
        pattern = _host_pattern(host)
        if pattern is None:
            draft.refuse('T7', 'bad-request', words="That isn't a site name SiftFetch can block.",
                         what='Type just the name, such as example.com, without http:// or a path.')
            return draft
        config = self._config()
        if config is None or policy.policy_status()['loaded'] is not True:
            draft.refuse('T7', self._policy_refusal())
            return draft
        blocked = config.get('blocked_domains', [])
        change = {'blocked_domains': [site for site in blocked if site != pattern]}
        # The same words whether or not the site is listed, so a plan never tells
        # a caller what the list holds. The native dialog names the site: it is
        # shown on this desktop only, never sent back over the page's connection.
        words = 'Remove the site you typed from your blocked sites. This makes protection weaker: ' + \
                _PLAIN_COSTS['blocked-domain']
        line = f'Unblock {pattern} (all your apps). {_PLAIN_COSTS["blocked-domain"]}'
        if not self._weaken_step(change, draft, words, line, 'T7'):
            return draft
        return self._finish(draft, {'unblock_site': pattern})

    def _draft_client_change(self, kind, body, draft, *, request=None):
        """Remove SiftFetch from an app, or replace its entries with this version's; both need
        confirmation. ``rewrite`` (True) accepts rewriting a TOML file that can't be edited in place."""
        if not isinstance(body, dict) or not {'client', 'scope'} <= set(body) <= {'client', 'scope', 'rewrite'} or \
                ('rewrite' in body and body['rewrite'] is not True):
            draft.malformed = True
            return draft
        client, scope, rewrite = body['client'], body['scope'], body.get('rewrite', False)
        if type(client) is not str or client not in _CLIENT_NAMES or type(scope) is not str or \
                scope not in self.scopes or (client == 'codex' and scope == 'project'):
            draft.refuse(None, 'bad-request')
            return draft
        tid = 'T1' if client == 'claude' else 'T2'
        name = _CLIENT_NAMES[client]
        where = 'for this project' if scope == 'project' else 'for your user account'
        if kind == 'replace' and management.temporary_interpreter():
            draft.refuse(tid, 'temporary-python')
            return draft
        plan, problem = self._entry_plan(kind, client, scope, rewrite)
        if problem:
            draft.refused.append({'id': tid, 'owner_step': False, **problem})
            return draft
        if not plan.changes:
            draft.notes.append(f"SiftFetch isn't set up in {name} {where}, so there is nothing to remove."
                               if kind == 'remove' else
                               f"SiftFetch's entries in {name} already match this version; nothing to replace.")
            return draft
        found, kept = self._entry_words(plan, client)
        files = [_target_label(client, scope, path, self.home) for path, _, _, _ in plan.changes]
        if plan.rewrite and not rewrite:
            path = plan.rewrite[0]
            label = client_entries_label(path, self.home)
            draft.refused.append({
                'id': tid, 'code': 'client-layout', 'owner_step': False,
                'words': f"{label} ({name}) is laid out in a way SiftFetch can't edit in place (for example a "
                         'table written inline, or a hook list inside one line).',
                'what_to_do': error('client-layout')['what_to_do'],
                'cause': f'client-layout: {label}',
                'rewrite': {kind: {'client': client, 'scope': scope, 'rewrite': True}}})
            draft.notes.extend(found + kept)
            return draft
        rewritten = [client_entries_label(p, self.home) for p in plan.rewrite]
        rewrite_words = (' ' + '; '.join(rewritten) + ' is rewritten whole: your settings are kept, comments and '
                         'layout in it are not; a backup is saved first.') if rewritten else ''
        if kind == 'remove':
            draft.items.append({'words': f'Remove SiftFetch from {name} {where}: its hook, its tools and the rules '
                                         f'it added. {name} can then read web pages without SiftFetch checking '
                                         f'them.{rewrite_words}',
                                'files': files, 'weakens': True})
            line = (f"Remove SiftFetch from {name} ({where.removeprefix('for ')}). {name}'s web access is then no "
                    'longer checked by SiftFetch.')
            command = self._uninstall_command(client, scope)
        else:
            draft.items.append({'words': f"Replace SiftFetch's entries in {name} {where} with the ones this version "
                                         'writes. Entries of other tools stay as they are, and a backup of each file '
                                         f'is kept.{rewrite_words}', 'files': files, 'replaces': True})
            line = (f"Replace SiftFetch's entries in {name} ({where.removeprefix('for ')}) with this version's; "
                    'other tools\' entries stay and a backup of each file is kept.')
            args = ['install', '--client', client] + (['--scope', 'project'] if scope == 'project' else [])
            command = python_command('siftfetch', *args, '--apply', '--replace')
        if rewritten:
            line += ' Rewrite ' + '; '.join(rewritten) + ': settings kept, comments and layout not.'
        draft.steps.append(('client', kind, client, scope, bool(rewrite)))
        draft.notes.extend(found + kept)
        if client == 'claude' and scope == 'user':
            draft.notes.append('Close Claude Code before Apply: it rewrites its settings while running.')
        draft.notes.append(f'Restart {name} after Apply' + (', then run checks.' if kind == 'replace' else '.'))
        draft.weaken(line, tid, command)
        return self._finish(draft, request or {kind: body})

    def _policy_problem(self, draft, tid, exc):
        """Refuse a policy change; a TOML layout that can't be edited in place offers the rewrite."""
        if str(exc) != management.POLICY_LAYOUT or self._policy_rewrite or self._offer_request is None:
            draft.refuse(tid, self._policy_refusal())
            return
        label = client_entries_label(policy.policy_dir() / 'config.toml', self.home)
        draft.refused.append({
            'id': tid, 'code': 'policy-layout', 'owner_step': False,
            'words': f"SiftFetch's settings file {label} is laid out in a way SiftFetch can't edit in place.",
            'what_to_do': error('policy-layout')['what_to_do'], 'cause': f'policy-layout: {label}',
            'rewrite': {'policy_rewrite': copy.deepcopy(self._offer_request)}})

    def _draft_wrapped(self, kind, body, draft):
        """Another request, drafted with one owner choice added: the whole-file rewrite of
        SiftFetch's own TOML settings file, or making a read-only app file writable first.
        Either is listed in the native confirmation, even for a change that only raises."""
        if kind == 'policy_rewrite':
            if not isinstance(body, dict) or not body or 'policy_rewrite' in body or 'make_writable' in body:
                draft.malformed = True
                return draft
            inner_request, path = body, policy.policy_dir() / 'config.toml'
        else:
            if not isinstance(body, dict) or set(body) != {'id'} or type(body['id']) is not str:
                draft.malformed = True
                return draft
            found = self._issued.get(body['id'])
            if found is None or found[1] is None:
                draft.refuse(None, 'bad-request')
                return draft
            path, inner_request = found
        saved = (self._policy_rewrite, self._writable_ok)
        try:
            if kind == 'policy_rewrite':
                self._policy_rewrite = True
            else:
                self._writable_ok = (path,)
            inner = self._draft(inner_request)
            if inner.malformed or inner.refused or not inner.steps:
                return inner
            label = client_entries_label(path, self.home)
            if kind == 'policy_rewrite':
                inner.items.append({'words': f'Rewrite {label}: every setting is kept; comments and layout in it are '
                                             'not. A backup is saved first.', 'files': [label], 'replaces': True})
                inner.weaken(f'Rewrite SiftFetch\'s settings file {label}: settings kept, comments and layout not; '
                             'a backup is saved first.', None, None)
                inner.confirm_lead = "This rewrites SiftFetch's settings file without its comments and layout. "
            else:
                inner.steps.insert(0, ('make-writable', body['id']))
                inner.items.insert(0, {'words': f'Make {label} writable: this clears the read-only setting on it, '
                                                'which you or a program set.', 'files': [label], 'replaces': True})
                inner.weaken(f'Make {label} writable (clears its read-only setting).', None, None)
            inner.fingerprint = self._fingerprint({kind: body}, inner.steps)
            return inner
        finally:
            self._policy_rewrite, self._writable_ok = saved

    def _issued_file(self, ident):
        found = self._issued.get(ident)
        if found is None:
            raise ValueError('bad-request')
        return found

    def _file_offers(self, refusal, exc, request):
        """Attach in-window next steps to a refusal about one file: show it in its folder,
        and for a read-only file, make it writable and try again. The page gets an id."""
        if exc.path is None or refusal.get('code') not in ('file-read-only', 'file-link', 'file-unreadable'):
            return refusal
        ident = secrets.token_urlsafe(12)
        self._issued[ident] = (Path(exc.path), copy.deepcopy(request))
        while len(self._issued) > 32:
            self._issued.pop(next(iter(self._issued)))
        refusal['file_id'] = ident
        refusal['can_show'] = self._reveal is not None
        if refusal['code'] == 'file-read-only' and request is not None:
            refusal['writable'] = True
        return refusal

    def reveal(self, ident):
        """Open the system file manager at the file a refusal named; the page sends the id."""
        with self._lock:
            found = self._issued.get(ident) if type(ident) is str else None
            if found is None:
                return {'error': error('bad-request')}
            if self._reveal is None:
                return {'error': error('reveal-unavailable')}
            path = found[0]
        if not self._reveal.show(path):
            return {'error': error('reveal-failed')}
        return {'shown': True}

    def _restore_source(self, client, scope, index):
        """(target path, newest SiftFetch backup of it that parses); ValueError when there is none."""
        paths = cli._owned_targets(client, scope, self.home, self.project)
        if type(index) is not int or not 0 <= index < len(paths):
            raise ValueError('bad-request')
        found = client_entries.backups(paths[index])
        if not found:
            raise ValueError('no-backup')
        return paths[index], found[0][0]

    def _draft_restore(self, body, draft):
        if not isinstance(body, dict) or set(body) != {'client', 'scope', 'file'}:
            draft.malformed = True
            return draft
        client, scope, index = body['client'], body['scope'], body['file']
        if type(client) is not str or client not in _CLIENT_NAMES or type(scope) is not str or \
                scope not in self.scopes or (client == 'codex' and scope == 'project'):
            draft.refuse(None, 'bad-request')
            return draft
        try:
            path, backup = self._restore_source(client, scope, index)
        except ValueError:
            draft.refuse(None, 'bad-request', words='There is no backup of that file to restore.',
                         what='Choose Check again.')
            return draft
        label = client_entries_label(path, self.home)
        when = client_entries.backups(path)[0][1].strftime('%Y-%m-%d %H:%M')
        draft.steps.append(('restore', client, scope, index))
        draft.items.append({'words': f'Put back the copy of {label} SiftFetch saved on {when}. The current file is '
                                     'kept as a backup too.', 'files': [label], 'replaces': True})
        draft.weaken(f'Restore {label} ({_CLIENT_NAMES[client]}) from the copy SiftFetch saved on {when}; the '
                     'current file is kept as a backup.', 'T1' if client == 'claude' else 'T2', None)
        return self._finish(draft, {'restore': body})

    def _draft_initialize(self, body, draft):
        if body is not True:
            draft.malformed = True
            return draft
        missing = self._missing_stems()
        if not missing:
            draft.notes.append("SiftFetch's settings files are all there; nothing to create.")
            return draft
        if len(missing) == len(_POLICY_STEMS):
            draft.refuse(None, 'bad-request', words='There are no settings files yet.',
                         what='Use Set up on the Overview screen.')
            return draft
        draft.steps.append(('initialize-missing',))
        draft.items.append({'words': 'Create the missing starter settings files: ' + ', '.join(missing)
                                     + '. Files that exist are not changed.',
                            'files': ['SiftFetch settings folder (missing starter files)']})
        draft.notes.append('Add your protected values in your editor afterwards; SiftFetch never asks for them here.')
        return self._finish(draft, {'initialize': True})

    def _draft_shortcut(self, action, draft):
        if action not in ('add', 'remove'):
            draft.malformed = True
            return draft
        current = self._shortcut_state()['state']
        where = shortcuts.describe()
        if action == 'add':
            if current == shortcuts.PRESENT:
                draft.notes.append(f'The {where} is already there; nothing to change.')
                return draft
            words = (f'Update the {where} so it opens this SiftFetch install.' if current == shortcuts.DIFFERENT
                     else f'Add the {where}, which opens this window without a terminal. It holds no password or '
                          'session key.')
        else:
            if current == shortcuts.MISSING:
                draft.notes.append(f'There is no {where}; nothing to remove.')
                return draft
            words = f'Remove the {where}. SiftFetch and its settings stay as they are.'
        draft.steps.append(('shortcut', action))
        draft.items.append({'words': words, 'files': [where]})
        return self._finish(draft, {'shortcut': action})

    # --- applying ----------------------------------------------------------------------

    def apply(self, plan_id):
        """Re-plan from the current files and write only if nothing changed.

        ``{results: [{words, ok, code, what_to_do}], changed, fallback}``. A plan is
        used once. A plan with any weakening or removal raises one native
        confirmation listing all of them, built here from the plan; anything but
        Yes changes nothing, the plan's raises included. The files are checked
        again after the dialog closes, since it may stay open for two minutes.
        """
        if not self._applying.acquire(blocking=False):
            return {'results': [_result(error('apply-busy')['words'], False, 'apply-busy')], 'changed': False,
                    'fallback': []}
        try:
            with self._lock:
                if type(plan_id) is not str or plan_id not in self._plans:
                    return {'error': error('bad-request')}
                request, fingerprint = self._plans.pop(plan_id)
                draft = self._redraft(request, fingerprint)
                if draft is None:
                    return _changed_since('your files changed since this plan was shown')
                if not draft.weakens:
                    return {'results': self._run(draft.steps), 'changed': True, 'fallback': []}
            answer = self._ask(draft)
            if answer != 'yes':
                code = {'no': 'confirmation-declined', 'timeout': 'confirmation-timeout',
                        'unavailable': 'confirmation-unavailable'}.get(answer, 'confirmation-failed')
                fallback = draft.fallbacks if code in ('confirmation-unavailable', 'confirmation-failed') else []
                return {'results': [_result(error(code)['words'], False, code)], 'changed': False,
                        'fallback': fallback}
            with self._lock:
                if self._redraft(request, fingerprint) is None:
                    return _changed_since('your files changed while the confirmation window was open')
                return {'results': self._run(draft.steps), 'changed': True, 'fallback': []}
        finally:
            self._applying.release()

    def _redraft(self, request, fingerprint):
        """The plan drafted again from the current files, or None when anything differs."""
        try:
            draft = self._draft(request)
        except Exception:
            return None
        if draft.malformed or draft.refused or draft.fingerprint != fingerprint:
            return None
        return draft

    def _ask(self, draft):
        """The confirmer's answer for this draft's weakenings; any failure is 'error'."""
        if self._confirm is None:
            return 'unavailable'
        lines = '\n'.join('- ' + line for line in draft.weakens)
        one = len(draft.weakens) == 1
        text = (f'The SiftFetch settings window asks for {"this change" if one else "these changes"}. '
                f'{"It makes" if one else "Each makes"} protection weaker, or removes or replaces an entry '
                f'SiftFetch wrote:\n\n{lines}\n\nChoose Yes only if you asked for {"it" if one else "them"} '
                'yourself. Choose No to change nothing.')
        try:
            answer = self._confirm.ask(text)
        except Exception:
            return 'error'
        return answer if answer in ('yes', 'no', 'timeout', 'unavailable') else 'error'

    def _run(self, steps):
        results, written = [], False
        sink = io.StringIO()
        for step in steps:
            try:
                with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
                    outcome = self._step(step)
            except policy.PolicyError:
                outcome = (False, 'policy-unreadable', None)
            except ValueError as exc:
                outcome = (False, _install_code(exc), step[1] if len(step) > 1 else None)
            except Exception:
                outcome = (False, 'write-failed', None)
            if isinstance(outcome, dict):  # A specific refusal from the client-entry planner.
                results.append({'ok': False, **outcome, 'cause': outcome.get('cause', outcome['code'])})
                if written:
                    results.append(_result(error('partial-write')['words'], False, 'partial-write'))
                break
            ok, code, words = outcome
            if ok:
                written = written or step[0] in ('initialize', 'tighten', 'install', 'loosen', 'client', 'restore',
                                                 'initialize-missing', 'shortcut')
                if words:
                    results.append(_result(words, True, None))
                continue
            client = step[1] if step[0] in ('install', 'validate') else None
            results.append(_result(error(code, client)['words'], False, code, client))
            if written:
                results.append(_result(error('partial-write')['words'], False, 'partial-write'))
            break
        sink.close()
        return results

    def _step(self, step):
        """(ok, code, words) for one step; writes only through the reused writers."""
        kind = step[0]
        if kind == 'initialize':
            if not self._fresh():
                return False, 'refused-not-tightening', None
            cli.initialize()
            return True, None, "Created SiftFetch's starter settings files."
        if kind == 'validate':
            cli.install(step[1], step[2], home=self.home, project=self.project, _plan_only=True)
            return True, None, None
        if kind == 'tighten':
            result = management.tighten(step[1], rewrite=step[3])
            if result['ok']:
                return True, None, 'Saved the stronger setting in your settings file.'
            return False, 'partial-write' if result['changed_files'] else (
                result.get('code') or 'refused-not-tightening'), None
        if kind == 'make-writable':
            path, _ = self._issued_file(step[1])
            try:
                client_entries.make_writable(path)
            except client_entries.Refusal as exc:
                return {**_entry_refusal(exc, 'claude', 'user', self.home, self.project)}
            return True, None, f'Made {client_entries_label(path, self.home)} writable.'
        if kind == 'install':
            if cli.install(step[1], step[2], True, home=self.home, project=self.project, _notes=False):
                return False, 'client-changed', None
            self._configured.add((step[1], step[2]))
            return True, None, (f'Set up SiftFetch in {_CLIENT_NAMES[step[1]]}. '
                                f'Restart {_CLIENT_NAMES[step[1]]}, then run checks to confirm it.')
        if kind == 'client':
            _, action, client, scope, rewrite = step
            plan, problem = self._entry_plan(action, client, scope, rewrite)
            if problem:
                return problem
            try:
                client_entries.apply(plan, removing=action == 'remove')
            except client_entries.Refusal as exc:
                request = {action: {'client': client, 'scope': scope, **({'rewrite': True} if rewrite else {})}}
                return self._file_offers(_entry_refusal(exc, client, scope, self.home, self.project), exc, request)
            name = _CLIENT_NAMES[client]
            if action == 'remove':
                self._configured.discard((client, scope))
                cli._remove_unused_shortcut()
                return True, None, f'Removed SiftFetch from {name}; a backup of each changed file was kept. Restart {name}.'
            self._configured.add((client, scope))
            cli._add_shortcut()
            return True, None, (f"Replaced SiftFetch's entries in {name}; a backup of each changed file was kept. "
                                f'Restart {name}, then run checks to confirm it.')
        if kind == 'restore':
            _, client, scope, index = step
            path, backup = self._restore_source(client, scope, index)
            try:
                client_entries.restore(path, backup)
            except client_entries.Refusal as exc:
                return _entry_refusal(exc, client, scope, self.home, self.project)
            return True, None, f'Restored {client_entries_label(path, self.home)} from its backup. Choose Check again.'
        if kind == 'loosen':
            result = management.loosen(step[1], rewrite=step[2])
            if not result['ok']:
                return False, 'partial-write' if result['changed_files'] else (
                    result.get('code') or 'refused-not-tightening'), None
            if not result['changed_files']:
                return True, None, 'Nothing needed changing: your settings file already had that.'
            return True, None, 'Saved the change in your settings file.'
        if kind == 'initialize-missing':
            if not self._missing_stems():
                return False, 'refused-not-tightening', None
            cli.initialize()
            return True, None, 'Created the missing starter settings files.'
        if kind == 'shortcut':
            try:
                if step[1] == 'add':
                    done = shortcuts.create() == shortcuts.PRESENT
                else:
                    shortcuts.remove()
                    done = shortcuts.state() == shortcuts.MISSING
            except Exception:
                done = False
            if not done:
                return False, 'shortcut-failed', None
            where = shortcuts.describe()
            return True, None, (f'Added the {where}.' if step[1] == 'add' else f'Removed the {where}.')
        return False, 'bad-request', None

    # --- owner steps ---------------------------------------------------------------------

    def owner_step(self, toggle, *, open_editor=False):
        """What lowering one toggle takes: ``{file_label, key, new_text, opened, notes, error}``.

        Never writes. With open_editor, opens the owner's editor on the policy
        file through management.open_editor; a client toggle shows the uninstall
        command instead.
        """
        with self._lock:
            info = {row['id']: row for row in _INFO}
            if type(toggle) is not str or (toggle not in _SPECS and toggle not in info) or \
                    type(open_editor) is not bool:
                return {'error': error('bad-request')}
            if settings_source.mode()['mode'] == 'suite':
                return {'error': error(settings_source.UNSUPPORTED)}
            spec = _SPECS.get(toggle)
            if spec and spec['kind'] == 'unavailable':
                return {'error': {**error('bad-request'), 'words': spec['unavailable'], 'what_to_do': _NOTHING_HERE}}
            if spec and spec['kind'] == 'client':
                return {'file_label': 'A terminal', 'key': None, 'opened': False, 'error': None,
                        'new_text': self._uninstall_command(spec['client'], 'user'),
                        'notes': [_COMMAND_NOTE, 'The command asks you to type uninstall to confirm.',
                                  'Turning this off lets the agent read web pages without SiftFetch checking them.']}
            stem = info[toggle]['file'] if toggle in info else 'config'
            if stem is None:
                return {'error': error('bad-request')}
            base = policy.policy_dir()
            path = base / (stem + ('.toml' if (base / (stem + '.toml')).exists() else '.json'))
            step = {'file_label': _display_path(path), 'key': None, 'new_text': None, 'opened': False,
                    'error': None, 'notes': []}
            if spec:
                config = None if self._read_only() else self._config()
                current = _values(config)[toggle] if config is not None else None
                if not isinstance(current, str):
                    current = None  # only shell_fetch has a value-specific step
                name = spec['lowers'].get(current, spec['lowers'][None])
                if name == 'paths':
                    step.update(key='guard_lock.paths',
                                new_text="the same list without SiftFetch's package and Python folders")
                    step['notes'].append("This makes protection weaker. Agents can change SiftFetch's own program "
                                         'files again.')
                elif name == 'blocked-domain':
                    # Never an empty list: that would unblock every site, and the sites are never shown.
                    step.update(key='blocked_domains', new_text='the same list without the site you want to unblock')
                    step['notes'].append('This makes protection weaker. ' + _PLAIN_COSTS[name])
                else:
                    key, replacement, _ = cli._COSTS[name]
                    if key == 'guard_lock' and isinstance((config or {}).get('guard_lock'), dict):
                        key = 'guard_lock.enabled'  # the lock is a table here; its enabled line is the one to change
                    step.update(key=key, new_text=cli._toml_value(replacement))
                    step['notes'].append('This makes protection weaker. ' + _PLAIN_COSTS[name])
                if toggle == 'T4' and not _browser_extra():
                    step['notes'].append("Real-browser reads also need SiftFetch's optional browser support "
                                         'installed.')
                if toggle == 'T9':
                    step['notes'].append('SIFTFETCH_ENABLED=0 in the environment also turns these checks off; '
                                         'this window never changes it.')
            else:
                if toggle == 'search-api-key':
                    step.update(key='providers.brave_api.key', new_text=_SEARCH_KEY_TEMPLATE)
                    step['notes'].append('Get a key at api-dashboard.search.brave.com, then paste it in place of the '
                                         'words in quotes.')
                step['notes'].append('Values are edited only in your editor and never shown here.')
            step['notes'].append('Save the file, then choose Check again.')
            if open_editor:
                try:
                    self._open_editor(path)
                    step['opened'] = True
                except Exception:
                    step['error'] = error('editor-failed')
            return step


    # --- the project -------------------------------------------------------------------

    def choose_project(self):
        """Raise the native folder picker and use the chosen folder for project scope.

        The path never comes from a request: only the picker supplies it, and it
        stays in memory. ``{project: {name}, changed}`` or ``{error, command}``.
        """
        if self._read_only():
            return {'error': error(self._read_only())}
        try:
            available = self._picker is not None and self._picker.available() is True
        except Exception:
            available = False
        command = python_command('siftfetch', 'settings', '--project', '"<project folder>"')
        if not available:
            return {'error': error('picker-unavailable'), 'command': command}
        try:
            status, folder = self._picker.pick('Choose the project folder for SiftFetch settings')
        except Exception:
            status, folder = 'error', None
        if status == 'cancelled':
            return {'project': self._project_view(), 'changed': False}
        if status != 'chosen' or not isinstance(folder, Path):
            return {'error': error('picker-unavailable'), 'command': command}
        try:
            folder = folder.resolve()
            cli._safe_path(folder)
            refused = not folder.is_dir() or folder.is_relative_to(policy.policy_dir().absolute().resolve())
        except (ValueError, OSError):
            refused = True
        if refused:
            return {'error': error('project-refused')}
        with self._lock:
            self.project = folder
            self._plans.clear()
        return {'project': self._project_view(), 'changed': True}

    def clear_project(self):
        with self._lock:
            changed = self.project is not None
            self.project = None
            self._plans.clear()
        return {'project': None, 'changed': changed}

    def _project_view(self):
        return {'name': self.project.name or str(self.project)} if self.project else None


_NO_CONFIRM_WORDS = ("This makes protection weaker, and no system confirmation window can be shown here, so you "
                     'make this change yourself.')
_CONFIRM_WEAKER = 'This makes protection weaker. '
_CONFIRM_REPLACE = "This overwrites an entry SiftFetch didn't write in this form. "
_CONFIRM_PAGE_WORDS = ('When you choose Apply, a SiftFetch confirmation window from your operating system appears '
                       'and names each change. Choose Yes there to make the changes; No, closing it, or no answer '
                       'within 2 minutes changes nothing.')


def _changed_since(reason):
    return {'results': [_result(f'Nothing was changed: {reason}.', False, 'refused-not-tightening')],
            'changed': False, 'fallback': []}


def _lowering(tid, value, config):
    """(policy change, plain cost) that sets one toggle to a lower or sideways value, or None."""
    spec = _SPECS[tid]
    if spec['kind'] not in ('choice', 'switch'):
        return None
    lock = config.get('guard_lock', False)
    if tid == 'T11':
        change = {'guard_lock': {'enabled': False}} if isinstance(lock, dict) else {'guard_lock': False}
        return change, _PLAIN_COSTS['guard-lock']
    if tid == 'T12':
        if not isinstance(lock, dict):
            return None
        paths = [p for p in lock.get('paths', []) if not any(_same_folder(p, f) for f in _install_folders())]
        return {'guard_lock': {'paths': paths}}, _PLAIN_COSTS['paths']
    key = spec['key']
    change = {'browser_fetch': {'mode': value}} if key == 'browser_fetch.mode' else {key: value}
    if tid == 'T3':
        cost = _PLAIN_COSTS['shell-deny' if value == 'reroute' else 'shell-reroute']
    elif tid == 'T5':
        cost = _PLAIN_COSTS['spotlight-words' if value == 'words' else 'spotlight-on']
    elif tid == 'T10':
        cost = _PLAIN_COSTS['secret-files-standard' if value == 'standard' else 'secret-files']
    else:
        cost = _PLAIN_COSTS[spec['lowers'][None]]
    return change, cost


def _differing_part(exc):
    """Which of SiftFetch's entries differs, in words, from an install refusal."""
    text = str(exc)
    if 'hook differs' in text:
        return 'hook entry (which tools the app sends to SiftFetch)'
    if 'server differs' in text:
        return "tools entry (SiftFetch's MCP server)"
    return 'entry'


def client_entries_label(path, home=None):
    """An app settings file in home-relative form (~\\.codex\\config.toml), never the account name."""
    path = Path(path)
    for base in (home, Path.home()):
        if base is None:
            continue
        try:
            return os.path.join('~', path.absolute().relative_to(Path(base).absolute()))
        except ValueError:
            continue
    return _display_path(path)


def _target_label(client, scope, path, home):
    """The plain name of one app settings file with its home-relative path."""
    names = dict(zip((p.absolute() for p in cli._owned_targets(client, scope, home, None)
                      if scope == 'user'), _TARGET_LABELS.get((client, scope), ())))
    label = client_entries_label(path, home)
    plain = names.get(Path(path).absolute())
    return f"{re.sub(r' [(][^)]*[)]$', '', plain)} ({label})" if plain else label


# One cause, one message: each refusal names the app, the file (home-relative)
# and, for a shape problem, the part by its role. Never contents or values.
_ENTRY_WORDS = {
    'file-link': "{file} ({app}) is a link or junction, so SiftFetch won't write through it.",
    'file-unreadable': "SiftFetch can't open {file} ({app}).",
    'file-not-json': "{file} ({app}) isn't valid JSON, so {app} can't read it either.",
    'file-not-toml': "{file} ({app}) isn't valid TOML, so {app} can't read it either.",
    'file-shape': ("In {file} ({app}), {part} isn't the kind of value {app} expects, so SiftFetch can't add its "
                   'entry without replacing it.'),
    'file-read-only': "{file} ({app}) is read-only, so SiftFetch can't change it.",
    'verify-failed': ("SiftFetch read {file} ({app}) back and found a setting it didn't mean to change, so it put "
                      'the file back as it was. Nothing was changed.'),
    'rewrite-failed': "SiftFetch couldn't rewrite {file} ({app}) with every setting kept, so nothing was changed.",
    'inside-policy-folder': ("{file} ({app}) is inside SiftFetch's own settings folder, which SiftFetch never "
                             'writes for an app.'),
    'client-changed': '{file} ({app}) changed after this review was shown, so nothing was changed.',
    'client-layout': "{file} ({app}) is laid out in a way SiftFetch can't edit in place.",
    'write-failed': "SiftFetch couldn't save {file} ({app}), so nothing was changed.",
}


def _entry_refusal(exc, client, scope, home=None, project=None):
    """``{code, words, what_to_do, cause[, restore]}`` for a client_entries.Refusal."""
    code = exc.code if exc.code in ERRORS else 'write-failed'
    label = client_entries_label(exc.path, home) if exc.path is not None else "the app's settings file"
    words = _ENTRY_WORDS.get(code, ERRORS[code][0]).format(file=label, app=_CLIENT_NAMES[client],
                                                          part=exc.part or 'a section')
    what = ERRORS[code][1]
    if code == 'client-changed':
        what = ('Close ' + _CLIENT_NAMES[client] + ' if it is running, then choose the change again.')
    refusal = {'code': code, 'words': words, 'what_to_do': what,
               'cause': f'{exc.code}: {label}' + (f'; {exc.part}' if exc.part else '')}
    if code in ('file-not-json', 'file-not-toml') and exc.path is not None:
        found = client_entries.backups(exc.path)
        targets = [p.absolute() for p in cli._owned_targets(client, scope, home, project)]
        if found and exc.path.absolute() in targets:
            refusal['restore'] = {'client': client, 'scope': scope, 'file': targets.index(exc.path.absolute()),
                                  'when': found[0][1].strftime('%Y-%m-%d %H:%M')}
            refusal['what_to_do'] = ('Choose Restore the backup to put back the copy SiftFetch saved on '
                                     f"{refusal['restore']['when']}.")
    return refusal


class _Draft:
    def __init__(self):
        self.items, self.refused, self.notes, self.steps = [], [], [], []
        self.weakens, self.fallbacks = [], []
        self.malformed = False
        self.fingerprint = None
        self.offer = None
        self.confirm_lead = None

    def weaken(self, line, tid, command):
        """One line of the native confirmation, and the owner step that replaces it
        where no confirmation can be shown: a command, or the toggle's editor step."""
        self.weakens.append(line)
        if not any(f['id'] == tid and f['command'] == command for f in self.fallbacks):
            self.fallbacks.append({'id': tid, 'command': command})

    def refuse(self, tid, code, *, owner_step=False, words=None, client=None, what=None, command=None,
               replace=None):
        """Record a refusal. words and what replace the code's fixed text when the
        refusal has a more exact explanation or next step than the code's own."""
        shown = error(code, client) if code else {'code': None, 'words': '', 'what_to_do': ''}
        entry = {'id': tid, 'code': code, 'words': words or shown['words'],
                 'what_to_do': what or (shown['what_to_do'] if code else _YOURSELF), 'owner_step': owner_step}
        if command:
            entry['command'] = command
            entry['what_to_do'] = what or _COMMAND_NOTE
        if replace:
            entry['replace'] = replace
        self.refused.append(entry)


def _result(words, ok, code, client=None):
    return {'words': words, 'ok': ok, 'code': code, 'what_to_do': error(code, client)['what_to_do'] if code else ''}


def _install_code(exc):
    """A fixed code for a cli.install or management refusal; the text is never returned."""
    if isinstance(exc, policy.PolicyError):
        return 'policy-unreadable'
    text = str(exc)
    if text in ('CLAUDE_CONFIG_DIR must be an absolute path', 'CODEX_HOME must be an absolute path'):
        return 'config-dir-relative'
    if text.startswith('existing siftfetch') and 'differ' in text:
        return 'entry-differs'
    if text == 'settings changed during install; close the client and retry':
        return 'client-changed'
    if text == management.HANDOFF:
        return 'refused-not-tightening'
    if 'malformed' in text or text.endswith(('must be a table/object; repair client config',
                                             'must be an array; repair client config', 'must be a table/object',
                                             'must be an array')):
        return 'client-malformed'
    return 'write-failed'


# ASCII host characters plus non-ASCII letters for international names; idna decides the rest.
_HOST_CHARS = re.compile(r'(\*\.)?[A-Za-z0-9' + chr(0xA1) + '-' + chr(0xFFFF) + r'.-]{1,253}')


def _host_pattern(value):
    """A normalized blocked-site pattern, or None. Paths, URLs, ports, user parts,
    spaces and control characters are refused before domains.domain_pattern runs."""
    if type(value) is not str or not 0 < len(value) <= _MAX_HOST or not _HOST_CHARS.fullmatch(value):
        return None
    if any(ord(c) < 32 or ord(c) == 127 or c.isspace() for c in value) or '..' in value:
        return None
    from siftfetch.domains import domain_pattern
    wildcard = value.startswith('*.')
    try:
        host = domain_pattern(value)
        policy.validate_policy('config.json', {'blocked_domains': [('*.' if wildcard else '') + host]})
    except (ValueError, UnicodeError):
        return None
    return ('*.' if wildcard else '') + host


def _browser_extra():
    import importlib.util
    try:
        return importlib.util.find_spec('playwright') is not None
    except (ImportError, ValueError):
        return False


def read_state(home=None, project=None):
    """The window state for one home and project; see Session.read_state."""
    return Session(home, project).read_state()
