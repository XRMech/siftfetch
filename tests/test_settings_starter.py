"""The double-click settings starters in the repository root, read as text.

They are never run here: running one would open the settings window. The
checks are on what they say: the module they start, the interpreters they
look for, no argument pass-through, no machine paths, line endings, and that
the wheel does not carry them (they are repository-only).
"""
from pathlib import Path
import re
import tomllib

import pytest

ROOT = Path(__file__).resolve().parents[1]
CMD = ROOT / 'SiftFetch Settings.cmd'
COMMAND = ROOT / 'SiftFetch Settings.command'
PAGE_JS = ROOT / 'src' / 'siftfetch' / 'settings_page' / 'app.js'


def _text(path):
    return path.read_bytes().decode('utf-8')


def _code_lines(path, comment):
    """Lines that run, without comments, blank lines or echoed message text."""
    lines = []
    for line in _text(path).splitlines():
        stripped = line.strip()
        if not stripped or re.match(comment, stripped, re.I) or re.match(r'(?:@?echo|printf)\b', stripped, re.I):
            continue
        lines.append(stripped)
    return lines


@pytest.mark.parametrize('path', [CMD, COMMAND], ids=['cmd', 'command'])
def test_should_ship_each_starter_in_the_repository_root(path):
    assert path.is_file()
    assert path.parent == ROOT


@pytest.mark.parametrize('path, comment', [(CMD, r'rem\b|::'), (COMMAND, r'#')], ids=['cmd', 'command'])
def test_should_start_only_the_settings_module(path, comment):
    code = '\n'.join(_code_lines(path, comment))
    assert set(re.findall(r'siftfetch\.\w+', code)) == {'siftfetch.settings_ui'}
    assert re.search(r'-I -m siftfetch\.settings_ui\b', code)
    # Not the CLI command, the launcher, or any other SiftFetch entry.
    assert not re.search(r'siftfetch(?:-|\s+\w|\.exe)|-m\s+siftfetch(?!\.settings_ui\b)', code, re.I)


def test_should_pass_no_arguments_through_in_the_cmd_starter():
    code = '\n'.join(_code_lines(CMD, r'rem\b|::'))
    assert not re.search(r'%\*|%~?[1-9]|%~?[A-Za-z]*[1-9]\b|\bshift\b', code, re.I)
    # %~dp0 (its own folder) is the only parameter it reads.
    assert set(re.findall(r'%~?\w*0', code)) == {'%~dp0'}


def test_should_pass_no_arguments_through_in_the_command_starter():
    code = '\n'.join(_code_lines(COMMAND, r'#'))
    assert not re.search(r'\$[@*#1-9]|\$\{[@*#1-9]|\bshift\b', code)
    assert '"$0"' in code


@pytest.mark.parametrize('path', [CMD, COMMAND], ids=['cmd', 'command'])
def test_should_hold_no_absolute_or_user_path(path):
    text = _text(path)
    assert not re.search(r'[A-Za-z]:[\\/]|\\\\\w', text)
    assert not re.search(r'%(?:USERPROFILE|APPDATA|LOCALAPPDATA|HOMEPATH|USERNAME)%|\$HOME\b|~/|/Users/|/home/', text, re.I)
    if path == COMMAND:
        # The only absolute paths are the POSIX shell and the null device.
        absolute = set(re.findall(r'(?<![\w.$}"])/[\w/]+', text))
        assert absolute <= {'/bin/sh', '/dev/null'}
    else:
        # Every path it runs is under its own folder or found on PATH.
        assert all('%HERE%' in line or '%%~dpP' in line for line in _code_lines(CMD, r'rem\b|::')
                   if re.search(r'\.exe\b', line))


def test_should_find_the_checkouts_own_environment_first_in_the_cmd_starter():
    code = _code_lines(CMD, r'rem\b|::')
    venv = next(i for i, line in enumerate(code) if r'%HERE%.venv\Scripts\python.exe' in line)
    path_python = next(i for i, line in enumerate(code) if 'where python' in line)
    assert venv < path_python
    assert 'set "HERE=%~dp0"' in code
    # Each candidate must import the window before it is started windowless.
    assert sum('-I -c "import siftfetch.settings_ui"' in line for line in code) == 2
    starts = [line for line in code if line.startswith('start ')]
    assert starts and all('pythonw.exe" -I -m siftfetch.settings_ui' in line for line in starts)


def test_should_find_the_checkouts_own_environment_first_in_the_command_starter():
    code = _code_lines(COMMAND, r'#')
    assert 'here=$(cd "$(dirname "$0")" && pwd -P) || exit 1' in code
    assert 'for py in "$here/.venv/bin/python" python3 python; do' in code
    assert any("\"$py\" -I -c 'import siftfetch.settings_ui'" in line for line in code)
    # Started in the background with no terminal output, so the terminal can close.
    assert 'nohup "$py" -I -m siftfetch.settings_ui >/dev/null 2>&1 &' in code


@pytest.mark.parametrize('path', [CMD, COMMAND], ids=['cmd', 'command'])
def test_should_say_what_to_install_when_no_python_is_found(path):
    text = _text(path)
    assert 'No Python with SiftFetch installed was found.' in text
    assert 'Python 3.11 or newer from python.org' in text
    assert re.search(r'^\s*(?:pause|read -r answer)\s*$', text, re.M)
    assert re.search(r'exit(?: /b)? 1\s*$', text)


def test_should_echo_only_inert_text_in_the_cmd_starter():
    for line in _text(CMD).splitlines():
        if re.match(r'\s*echo\b', line, re.I):
            assert not re.search(r'[&|<>^%!()]', line), line


def test_should_keep_the_cmd_starter_free_of_labels_and_delayed_expansion():
    # cmd.exe mis-reads labels in LF-only files; nothing here depends on one.
    text = _text(CMD)
    assert not re.search(r'^\s*:\w|goto|enabledelayedexpansion', text, re.I | re.M)


def test_should_pin_crlf_for_the_cmd_and_lf_for_the_command_starter():
    attributes = (ROOT / '.gitattributes').read_text(encoding='utf-8').splitlines()
    assert '/SiftFetch[[:space:]]Settings.cmd text eol=crlf' in attributes
    assert '/SiftFetch[[:space:]]Settings.command text eol=lf' in attributes
    command = COMMAND.read_bytes()
    assert b'\r' not in command and command.startswith(b'#!/bin/sh\n')
    cmd = CMD.read_bytes()
    # Checkouts write CRLF; a working copy written with LF must not mix the two.
    assert cmd.count(b'\r\n') in (0, cmd.count(b'\n'))
    assert b'\r' not in cmd.replace(b'\r\n', b'')


def test_should_keep_the_starters_out_of_the_wheel():
    project = tomllib.loads((ROOT / 'pyproject.toml').read_text(encoding='utf-8'))
    assert project['build-system']['build-backend'] == 'setuptools.build_meta'
    # Without setuptools-scm or a MANIFEST.in, only the package tree under src is built.
    assert not any('scm' in need for need in project['build-system']['requires'])
    assert not (ROOT / 'MANIFEST.in').exists()
    assert project['tool']['setuptools']['packages']['find']['where'] == ['src']
    for patterns in project['tool']['setuptools']['package-data'].values():
        assert not any('Settings' in pattern or '..' in pattern for pattern in patterns)
    assert not list((ROOT / 'src').rglob('SiftFetch Settings*'))


def test_should_offer_the_shortcut_first_under_the_overview_heading_when_missing():
    js = PAGE_JS.read_text(encoding='utf-8')
    body = js[js.index('function renderStart('):]
    body = body[:body.index('\n  }\n') + 4]
    assert "shortcut && shortcut.state === 'missing') byId('h-overview').after(section)" in body
    assert "else byId('launchers-notice').before(section)" in body
    # The move happens before the early return, so a later state puts it back.
    assert body.index("byId('h-overview').after(section)") < body.index('if (!shortcut) return;')
