"""The "SiftFetch Settings" shortcut that starts the settings window without a terminal.

Windows: a Start Menu .lnk written through the shell's own IShellLinkW COM
object (ctypes; no PowerShell or helper process). macOS: a minimal
``SiftFetch Settings.app`` in ~/Applications. Linux: a ``.desktop`` entry in
~/.local/share/applications.

The shortcut runs the windowless ``siftfetch-settings`` launcher when it is
installed, else this interpreter's windowless Python with
``-I -m siftfetch.settings_ui``. It holds no session token and no project path:
each launch makes its own token, and the project is chosen in the window.
Nothing here takes text from a request.
"""
from __future__ import annotations

import os
from pathlib import Path
import shlex
import sys
import sysconfig
import uuid

NAME = 'SiftFetch Settings'
_MODULE_ARGS = ('-I', '-m', 'siftfetch.settings_ui')
_DESKTOP_FILE = 'siftfetch-settings.desktop'
_APP_EXECUTABLE = 'siftfetch-settings'

PRESENT, MISSING, DIFFERENT, UNAVAILABLE = 'present', 'missing', 'different', 'unavailable'


def _base():
    """The folder the shortcut lives in. Tests replace this function."""
    home = Path.home()
    if sys.platform == 'win32':
        # APPDATA is used only when it is inside this home; a child process
        # given another home must not write the real profile's Start Menu.
        appdata = os.environ.get('APPDATA')
        roaming = Path(appdata) if appdata and Path(appdata).is_relative_to(home) else home / 'AppData' / 'Roaming'
        return roaming / 'Microsoft' / 'Windows' / 'Start Menu' / 'Programs'
    if sys.platform == 'darwin':
        return home / 'Applications'
    return home / '.local' / 'share' / 'applications'


def location():
    base = _base()
    if sys.platform == 'win32':
        return base / (NAME + '.lnk')
    if sys.platform == 'darwin':
        return base / (NAME + '.app')
    return base / _DESKTOP_FILE


def launcher_path():
    """The installed windowless launcher, or None when it is missing."""
    scripts = Path(sysconfig.get_path('scripts'))
    folders = [scripts, Path(sys.executable).parent]
    names = ('siftfetch-settings.exe',) if sys.platform == 'win32' else ('siftfetch-settings',)
    for folder in folders:
        for name in names:
            if (folder / name).is_file():
                return folder / name
    return None


def _windowless_python():
    executable = Path(sys.executable)
    if sys.platform == 'win32':
        candidate = executable.with_name('pythonw.exe')
        if candidate.is_file():
            return candidate
    return executable


def target():
    """(program, arguments) the shortcut runs."""
    launcher = launcher_path()
    if launcher is not None:
        return str(launcher), ()
    return str(_windowless_python()), _MODULE_ARGS


# --- Windows: IShellLinkW through ctypes ---------------------------------------------

_CLSID_SHELL_LINK = '00021401-0000-0000-C000-000000000046'
_IID_SHELL_LINK_W = '000214F9-0000-0000-C000-000000000046'
_IID_PERSIST_FILE = '0000010b-0000-0000-C000-000000000046'
# vtable slots: IUnknown 0-2; IShellLinkW GetPath 3, SetDescription 7,
# GetArguments 10, SetArguments 11, SetPath 20; IPersistFile Load 5, Save 6.
_RELEASE, _QUERY = 2, 0
_GET_PATH, _SET_DESCRIPTION, _GET_ARGUMENTS, _SET_ARGUMENTS, _SET_PATH = 3, 7, 10, 11, 20
_LOAD, _SAVE = 5, 6


def _guid(text):
    import ctypes

    class GUID(ctypes.Structure):
        _fields_ = [('Data1', ctypes.c_ulong), ('Data2', ctypes.c_ushort), ('Data3', ctypes.c_ushort),
                    ('Data4', ctypes.c_ubyte * 8)]
    return GUID.from_buffer_copy(uuid.UUID(text).bytes_le)


def _call(pointer, slot, *args, argtypes=()):
    import ctypes
    table = ctypes.cast(pointer, ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p)))[0]
    function = ctypes.WINFUNCTYPE(ctypes.HRESULT, ctypes.c_void_p, *argtypes)(table[slot])
    return function(pointer, *args)


class _ShellLink:
    """One IShellLinkW and its IPersistFile, released on exit."""

    def __enter__(self):
        import ctypes
        from ctypes import wintypes
        self.ctypes, self.wintypes = ctypes, wintypes
        ole32 = ctypes.windll.ole32
        self._uninit = ole32.CoInitializeEx(None, 0x2) in (0, 1)
        self.link, self.file = ctypes.c_void_p(), ctypes.c_void_p()
        clsid, iid, persist = _guid(_CLSID_SHELL_LINK), _guid(_IID_SHELL_LINK_W), _guid(_IID_PERSIST_FILE)
        ole32.CoCreateInstance.restype = ctypes.HRESULT
        ole32.CoCreateInstance(ctypes.byref(clsid), None, 1, ctypes.byref(iid), ctypes.byref(self.link))
        _call(self.link, _QUERY, ctypes.byref(persist), ctypes.byref(self.file),
              argtypes=(ctypes.c_void_p, ctypes.c_void_p))
        return self

    def __exit__(self, *exc):
        for pointer in (self.file, self.link):
            if pointer:
                table = self.ctypes.cast(pointer, self.ctypes.POINTER(self.ctypes.POINTER(self.ctypes.c_void_p)))[0]
                self.ctypes.WINFUNCTYPE(self.ctypes.c_ulong, self.ctypes.c_void_p)(table[_RELEASE])(pointer)
        if self._uninit:
            self.ctypes.windll.ole32.CoUninitialize()

    def save(self, path, program, arguments, description):
        w = self.wintypes
        _call(self.link, _SET_PATH, program, argtypes=(w.LPCWSTR,))
        _call(self.link, _SET_ARGUMENTS, arguments, argtypes=(w.LPCWSTR,))
        _call(self.link, _SET_DESCRIPTION, description, argtypes=(w.LPCWSTR,))
        _call(self.file, _SAVE, str(path), True, argtypes=(w.LPCWSTR, w.BOOL))

    def read(self, path):
        ctypes, w = self.ctypes, self.wintypes
        _call(self.file, _LOAD, str(path), 0, argtypes=(w.LPCWSTR, w.DWORD))
        program, arguments = ctypes.create_unicode_buffer(32768), ctypes.create_unicode_buffer(32768)
        # SLGP_RAWPATH (4): the stored path, without environment strings expanded.
        _call(self.link, _GET_PATH, program, len(program), None, 4,
              argtypes=(w.LPWSTR, ctypes.c_int, ctypes.c_void_p, w.DWORD))
        _call(self.link, _GET_ARGUMENTS, arguments, len(arguments), argtypes=(w.LPWSTR, ctypes.c_int))
        return program.value, arguments.value


def _windows_arguments(arguments):
    return ' '.join(arguments)


# --- macOS and Linux text ------------------------------------------------------------

def _desktop_quote(word):
    # The Exec key's quoting: double quotes, with \ " ` $ escaped.
    return '"' + ''.join('\\' + c if c in '\\"`$' else c for c in word) + '"'


def _desktop_text(program, arguments):
    command = ' '.join(_desktop_quote(w) for w in (program, *arguments))
    return ('[Desktop Entry]\nType=Application\nName=' + NAME + '\nComment=Open the SiftFetch settings window\n'
            'Exec=' + command + '\nTerminal=false\nCategories=Settings;\n')


def _app_script(program, arguments):
    return '#!/bin/sh\nexec ' + ' '.join(shlex.quote(w) for w in (program, *arguments)) + '\n'


_PLIST = ('<?xml version="1.0" encoding="UTF-8"?>\n'
          '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
          '<plist version="1.0"><dict>\n<key>CFBundleExecutable</key><string>' + _APP_EXECUTABLE + '</string>\n'
          '<key>CFBundleName</key><string>' + NAME + '</string>\n'
          '<key>CFBundleIdentifier</key><string>io.github.siftfetch.settings</string>\n'
          '<key>CFBundlePackageType</key><string>APPL</string>\n</dict></plist>\n')


def _replace_text(path, text, mode=0o644):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + '.siftfetch-' + uuid.uuid4().hex)
    try:
        with open(temporary, 'x', encoding='utf-8', newline='\n') as stream:
            stream.write(text)
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _refuse_link(path):
    from siftfetch.cli import _safe_path
    _safe_path(path)


# --- the public calls ----------------------------------------------------------------

def state():
    """PRESENT when the shortcut runs this install's launcher, DIFFERENT when it
    exists but runs something else, MISSING, or UNAVAILABLE when it can't be read."""
    path = location()
    try:
        if not path.exists():
            return MISSING
        program, arguments = target()
        if sys.platform == 'win32':
            with _ShellLink() as link:
                found, found_args = link.read(path)
            same = os.path.normcase(found) == os.path.normcase(program) and found_args == _windows_arguments(arguments)
        elif sys.platform == 'darwin':
            script = path / 'Contents' / 'MacOS' / _APP_EXECUTABLE
            same = script.is_file() and script.read_text(encoding='utf-8') == _app_script(program, arguments)
        else:
            same = path.read_text(encoding='utf-8') == _desktop_text(program, arguments)
        return PRESENT if same else DIFFERENT
    except Exception:
        return UNAVAILABLE


def create():
    """Write or rewrite the shortcut for this install; returns the new state."""
    path = location()
    _refuse_link(path.parent)
    program, arguments = target()
    if sys.platform == 'win32':
        path.parent.mkdir(parents=True, exist_ok=True)
        with _ShellLink() as link:
            link.save(path, program, _windows_arguments(arguments), 'Open the SiftFetch settings window')
    elif sys.platform == 'darwin':
        _replace_text(path / 'Contents' / 'Info.plist', _PLIST)
        _replace_text(path / 'Contents' / 'MacOS' / _APP_EXECUTABLE, _app_script(program, arguments), 0o755)
    else:
        _replace_text(path, _desktop_text(program, arguments))
    return state()


def remove():
    """Delete the shortcut; True when one was removed."""
    path = location()
    _refuse_link(path)
    if not path.exists():
        return False
    if sys.platform == 'darwin':
        for name in ('Contents/MacOS/' + _APP_EXECUTABLE, 'Contents/Info.plist'):
            (path / name).unlink(missing_ok=True)
        for folder in ('Contents/MacOS', 'Contents', ''):
            try:
                (path / folder).rmdir()
            except OSError:
                pass  # something else is in the bundle; it stays
        return not path.exists()
    path.unlink()
    return True


def ensure():
    """Create the shortcut when it is missing; (state, created)."""
    current = state()
    if current == MISSING:
        return create(), True
    return current, False


def describe():
    """Plain words for where the shortcut is, for terminal output and the window."""
    if sys.platform == 'win32':
        return 'Start Menu shortcut "' + NAME + '"'
    if sys.platform == 'darwin':
        return '"' + NAME + '" app in your Applications folder'
    return '"' + NAME + '" entry in your applications menu'
