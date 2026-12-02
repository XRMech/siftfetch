"""Native operating-system dialogs raised by the settings window's own process.

A web page can click its own buttons, so a weakening or removal is written only
after a confirmation the page cannot give: a system dialog shown by this
process, whose text the server builds from the plan. Cancel is the default
button. Anything other than a clear Yes (no display, a missing tool, an error,
or no answer within TIMEOUT seconds) is a refusal.

The folder picker lets the owner choose a project without typing a path into
the page; the server trusts only a folder the picker returned.

Nothing here takes text from a request: callers pass fixed words. On macOS and
Linux the text reaches the helper as an argument, never inside a script or a
shell command line.
"""
from __future__ import annotations

import html
import os
from pathlib import Path
import shutil
import subprocess
import sys
import threading

TIMEOUT = 120  # seconds the confirmation stays open; no answer means no change
PICK_TIMEOUT = 600  # seconds the folder picker may stay open
TITLE = 'SiftFetch settings'

YES, NO, TIMED_OUT, UNAVAILABLE, ERROR = 'yes', 'no', 'timeout', 'unavailable', 'error'

# Windows MessageBox styles: Yes and No buttons, warning icon, No as the
# default button, system-modal, top-most and brought to the foreground.
_MB_YESNO, _MB_ICONWARNING, _MB_DEFBUTTON2 = 0x4, 0x30, 0x100
_MB_SYSTEMMODAL, _MB_SETFOREGROUND, _MB_TOPMOST = 0x1000, 0x10000, 0x40000
_IDYES, _MB_TIMEDOUT = 6, 32000
_MAC_YES = 'Make this change'


def _windows_ready():
    if sys.platform != 'win32':
        return False
    try:
        import ctypes
        return bool(getattr(ctypes.windll.user32, 'MessageBoxTimeoutW', None))
    except (AttributeError, OSError, ImportError):
        return False


def _linux_display():
    return bool(os.environ.get('DISPLAY') or os.environ.get('WAYLAND_DISPLAY'))


def confirm_available():
    """True when this process can show the confirmation dialog at all."""
    if sys.platform == 'win32':
        return _windows_ready()
    if sys.platform == 'darwin':
        return shutil.which('osascript') is not None
    return _linux_display() and shutil.which('zenity') is not None


def _show_confirm(title, text):
    """Raise the platform's dialog and return YES, NO, TIMED_OUT or UNAVAILABLE."""
    if sys.platform == 'win32':
        if not _windows_ready():
            return UNAVAILABLE
        import ctypes
        from ctypes import wintypes
        box = ctypes.windll.user32.MessageBoxTimeoutW
        box.argtypes = (wintypes.HWND, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.UINT, wintypes.WORD,
                        wintypes.DWORD)
        box.restype = ctypes.c_int
        style = _MB_YESNO | _MB_ICONWARNING | _MB_DEFBUTTON2 | _MB_SYSTEMMODAL | _MB_SETFOREGROUND | _MB_TOPMOST
        answer = box(None, text, title, style, 0, TIMEOUT * 1000)
        return YES if answer == _IDYES else TIMED_OUT if answer == _MB_TIMEDOUT else NO
    if sys.platform == 'darwin':
        program = shutil.which('osascript')
        if program is None:
            return UNAVAILABLE
        script = ('on run argv\n'
                  f'display dialog (item 1 of argv) with title (item 2 of argv) buttons {{"Cancel", "{_MAC_YES}"}} '
                  f'default button "Cancel" cancel button "Cancel" with icon caution giving up after {TIMEOUT}\n'
                  'return (button returned of result) & "|" & (gave up of result)\n'
                  'end run')
        done = subprocess.run([program, '-e', script, text, title], capture_output=True, text=True,
                              timeout=TIMEOUT + 10, stdin=subprocess.DEVNULL)
        if done.returncode != 0:
            return NO  # Cancel ends the script with an error
        button, _, gave_up = done.stdout.strip().partition('|')
        if gave_up.strip() == 'true':
            return TIMED_OUT
        return YES if button == _MAC_YES else NO
    program = shutil.which('zenity')
    if program is None or not _linux_display():
        return UNAVAILABLE
    # zenity reads --text as Pango markup; escaping keeps the words literal.
    done = subprocess.run([program, '--question', '--title=' + title, '--text=' + html.escape(text),
                           '--ok-label=' + _MAC_YES, '--cancel-label=Cancel', '--default-cancel',
                           f'--timeout={TIMEOUT}', '--width=480'],
                          capture_output=True, timeout=TIMEOUT + 10, stdin=subprocess.DEVNULL)
    return YES if done.returncode == 0 else TIMED_OUT if done.returncode == 5 else NO


class NativeConfirm:
    """The confirmer the settings server uses: ``available()`` and ``ask(text)``."""

    def available(self):
        try:
            return confirm_available()
        except Exception:
            return False

    def ask(self, text):
        """YES only for a clear Yes; every failure is ERROR, never YES."""
        if not self.available():
            return UNAVAILABLE
        result = []

        def run():
            try:
                result.append(_show_confirm(TITLE, text))
            except subprocess.TimeoutExpired:
                result.append(TIMED_OUT)
            except Exception:
                result.append(ERROR)
        # The dialog blocks its own thread. A dialog that outlives the timeout
        # (a hung helper) is abandoned as a refusal; the thread ends with the process.
        worker = threading.Thread(target=run, name='siftfetch-confirm', daemon=True)
        worker.start()
        worker.join(TIMEOUT + 15)
        if not result:
            return TIMED_OUT
        answer = result[0]
        return answer if answer in (YES, NO, TIMED_OUT, UNAVAILABLE) else ERROR


# --- folder picker ---------------------------------------------------------------

def picker_available():
    if sys.platform == 'win32':
        try:
            import ctypes
            return bool(ctypes.windll.shell32.SHBrowseForFolderW)
        except (AttributeError, OSError, ImportError):
            return False
    if sys.platform == 'darwin':
        return shutil.which('osascript') is not None
    return _linux_display() and shutil.which('zenity') is not None


def _pick_windows(prompt):
    import ctypes
    from ctypes import wintypes

    class BROWSEINFOW(ctypes.Structure):
        _fields_ = [('hwndOwner', wintypes.HWND), ('pidlRoot', ctypes.c_void_p),
                    ('pszDisplayName', wintypes.LPWSTR), ('lpszTitle', wintypes.LPCWSTR),
                    ('ulFlags', wintypes.UINT), ('lpfn', ctypes.c_void_p), ('lParam', wintypes.LPARAM),
                    ('iImage', ctypes.c_int)]

    ole32, shell32 = ctypes.windll.ole32, ctypes.windll.shell32
    shell32.SHBrowseForFolderW.argtypes = (ctypes.POINTER(BROWSEINFOW),)
    shell32.SHBrowseForFolderW.restype = ctypes.c_void_p
    shell32.SHGetPathFromIDListW.argtypes = (ctypes.c_void_p, wintypes.LPWSTR)
    ole32.CoTaskMemFree.argtypes = (ctypes.c_void_p,)
    initialized = ole32.CoInitializeEx(None, 0x2) in (0, 1)  # apartment-threaded, as the dialog needs
    try:
        name = ctypes.create_unicode_buffer(260)
        # Only file-system folders, in the resizable dialog style.
        info = BROWSEINFOW(None, None, name, prompt, 0x1 | 0x40, None, 0, 0)
        pidl = shell32.SHBrowseForFolderW(ctypes.byref(info))
        if not pidl:
            return None
        try:
            path = ctypes.create_unicode_buffer(32768)
            return path.value if shell32.SHGetPathFromIDListW(pidl, path) else None
        finally:
            ole32.CoTaskMemFree(pidl)
    finally:
        if initialized:
            ole32.CoUninitialize()


def _show_picker(prompt):
    """The folder the owner chose, None when cancelled; raises when no picker can run."""
    if sys.platform == 'win32':
        return _pick_windows(prompt)
    if sys.platform == 'darwin':
        program = shutil.which('osascript')
        script = ('on run argv\nreturn POSIX path of (choose folder with prompt (item 1 of argv))\nend run')
        done = subprocess.run([program, '-e', script, prompt], capture_output=True, text=True,
                              timeout=PICK_TIMEOUT, stdin=subprocess.DEVNULL)
        return done.stdout.strip() or None if done.returncode == 0 else None
    program = shutil.which('zenity')
    done = subprocess.run([program, '--file-selection', '--directory', '--title=' + prompt],
                          capture_output=True, text=True, timeout=PICK_TIMEOUT, stdin=subprocess.DEVNULL)
    return done.stdout.strip() or None if done.returncode == 0 else None


def _reveal(path):
    """Open the system file manager at one file, selected where the platform allows.
    No shell: the path is one argument list element. True when the program started."""
    path = Path(path)
    if sys.platform == 'win32':
        root = os.environ.get('SystemRoot') or r'C:\Windows'
        program = Path(root) / 'explorer.exe'
        args = [str(program), '/select,', str(path)]
    elif sys.platform == 'darwin':
        program = shutil.which('open')
        args = [program, '-R', str(path)] if program else None
    else:
        program = shutil.which('xdg-open')
        args = [program, str(path.parent)] if program else None
    if not args:
        return False
    subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     close_fds=True)
    return True


class NativeReveal:
    """``show(path) -> bool``: the file manager opened at the file. Failures are False."""

    def show(self, path):
        try:
            return bool(_reveal(path))
        except Exception:
            return False


class NativePicker:
    """``available()`` and ``pick(prompt) -> (status, Path or None)``; status is chosen, cancelled or unavailable."""

    def available(self):
        try:
            return picker_available()
        except Exception:
            return False

    def pick(self, prompt):
        if not self.available():
            return UNAVAILABLE, None
        result = []

        def run():
            try:
                result.append(_show_picker(prompt))
            except Exception:
                result.append(ERROR)
        worker = threading.Thread(target=run, name='siftfetch-pick-folder', daemon=True)
        worker.start()
        worker.join(PICK_TIMEOUT + 15)
        if not result or result[0] == ERROR:
            return ERROR, None
        if not result[0]:
            return 'cancelled', None
        folder = Path(result[0])
        return ('chosen', folder) if folder.is_dir() else ('cancelled', None)
