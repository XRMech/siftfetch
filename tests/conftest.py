"""Keep every test away from the installed owner's policy and data."""
import ipaddress
import os
from pathlib import Path
import pytest
import socket
import sys
from types import SimpleNamespace


def _owner_data_folders():
    """Where the owner's sightings log can be: the data folder this environment
    names, and the default one. Read once at import, before any test moves them."""
    from siftfetch import saving
    folders = {saving.data_dir()}
    moved = os.environ.pop("SIFTFETCH_DATA", None)
    try:
        folders.add(saving.data_dir())
    finally:
        if moved is not None:
            os.environ["SIFTFETCH_DATA"] = moved
    return [Path(os.path.abspath(folder)) for folder in folders]


OWNER_DATA_FOLDERS = _owner_data_folders()


@pytest.fixture(autouse=True)
def no_owner_sightings(monkeypatch):
    """Fail any test that would read or write the sightings log in the owner's data folder.

    The recorder swallows its own errors so a fetch never fails on logging;
    the attempt is therefore also recorded and fails the test at teardown.
    Yields ``folders`` (the refused folders) and ``attempts``; a test that
    proves the guard adds a folder and clears the attempts.
    """
    from siftfetch import sightings
    state = SimpleNamespace(folders=list(OWNER_DATA_FOLDERS), attempts=[])
    real = sightings._log_dir

    def guarded():
        folder = Path(os.path.abspath(real()))
        if any(folder == owner or folder.is_relative_to(owner) for owner in state.folders):
            state.attempts.append(str(folder))
            raise AssertionError("The sightings log resolved to the owner's data folder; tests must use "
                                 "the isolated SIFTFETCH_DATA folder")
        return real()
    monkeypatch.setattr(sightings, "_log_dir", guarded)
    yield state
    assert not state.attempts, f"sightings log reached the owner's data folder: {state.attempts}"


@pytest.fixture(autouse=True)
def isolated_defaults(tmp_path, monkeypatch):
    monkeypatch.delenv("SIFTFETCH_RESEARCH_KEY", raising=False)
    monkeypatch.setenv("SIFTFETCH_HOME", str(tmp_path / "isolated-policy"))
    monkeypatch.setenv("SIFTFETCH_DATA", str(tmp_path / "isolated-data"))
    monkeypatch.delenv("SIFTFETCH_DOWNLOAD_DIR", raising=False)
    monkeypatch.delenv("SIFTFETCH_ENABLED", raising=False)
    monkeypatch.delenv("SIFTFETCH_CONTACT_ALIAS", raising=False)
    monkeypatch.delenv("SIFTFETCH_DISABLED_SEARCH_ENGINES", raising=False)
    # The product manifest sits in the account home with no environment
    # override; point the lookup at a synthetic home so the owner's is never read.
    from siftfetch import settings_source
    monkeypatch.setattr(settings_source, "_home", lambda: tmp_path / "isolated-home")
    # Loopback test servers (redirects, budgets, the egress proxy) are local
    # and stay in the suite; anything that leaves the machine fails the test.
    def loopback(address):
        host = address[0] if isinstance(address, tuple) and address else address
        if not isinstance(host, str):
            return False
        try:
            return ipaddress.ip_address(host.split("%")[0]).is_loopback
        except ValueError:
            return host == "localhost"
    def guard(original):
        def no_network(sock, address, *args, **kwargs):
            # Windows implements asyncio's internal wakeup pipe with socketpair.
            # This is process-local signaling, never a request to a service.
            caller = sys._getframe(1)
            if caller.f_code.co_name == "_fallback_socketpair" and caller.f_globals.get("__name__") == "socket":
                return original(sock, address, *args, **kwargs)
            if loopback(address):
                return original(sock, address, *args, **kwargs)
            raise AssertionError("No network in tests: use a loopback server or a mock transport")
        return no_network
    monkeypatch.setattr(socket.socket, "connect", guard(socket.socket.connect))
    monkeypatch.setattr(socket.socket, "connect_ex", guard(socket.socket.connect_ex))
    monkeypatch.setattr(socket.socket, "bind", guard(socket.socket.bind))
    real_getaddrinfo = socket.getaddrinfo
    def no_network(host, *args, **kwargs):
        if loopback((host.decode() if isinstance(host, bytes) else host,)):
            return real_getaddrinfo(host, *args, **kwargs)
        raise socket.gaierror("No DNS in tests: use a mock resolver")
    monkeypatch.setattr(socket, "getaddrinfo", no_network)
    monkeypatch.setattr(socket, "getfqdn", lambda *args: socket.gethostname())


# primp's module-level request functions and both client classes. DDGS builds a
# primp.Client in ddgs.http_client.HttpClient for every engine it runs.
_PRIMP_ENTRY_POINTS = ("Client", "AsyncClient", "request", "get", "head", "options", "delete", "post", "put",
                       "patch")


@pytest.fixture(autouse=True)
def no_live_search(monkeypatch):
    """Fail any test that reaches the search library's own HTTP client.

    DDGS sends its requests through primp, a Rust client whose sockets the guard
    above never sees. Every primp entry point and ddgs's HttpClient.request raise
    here; the attempt is also recorded and fails the test at teardown, because
    the search code catches engine errors and would otherwise report them as an
    ordinary failed search. Tests that replace DDGS or the engines never get this
    far. Yields the list of blocked calls; a test that proves the guard clears it.
    """
    blocked = []

    def refuse(name):
        def live_search(*args, **kwargs):
            blocked.append(name)
            raise AssertionError(f"No live search in tests: {name} reached the search library's HTTP client; "
                                 "replace search.DDGS or the engine instead")
        return live_search

    try:
        import primp
    except ImportError:
        primp = None
    if primp is not None:
        for name in _PRIMP_ENTRY_POINTS:
            if hasattr(primp, name):
                monkeypatch.setattr(primp, name, refuse("primp." + name))
    try:
        from ddgs import http_client
    except ImportError:
        http_client = None
    if http_client is not None:
        monkeypatch.setattr(http_client.HttpClient, "request", refuse("ddgs HttpClient.request"))
    yield blocked
    assert not blocked, f"live search attempted: {blocked}"


@pytest.fixture(autouse=True)
def no_native_dialogs(tmp_path, monkeypatch):
    """No real confirmation dialog, folder picker or shortcut folder in any test.

    A test that reaches the platform dialog or picker fails at teardown even when
    the code under test turns the failure into a refusal; tests inject fakes into
    the settings Session instead. Shortcuts go to this test's folder.
    """
    raised = []
    from siftfetch import native_dialogs, shortcuts

    def refuse(name):
        def show(*args, **kwargs):
            raised.append(name)
            raise AssertionError(f"No real {name} in tests: inject a fake into the settings Session")
        return show
    monkeypatch.setattr(native_dialogs, "_show_confirm", refuse("confirmation dialog"))
    monkeypatch.setattr(native_dialogs, "_show_picker", refuse("folder picker"))
    monkeypatch.setattr(native_dialogs, "_reveal", refuse("file manager"))
    monkeypatch.setattr(shortcuts, "_base", lambda: tmp_path / "isolated-shortcuts")
    yield raised
    assert not raised, f"real native dialog attempted: {raised}"


@pytest.fixture
def fake_git(tmp_path, monkeypatch):
    """A synthetic Git for Windows install, and `launch(shell)` to set PATH as that shell would.

    PowerShell finds git in Git/cmd; Git Bash puts Git/mingw64/bin first.
    Program Files variables are removed so detection never sees this machine.
    """
    root = tmp_path / "fake-programs" / "Git"
    for name in ("cmd/git.exe", "mingw64/bin/git.exe", "bin/bash.exe", "usr/bin/bash.exe"):
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).touch()
    orders = {"powershell": [root / "cmd"],
              "git-bash": [root / "mingw64/bin", root / "usr/bin", root / "cmd"]}
    def launch(shell):
        monkeypatch.setenv("PATH", os.pathsep.join(str(folder) for folder in orders[shell]))
        for name in ("ProgramW6432", "ProgramFiles", "ProgramFiles(x86)"):
            monkeypatch.delenv(name, raising=False)
    launch.root = root
    launch.shells = tuple(orders)
    return launch


@pytest.fixture
def child_env(tmp_path):
    """Environment for a Python child process: this test's variables plus a synthetic profile.

    The child's Path.home() and ~ (the product manifest, the default policy
    folder, client settings) resolve inside tmp_path, never the owner's profile.
    SIFTFETCH_HOME and SIFTFETCH_DATA already point at this test's folders.
    """
    def build(**extra):
        profile = tmp_path / "child-profile"
        profile.mkdir(exist_ok=True)
        env = dict(os.environ, HOME=str(profile), USERPROFILE=str(profile), **extra)
        for name in ("HOMEDRIVE", "HOMEPATH"):
            env.pop(name, None)
        return env
    build.profile = tmp_path / "child-profile"
    return build
