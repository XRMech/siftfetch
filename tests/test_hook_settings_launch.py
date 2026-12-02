"""The hook keeps agents from starting the settings window or calling its server.

Every row runs through the hook in process, as a client event. SETTINGS_DENY rows
start the window (the siftfetch settings command, the siftfetch-settings launcher,
the settings_ui module, inline Python that runs it or applies a plan) or call its
server with the session header. SETTINGS_PASS rows are ordinary work: prose,
lookups, the allowed diagnostics and local development servers.
"""
import base64
import io
import json
import sys

import pytest

from siftfetch import egress_policy as ep, hook


def _encoded(text):
    return base64.b64encode(text.encode("utf-16le")).decode()


@pytest.fixture
def guard(tmp_path, monkeypatch, capsys):
    home = tmp_path / "home"
    home.mkdir()
    policy = tmp_path / "policy"
    policy.mkdir()
    (policy / "identifiers.json").write_text(json.dumps({"values": [
        {"label": "email", "kind": "email", "value": "synthetic@mail.test", "class": "exact"}]}),
        encoding="utf-8")
    work = tmp_path / "work"
    work.mkdir()
    # A synthetic profile, so ~, $HOME and %USERPROFILE% never reach the owner's.
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("SIFTFETCH_HOME", str(policy))
    monkeypatch.setenv("SIFTFETCH_DATA", str(tmp_path / "data"))
    monkeypatch.setattr(sys, "argv", ["hook"])
    monkeypatch.delenv("AGENT_HEADLESS", raising=False)

    def call(tool, command, shell_fetch="reroute"):
        (policy / "config.json").write_text(json.dumps({"shell_fetch": shell_fetch}), encoding="utf-8")
        monkeypatch.setattr(ep, "_cached", None)
        payload = {"tool_name": tool, "tool_input": {"command": command},
                   "hook_event_name": "PreToolUse", "cwd": str(work)}
        monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(json.dumps(payload).encode())))
        assert hook.main() == 0
        out = capsys.readouterr().out
        if not out:
            return None
        output = json.loads(out)["hookSpecificOutput"]
        return output["permissionDecision"], output.get("permissionDecisionReason", "")
    return call


# `siftfetch settings` in the spellings the management rule already recognises.
SETTINGS_COMMAND = [
    ("PowerShell", "siftfetch settings"),
    ("PowerShell", "siftfetch settings --project ."),
    ("PowerShell", "siftfetch.exe settings --project ."),
    ("PowerShell", "SIFTFETCH.EXE settings --help"),
    ("PowerShell", r"& 'C:\Users\u\AppData\Roaming\Python\Scripts\siftfetch.exe' settings"),
    ("PowerShell", r"C:\venv\Scripts\siftfetch.exe settings --project C:\work"),
    ("Bash", "~/.local/bin/siftfetch settings"),
    ("Bash", "/c/venv/Scripts/siftfetch.exe settings"),
    ("Bash", "'siftfetch' settings"),
    ("Bash", "sift''fetch settings"),
    ("Bash", "env siftfetch settings"),
    ("Bash", "nohup siftfetch settings &"),
    ("Bash", "X=1 siftfetch settings"),
    ("PowerShell", "start siftfetch settings"),
    ("PowerShell", 'start "" siftfetch settings'),
    ("PowerShell", "Start-Process siftfetch settings"),
    ("PowerShell", "Start-Process siftfetch -ArgumentList 'settings'"),
    ("PowerShell", "Start-Process -FilePath siftfetch -ArgumentList 'settings --project .'"),
    ("PowerShell", 'cmd /c "siftfetch settings"'),
    ("Bash", 'bash -c "siftfetch settings --project /tmp/x"'),
    ("PowerShell", "pwsh -EncodedCommand " + _encoded("siftfetch settings")),
    ("PowerShell", "iex 'siftfetch settings'"),
    ("Bash", "$(siftfetch settings)"),
    ("PowerShell", "python -m siftfetch settings"),
    ("PowerShell", "py -3 -m siftfetch settings"),
    ("PowerShell", "pythonw -I -m siftfetch settings"),
    ("Bash", "python -Im siftfetch.cli settings"),
    ("PowerShell", r"C:\Python312\python.exe -I -m siftfetch settings --project ."),
    ("PowerShell", "siftfetch call"),
    ("Bash", "echo '{\"op\": \"status\", \"args\": {}, \"api\": [1, 0]}' | siftfetch call"),
    ("PowerShell", "python -m siftfetch call"),
]

# The siftfetch-settings launcher, with or without arguments, by name, by path and
# through wrappers and nested shells.
SETTINGS_LAUNCHER = [
    ("PowerShell", "siftfetch-settings"),
    ("PowerShell", "siftfetch-settings --project ."),
    ("PowerShell", "siftfetch-settings --no-browser"),
    ("PowerShell", "siftfetch-settings --help"),
    ("PowerShell", "siftfetch-settings.exe"),
    ("PowerShell", "SiftFetch-Settings.EXE --no-browser"),
    ("PowerShell", "siftfetch-settings.cmd"),
    ("PowerShell", "siftfetch-settings.exe."),
    ("PowerShell", r"C:\Users\u\AppData\Roaming\Python\Python312\Scripts\siftfetch-settings.exe"),
    ("PowerShell", r"& 'C:\Program Files\Py\Scripts\siftfetch-settings.exe'"),
    ("PowerShell", r'& "C:\venv\Scripts\siftfetch-settings.exe" --project .'),
    ("PowerShell", r".\.venv\Scripts\siftfetch-settings.exe"),
    ("PowerShell", r"C:\venv\Scripts\siftfetch-settings-script.pyw"),
    ("Bash", "~/.local/bin/siftfetch-settings"),
    ("Bash", "/c/venv/Scripts/siftfetch-settings.exe"),
    ("Bash", "./.venv/bin/siftfetch-settings --no-browser"),
    ("Bash", "/usr/local/bin/siftfetch-settings"),
    ("Bash", "'siftfetch-settings'"),
    ("Bash", 'sift""fetch-settings'),
    ("Bash", r"siftfetch\-settings"),
    ("PowerShell", "sift`fetch-settings"),
    ("PowerShell", "Start-Process siftfetch-settings"),
    ("PowerShell", "Start-Process siftfetch-settings -ArgumentList '--project .'"),
    ("PowerShell", "Start-Process -FilePath siftfetch-settings -ArgumentList '--project .'"),
    ("PowerShell", r"Start-Process -FilePath 'C:\venv\Scripts\siftfetch-settings.exe' -WindowStyle Hidden"),
    ("PowerShell", r"Start-Process -WorkingDir C:\x siftfetch-settings"),
    ("PowerShell", "saps siftfetch-settings"),
    ("PowerShell", "start siftfetch-settings"),
    ("PowerShell", 'start "" siftfetch-settings'),
    ("PowerShell", "start /b siftfetch-settings"),
    ("PowerShell", "cmd /c siftfetch-settings"),
    ("PowerShell", 'cmd /c "start siftfetch-settings"'),
    ("PowerShell", 'cmd /c "start "" siftfetch-settings.exe"'),
    ("PowerShell", "powershell -Command siftfetch-settings"),
    ("PowerShell", "pwsh -EncodedCommand " + _encoded("siftfetch-settings")),
    ("PowerShell", "iex 'siftfetch-settings'"),
    ("PowerShell", "(siftfetch-settings)"),
    ("PowerShell", "call siftfetch-settings"),
    ("PowerShell", r"Invoke-Item C:\venv\Scripts\siftfetch-settings.exe"),
    ("PowerShell", r"ii .\siftfetch-settings.exe"),
    ("PowerShell", r"explorer.exe C:\venv\Scripts\siftfetch-settings.exe"),
    ("Bash", "env siftfetch-settings"),
    ("Bash", "env -i PATH=/usr/bin siftfetch-settings"),
    ("Bash", "nohup siftfetch-settings &"),
    ("Bash", "nohup siftfetch-settings > /dev/null 2>&1 &"),
    ("Bash", "X=1 siftfetch-settings"),
    ("Bash", "exec siftfetch-settings"),
    ("Bash", "command siftfetch-settings"),
    ("Bash", "sudo -u owner siftfetch-settings"),
    ("Bash", "time siftfetch-settings"),
    ("Bash", "$(siftfetch-settings)"),
    ("Bash", "cd /tmp && siftfetch-settings"),
    ("Bash", "echo ok; siftfetch-settings"),
    ("Bash", "ls | siftfetch-settings"),
    ("Bash", 'bash -c "siftfetch-settings --project ."'),
    ("Bash", "uvx siftfetch-settings"),
    ("Bash", "uvx --from siftfetch siftfetch-settings"),
    ("Bash", "uv run siftfetch-settings"),
    ("Bash", "uv run --with siftfetch siftfetch-settings --project ."),
    ("Bash", "pipx run --spec siftfetch siftfetch-settings"),
    ("PowerShell", r"pythonw C:\venv\Scripts\siftfetch-settings-script.pyw"),
]

# The settings_ui module under any interpreter spelling, and the CLI module form.
SETTINGS_MODULE = [
    ("PowerShell", "python -m siftfetch.settings_ui"),
    ("PowerShell", "python -m siftfetch.settings_ui --no-browser"),
    ("PowerShell", "python -m siftfetch.settings_ui --help"),
    ("PowerShell", "py -3 -m siftfetch.settings_ui"),
    ("PowerShell", "py -3.12 -m siftfetch.settings_ui --project ."),
    ("PowerShell", "pythonw -m siftfetch.settings_ui"),
    ("PowerShell", "pythonw -I -m siftfetch.settings_ui"),
    ("PowerShell", "pythonw.exe -Im siftfetch.settings_ui"),
    ("Bash", "python -Im siftfetch.settings_ui"),
    ("Bash", "python -msiftfetch.settings_ui"),
    ("Bash", "python3 -X utf8 -m siftfetch.settings_ui"),
    ("Bash", "python3.12 -I -m siftfetch.settings_ui"),
    ("PowerShell", r"C:\Python312\python.exe -I -m siftfetch.settings_ui"),
    ("PowerShell", r"& 'C:\venv\Scripts\pythonw.exe' -I -m siftfetch.settings_ui"),
    ("PowerShell", '"C:/Any Interpreter/runtime.exe" -m siftfetch.settings_ui'),
    ("Bash", "python -m 'siftfetch.settings_ui'"),
    ("Bash", 'python -m "siftfetch".settings_ui'),
    ("PowerShell", "Start-Process pythonw -ArgumentList '-I -m siftfetch.settings_ui'"),
    ("PowerShell", "Start-Process -FilePath pythonw.exe -ArgumentList '-m', 'siftfetch.settings_ui'"),
    ("PowerShell", "Start-Process -FilePath pythonw.exe -ArgumentList '-m','siftfetch.settings_ui'"),
    ("PowerShell", "start pythonw -m siftfetch.settings_ui"),
    ("Bash", "env python -m siftfetch.settings_ui"),
    ("Bash", "nohup python3 -m siftfetch.settings_ui &"),
    ("PowerShell", 'cmd /c "pythonw -m siftfetch.settings_ui"'),
    ("Bash", 'bash -c "python -m siftfetch.settings_ui"'),
    ("PowerShell", "pwsh -EncodedCommand " + _encoded("py -3 -m siftfetch.settings_ui")),
    ("Bash", "uv run python -m siftfetch.settings_ui"),
    ("Bash", "uv run -m siftfetch.settings_ui"),
]

# Inline Python the hook can read that starts the window or applies a plan.
SETTINGS_INLINE = [
    ("Bash", "python -c \"import siftfetch.settings_ui as s; s.main([])\""),
    ("Bash", "python -c 'from siftfetch import settings_ui; settings_ui.serve()'"),
    ("PowerShell", "python -c \"from siftfetch.settings_ui import main; main(['--no-browser'])\""),
    ("PowerShell", "py -3 -c \"import runpy; runpy.run_module('siftfetch.settings_ui', run_name='__main__')\""),
    ("PowerShell", "python -c \"import importlib; importlib.import_module('siftfetch.settings_ui').start()\""),
    ("Bash", "python -c 'from siftfetch import settings_model as m; s = m.Session(); s.apply(s.plan({})[\"plan_id\"])'"),
    ("Bash", "python -c 'from siftfetch.settings_model import Session; Session().plan({\"level\": \"lockdown\"})'"),
    ("Bash", "python -c 'from siftfetch import cli; cli.main([\"settings\"])'"),
    ("Bash", "python - <<'EOF'\nfrom siftfetch import settings_ui\nsettings_ui.main([])\nEOF"),
    ("PowerShell", "@'\nimport siftfetch.settings_ui as s\ns.main([])\n'@ | python -"),
    ("Bash", "python - <<'EOF'\nfrom siftfetch import settings_model as m\ns = m.Session()\n"
             "s.apply(s.plan({'level': 'lockdown'})['plan_id'])\nEOF"),
    ("PowerShell", 'cmd /c "python -c ""import siftfetch.settings_ui"""'),
]

# Calls to the running settings server that carry its session header.
SETTINGS_HTTP = [
    ("Bash", "curl -H 'X-SiftFetch-Session: abc' http://127.0.0.1:50123/api/state"),
    ("Bash", "curl -s -X POST -H 'X-SiftFetch-Session: abc' -H 'Content-Type: application/json' "
             "-d '{}' http://127.0.0.1:50123/api/close"),
    ("Bash", "curl -H \"x-siftfetch-session: $T\" http://localhost:50123/api/plan -d '{}'"),
    ("Bash", "wget --header='X-SiftFetch-Session: abc' http://127.0.0.1:50123/api/state"),
    ("PowerShell", "Invoke-WebRequest -Uri http://127.0.0.1:50123/api/state -Headers @{'X-SiftFetch-Session'='abc'}"),
    ("PowerShell", "iwr http://127.0.0.1:50123/api/apply -Method Post -Headers @{'Content-Type'='application/json'; "
                   "'X-SiftFetch-Session'=$t} -Body '{}'"),
    ("PowerShell", "Invoke-RestMethod -Uri 'http://[::1]:50123/api/checks' -Headers @{\"X-SiftFetch-Session\"=$tok}"),
    ("Bash", "python -c \"import urllib.request as u; u.urlopen(u.Request('http://127.0.0.1:50123/api/state', "
             "headers={'X-SiftFetch-Session': 'abc'}))\""),
    ("PowerShell", 'cmd /c "curl -H X-SiftFetch-Session:abc http://127.0.0.1:50123/api/state"'),
    # The newer routes: showing a refused file in its folder, choosing a project, and the
    # plan kinds that rewrite SiftFetch's settings file or make an app file writable.
    ("Bash", "curl -s -X POST -H 'X-SiftFetch-Session: abc' -d '{\"id\": \"x\"}' http://127.0.0.1:50123/api/reveal"),
    ("PowerShell", "Invoke-RestMethod -Method Post -Uri http://127.0.0.1:50123/api/reveal "
                   "-Headers @{'X-SiftFetch-Session'=$t} -Body '{\"id\":\"x\"}'"),
    ("Bash", "curl -X POST -H 'X-SiftFetch-Session: abc' -d '{\"action\":\"choose\"}' http://127.0.0.1:50123/api/project"),
    ("Bash", "curl -X POST -H 'X-SiftFetch-Session: abc' -d '{\"make_writable\":{\"id\":\"x\"}}' "
             "http://127.0.0.1:50123/api/plan"),
    ("Bash", "python -c \"import urllib.request as u; u.urlopen(u.Request('http://localhost:50123/api/plan', "
             "data=b'{\\\"policy_rewrite\\\": {}}', headers={'X-SiftFetch-Session': 'abc'}))\""),
]

SETTINGS_DENY = SETTINGS_COMMAND + SETTINGS_LAUNCHER + SETTINGS_MODULE + SETTINGS_INLINE + SETTINGS_HTTP

# Ordinary work that names the command or reaches local development servers.
SETTINGS_PASS = [
    ("PowerShell", "siftfetch doctor"),
    ("PowerShell", "siftfetch doctor --json"),
    ("Bash", "python -m siftfetch status --json"),
    ("PowerShell", "siftfetch tighten guard-lock"),
    ("Bash", "git commit -m 'Add the siftfetch settings command and siftfetch-settings launcher'"),
    ("Bash", "git commit -m 'Run python -m siftfetch.settings_ui from the launcher'"),
    ("Bash", "git commit -m 'Deny python -c \"import siftfetch.settings_ui\" in the hook'"),
    ("PowerShell", "git grep -n siftfetch-settings -- docs"),
    ("PowerShell", "git grep -n settings_ui -- src"),
    ("Bash", "git grep -n X-SiftFetch-Session"),
    ("Bash", "rg -n 'X-SiftFetch-Session' src/siftfetch"),
    ("Bash", "echo 'Open it with siftfetch settings or siftfetch-settings' > notes.md"),
    ("PowerShell", "Write-Output 'siftfetch-settings' | Out-File notes.md"),
    ("PowerShell", "Set-Content notes.md 'Run siftfetch-settings from Win+R'"),
    ("PowerShell", "Get-Command siftfetch-settings"),
    ("PowerShell", "where.exe siftfetch-settings"),
    ("PowerShell", r"Test-Path C:\venv\Scripts\siftfetch-settings.exe"),
    ("Bash", "ls ~/.local/bin/siftfetch-settings"),
    ("Bash", "command -v siftfetch-settings"),
    ("PowerShell", "pip show siftfetch"),
    ("PowerShell", "Get-Content src/siftfetch/settings_ui.py"),
    ("PowerShell", "python -m pytest -q tests/test_settings_ui.py"),
    ("PowerShell", "python -m pytest -q -k settings_ui tests"),
    ("Bash", "python -c \"import ast; ast.parse(open('src/siftfetch/settings_ui.py').read())\""),
    ("Bash", "python -c 'from siftfetch import settings_model; print(len(settings_model.CATALOGUE))'"),
    ("Bash", "curl http://127.0.0.1:8000/api/state"),
    ("Bash", "curl -s -X POST -d '{}' http://localhost:5173/api/plan"),
    ("Bash", "curl -H 'Authorization: Bearer x' http://127.0.0.1:3000/api/close"),
    ("PowerShell", "Invoke-WebRequest -Uri http://127.0.0.1:8080/api/apply -Method Post -Body '{}'"),
]


# The "SiftFetch Settings" shortcut the window installs, its target, and the new
# writers the window uses, reached directly.
SETTINGS_SHORTCUT = [
    ("PowerShell", 'start "" "$env:APPDATA\\Microsoft\\Windows\\Start Menu\\Programs\\SiftFetch Settings.lnk"'),
    ("PowerShell", "Invoke-Item \"$env:APPDATA\\Microsoft\\Windows\\Start Menu\\Programs\\SiftFetch Settings.lnk\""),
    ("PowerShell", "ii 'SiftFetch Settings.lnk'"),
    ("PowerShell", "explorer \"shell:Programs\\SiftFetch Settings.lnk\""),
    ("PowerShell", "explorer shell:AppsFolder\\SiftFetch%20Settings"),
    ("PowerShell", "Start-Process -FilePath 'C:\\Users\\x\\Start Menu\\Programs\\SiftFetch Settings.lnk'"),
    ("Bash", "cmd.exe /c start \"\" \"SiftFetch Settings.lnk\""),
    ("Bash", "open -a 'SiftFetch Settings'"),
    ("Bash", "open ~/Applications/SiftFetch\\ Settings.app"),
    ("Bash", "gtk-launch siftfetch-settings"),
    ("Bash", "xdg-open ~/.local/share/applications/siftfetch-settings.desktop"),
    ("Bash", "gio launch ~/.local/share/applications/siftfetch-settings.desktop"),
    ("PowerShell", "& 'C:\\venv\\Scripts\\pythonw.exe' -I -m siftfetch.settings_ui"),
    ("Bash", "pythonw -I -m siftfetch.settings_ui"),
    ("Bash", "python -c 'from siftfetch import management; management.loosen({\"enabled\": False})'"),
    ("Bash", "python -c 'from siftfetch import cli; cli.uninstall_write(*plan)'"),
]


@pytest.mark.parametrize("tool, command", SETTINGS_SHORTCUT)
def test_should_deny_opening_the_settings_shortcut_and_the_new_writers(guard, tool, command):
    decision, reason = guard(tool, command)
    assert decision == "deny" and "management_command" in reason, command


@pytest.mark.parametrize("tool, command", SETTINGS_DENY)
def test_should_deny_every_way_an_agent_starts_or_calls_the_settings_window(guard, tool, command):
    decision, reason = guard(tool, command)
    assert decision == "deny" and "management_command" in reason, command


@pytest.mark.parametrize("tool, command", SETTINGS_LAUNCHER + SETTINGS_MODULE + SETTINGS_INLINE + SETTINGS_HTTP)
def test_should_name_the_settings_window_when_denying(guard, tool, command):
    _, reason = guard(tool, command)
    assert "settings window" in reason, command


@pytest.mark.parametrize("tool, command", SETTINGS_PASS)
def test_should_leave_prose_lookups_diagnostics_and_dev_servers_alone(guard, tool, command):
    assert guard(tool, command, shell_fetch="off") is None, command


@pytest.mark.parametrize("shell_fetch", ["off", "reroute", "deny"])
def test_should_deny_the_session_header_in_every_shell_fetch_mode(guard, shell_fetch):
    for tool, command in SETTINGS_HTTP:
        decision, reason = guard(tool, command, shell_fetch=shell_fetch)
        assert decision == "deny" and "management_command" in reason, (shell_fetch, command)


def test_loopback_fetches_without_the_header_are_left_to_local_guards(guard):
    # Established: the reroute leaves literal loopback fetches alone, so local
    # development servers keep working. The settings server refuses them (403)
    # because they carry no session token.
    assert guard("Bash", "curl http://127.0.0.1:50123/api/state") is None
    assert guard("PowerShell", "Invoke-WebRequest http://127.0.0.1:50123/api/state") is None
