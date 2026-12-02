"""Management commands carried by launchers: every launcher, every management command, both shells.

A launcher is any program that runs a command given as its arguments (timeout,
xargs, find -exec, uv run, Start-Job { }, ...). The hook must recognise the
SiftFetch command wherever it lands in command position, and must still leave
prose that merely names such a command alone. Every row runs through the hook
in process, as a client event.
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
    (policy / "config.json").write_text('{"shell_fetch": "off"}', encoding="utf-8")
    work = tmp_path / "work"
    work.mkdir()
    # A synthetic profile, so ~, $HOME and %USERPROFILE% never reach the owner's.
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("SIFTFETCH_HOME", str(policy))
    monkeypatch.setenv("SIFTFETCH_DATA", str(tmp_path / "data"))
    monkeypatch.setattr(sys, "argv", ["hook"])
    monkeypatch.delenv("AGENT_HEADLESS", raising=False)

    def call(tool, command):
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


# Management commands an agent may not run, in the forms the wrappers carry.
MANAGEMENT = [
    "siftfetch settings",
    "siftfetch configure",
    "siftfetch call",
    "siftfetch search-failures --recent 5",
    "siftfetch uninstall --apply",
    "siftfetch install --client claude --apply",
    "siftfetch-settings --no-browser",
]

# The launcher inventory. CMD marks where the launched command goes.
LAUNCHERS = [
    # POSIX launchers
    "env CMD", "env -i PATH=/usr/bin CMD", "env -S 'CMD'",
    "nohup CMD", "nohup CMD &",
    "time CMD", "time -p CMD",
    "timeout 600 CMD", "timeout -s KILL -k 5 10m CMD", "timeout --preserve-status 5 CMD",
    "nice CMD", "nice -n 10 CMD", "nice -10 CMD",
    "ionice -c 3 CMD", "ionice -c2 -n7 CMD",
    "stdbuf -oL CMD", "stdbuf -o L -e 0 CMD",
    "setsid CMD", "setsid -f CMD",
    "watch CMD", "watch -n 60 CMD", "watch -n 60 'CMD'",
    "xargs CMD", "xargs -0 -n 1 CMD", "xargs -I{} CMD", "echo x | xargs -r CMD",
    "find . -name '*.py' -exec CMD \\;", "find . -execdir CMD {} +", "find . -ok CMD \\;",
    "find . -type f -okdir CMD {} \\;",
    "parallel CMD ::: a b", "parallel -j 2 CMD ::: a",
    "sudo CMD", "sudo -u owner -H CMD", "doas CMD", "doas -u owner CMD",
    "exec CMD", "exec -a name CMD", "command CMD", "command -p CMD", "builtin CMD",
    "eval CMD", "eval 'CMD'",
    "taskset 0x1 CMD", "chrt -f 10 CMD", "flock /tmp/lock CMD", "flock /tmp/lock -c 'CMD'",
    "su -c 'CMD' owner", "unbuffer CMD",
    # Launchers inside launchers
    "nohup timeout 5 CMD", "sudo env X=1 nice CMD", "timeout 5 xargs CMD",
    # PowerShell and cmd launchers
    "Start-Process CMD", "Start-Job { CMD }", "Start-Job -ScriptBlock { CMD }", "Start-ThreadJob { CMD }",
    "Invoke-Command -ScriptBlock { CMD }", "icm { CMD }", "Invoke-Command { CMD } -ArgumentList 1",
    "Invoke-Expression 'CMD'", "iex 'CMD'", "& CMD", "& { CMD }", ". { CMD }",
    "1..2 | ForEach-Object { CMD }", "if ($true) { CMD }", "Start-Job { Write-Output a; CMD }",
    "cmd /c CMD", 'cmd /c "CMD"', "cmd.exe /k CMD", "start CMD", 'start "" CMD', "start /b CMD",
    # Python runners
    "uv run CMD", "uv run --with siftfetch CMD", "uv run --python 3.12 CMD", "uv run --frozen CMD",
    "uv tool run CMD", "uvx CMD", "uvx --from siftfetch CMD",
    "pipx run CMD", "pipx run --spec siftfetch CMD", "poetry run CMD",
    "hatch run CMD", "hatch -e dev run CMD", "pdm run CMD", "pdm run -v CMD",
    "conda run CMD", "conda run -n base CMD", "conda run --no-capture-output -n base CMD",
    "mamba run -n base CMD", "micromamba run -n base CMD",
]

# python -m is the Python runner for a module: the CLI module under each launcher kind.
MODULE_FORMS = [
    "python -m siftfetch configure", "python -m siftfetch.__main__ configure",
    "uv run python -m siftfetch configure", "timeout 5 python -m siftfetch settings",
    "Start-Job { python -m siftfetch settings }", "xargs python -m siftfetch.settings_ui",
    "find . -exec py -3 -m siftfetch call \\;", "conda run -n base python -Im siftfetch uninstall --apply",
    "python -m siftfetch.settings_ui.__main__",
]

TOOLS = ("Bash", "PowerShell")


def test_wrapper_matrix_covers_every_launcher_command_and_shell():
    assert len(LAUNCHERS) * len(MANAGEMENT) * len(TOOLS) >= 1000


@pytest.mark.parametrize("launcher", LAUNCHERS)
def test_should_deny_every_management_command_when_a_launcher_carries_it(guard, launcher):
    missed = []
    for command in MANAGEMENT:
        for tool in TOOLS:
            text = launcher.replace("CMD", command)
            decision = guard(tool, text)
            if not decision or decision[0] != "deny" or "management_command" not in decision[1]:
                missed.append((tool, text))
    assert not missed, missed


@pytest.mark.parametrize("command", MODULE_FORMS)
@pytest.mark.parametrize("tool", TOOLS)
def test_should_deny_the_cli_module_under_launchers(guard, tool, command):
    decision, reason = guard(tool, command)
    assert decision == "deny" and "management_command" in reason, command


# Statically visible spellings that split or assemble the command, the header or the module.
ASSEMBLED_DENY = [
    ("Bash", 'curl -H "X-Sift""Fetch-Session: abc" http://127.0.0.1:5555/api/state'),
    ("Bash", "curl -H 'X-Sift''Fetch-Session: abc' http://127.0.0.1:5555/api/state"),
    ("PowerShell", "$h=@{}; $h['X-SiftFetch-'+'Session']='a'; irm http://127.0.0.1:5/api/state -Headers $h"),
    ("PowerShell", "$n = 'X-Sift' + 'Fetch-Session'; iwr http://127.0.0.1:5/api/state -Headers @{$n='a'}"),
    ("PowerShell", "irm http://127.0.0.1:5/api/state -Headers @{(\"X-Sift\"+\"Fetch-Session\")='a'}"),
    ("Bash", "python -c \"import importlib; importlib.import_module('siftfetch.settings' + '_ui').main([])\""),
    ("PowerShell", "& ('sift'+'fetch') configure"),
    ("PowerShell", "& ('sift'+'fetch-settings')"),
    ("Bash", "python -c \"import siftfetch.cli as c; c.main(['configure'])\""),
    ("Bash", "python -c \"from siftfetch import management; management.tighten({'enabled': False})\""),
    ("Bash", "python - <<'EOF'\nfrom siftfetch import cli\ncli.main(['uninstall', '--apply'])\nEOF"),
]


@pytest.mark.parametrize("tool, command", ASSEMBLED_DENY)
def test_should_deny_commands_assembled_from_visible_pieces(guard, tool, command):
    decision, reason = guard(tool, command)
    assert decision == "deny" and "management_command" in reason, command


# Prose that names a wrapped command, and the commands agents may run through a wrapper.
PROSE_AND_ALLOWED = [
    ("Bash", "git commit -m 'Deny timeout siftfetch settings, uv run siftfetch configure and Start-Job { siftfetch settings }'"),
    ("Bash", 'git commit -m "hook: cover xargs siftfetch configure and find -exec siftfetch call"'),
    ("Bash", "grep -n 'nohup siftfetch configure' docs/hook.md"),
    ("Bash", "rg -n 'uv run siftfetch settings' docs"),
    ("PowerShell", "Select-String -Path docs\\hook.md -Pattern 'Start-Job { siftfetch settings }'"),
    ("Bash", "echo 'timeout 60 siftfetch settings' > notes.md"),
    ("Bash", "echo 'nohup siftfetch configure' | tee -a notes.md"),
    ("PowerShell", "Write-Output 'uvx siftfetch-settings' | Out-File notes.md"),
    ("PowerShell", "Set-Content notes.md 'Start-Job { siftfetch configure }'"),
    ("Bash", "git grep -n 'xargs siftfetch' -- docs"),
    ("Bash", "find . -name '*.md' -exec grep -l 'siftfetch configure' {} \\;"),
    ("Bash", "xargs grep -l siftfetch < files.txt"),
    ("Bash", "timeout 60 python -m pytest -q tests/test_hook.py"),
    ("Bash", "uv run pytest -q tests/test_settings_ui.py"),
    ("Bash", "nohup python -m http.server 8000 &"),
    ("PowerShell", "Start-Job { Get-ChildItem C:\\Projects\\siftfetch }"),
    ("PowerShell", "1..3 | ForEach-Object { Write-Output \"item $_\" }"),
    ("Bash", "uv run siftfetch doctor"),
    ("Bash", "timeout 30 siftfetch status --json"),
    ("Bash", "nohup siftfetch doctor --json &"),
    ("Bash", "watch -n 5 siftfetch status"),
    ("Bash", "uvx --from siftfetch siftfetch doctor"),
    ("Bash", "pipx run siftfetch status --json"),
    ("PowerShell", "Start-Job { siftfetch doctor }"),
    ("PowerShell", "Start-Job { Write-Output a; siftfetch doctor }"),
    ("Bash", "sudo -u owner siftfetch tighten guard-lock"),
    ("Bash", "find . -maxdepth 0 -exec siftfetch doctor \\;"),
    ("Bash", "conda run -n base siftfetch doctor"),
    ("Bash", "python -c \"from siftfetch import management; print(management.management_argv_allowed(['doctor']))\""),
    ("PowerShell", "$h=@{'Authorization'='x'}; irm http://127.0.0.1:5/api/state -Headers $h"),
    ("Bash", "git grep -n 'X-Sift' -- src"),
]


@pytest.mark.parametrize("tool, command", PROSE_AND_ALLOWED)
def test_should_leave_prose_and_allowed_commands_alone_under_launchers(guard, tool, command):
    assert guard(tool, command) is None, command


@pytest.mark.parametrize("tool", TOOLS)
def test_should_keep_help_for_owner_only_commands_denied_like_their_other_forms(guard, tool):
    # Help is allowed for the commands agents may run (doctor, status, install,
    # setup, uninstall, tighten) and for siftfetch itself; the owner-only
    # commands deny every argument list, --help included.
    for command in ("siftfetch settings --help", "siftfetch configure --help", "siftfetch call --help"):
        decision, reason = guard(tool, command)
        assert decision == "deny" and "management_command" in reason, command
    for command in ("siftfetch --help", "siftfetch doctor --help", "siftfetch tighten --help"):
        assert guard(tool, command) is None, command
