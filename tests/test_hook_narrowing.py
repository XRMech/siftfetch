"""The management-command and policy-folder rules, narrowed to real invocations
and real policy paths.

Every row runs through the hook in process, as a client event. MUST_DENY rows
must keep their reason code; PASS rows are ordinary work that must get no
opinion; STILL_DENIED rows are reported false positives the hook keeps denying
because the text could execute or name the folder.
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
    monkeypatch.setattr(ep, "_cached", None)
    monkeypatch.setattr(sys, "argv", ["hook"])
    monkeypatch.delenv("AGENT_HEADLESS", raising=False)
    places = {"<policy>": policy.as_posix(), "<policy_win>": str(policy).replace("/", "\\"),
              "<POLICY>": policy.as_posix().upper(), "<parent>": tmp_path.as_posix()}

    def call(tool, command, cwd="work"):
        for name, value in places.items():
            command = command.replace(name, value)
        payload = {"tool_name": tool, "tool_input": {"command": command},
                   "hook_event_name": "PreToolUse",
                   "cwd": str({"work": work, "parent": tmp_path}[cwd])}
        monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(json.dumps(payload).encode())))
        assert hook.main() == 0
        out = capsys.readouterr().out
        if not out:
            return None
        output = json.loads(out)["hookSpecificOutput"]
        return output["permissionDecision"], output.get("permissionDecisionReason", "")
    return call


HERE_STRING_APOSTROPHE = ("$fm = @'\n---\nstatus: draft\n---\nThe guard doesn't block this.\n"
                          "SiftFetch is a guard for agents.\n'@\nSet-Content notes.md $fm")
FEATURE = r"C:\SampleWorkspace\siftfetch\.dev\planning\features\siftfetch"

# Management invocations: the bare name, a launcher path, the module form,
# through wrappers, separators and nested shells. Each was denied before the
# narrowing and stays denied.
R1_MUST_DENY = [
    ("PowerShell", "siftfetch configure"),
    ("PowerShell", "siftfetch.exe configure"),
    ("PowerShell", "SiftFetch configure"),
    ("PowerShell", "SIFTFETCH.EXE uninstall --apply"),
    ("Bash", '"siftfetch" configure'),
    ("Bash", "'siftfetch' configure"),
    ("PowerShell", "siftfetch"),
    ("PowerShell", "siftfetch setup"),
    ("PowerShell", "siftfetch benchmark"),
    ("PowerShell", "siftfetch doctor --apply"),
    ("PowerShell", "& siftfetch configure"),
    ("PowerShell", r"& 'C:\Users\u\AppData\Roaming\Python\Scripts\siftfetch.exe' configure"),
    ("PowerShell", r'& "C:\Program Files\Py\Scripts\siftfetch.exe" uninstall --apply'),
    ("PowerShell", r"C:\venv\Scripts\siftfetch.exe configure"),
    ("PowerShell", r"C:\venv\Scripts\siftfetch.exe"),
    ("PowerShell", r".\.venv\Scripts\siftfetch.exe uninstall --apply"),
    ("Bash", "/c/venv/Scripts/siftfetch.exe configure"),
    ("Bash", "C:/venv/Scripts/siftfetch.EXE setup"),
    ("Bash", "~/.local/bin/siftfetch configure"),
    ("Bash", "./.venv/bin/siftfetch uninstall --apply"),
    ("Bash", "/usr/local/bin/siftfetch setup"),
    ("PowerShell", r"C:\sample-bin\siftfetch configure"),
    ("Bash", "C:/SampleWorkspace/siftfetch configure"),
    ("Bash", "/c/SampleWorkspace/siftfetch --help --apply"),
    ("PowerShell", "python -m siftfetch configure"),
    ("PowerShell", "py -m siftfetch uninstall --apply"),
    ("PowerShell", r"C:\Python312\python.exe -I -m siftfetch configure"),
    ("PowerShell", '"C:/Any Interpreter/runtime.exe" -m siftfetch install --replace --apply'),
    ("Bash", "python3 -m siftfetch.cli configure"),
    ("PowerShell", "py -3 -I -m siftfetch.cli uninstall --apply --client codex"),
    ("Bash", "python -m siftfetch benchmark"),
    ("Bash", 'bash -c "siftfetch configure"'),
    ("PowerShell", 'powershell -Command "siftfetch configure"'),
    ("PowerShell", 'cmd /c "siftfetch uninstall --apply"'),
    ("Bash", "bash -c 'cmd /c \"siftfetch configure\"'"),
    ("PowerShell", "pwsh -EncodedCommand " + _encoded("siftfetch configure")),
    ("PowerShell", "iex 'siftfetch configure'"),
    ("Bash", "$(siftfetch configure)"),
    ("PowerShell", "(siftfetch configure)"),
    ("PowerShell", "@(siftfetch configure)"),
    ("Bash", "echo $(siftfetch configure)"),
    ("Bash", "echo `siftfetch configure`"),
    ("PowerShell", "Write-Host 'done'; siftfetch is great"),
    ("PowerShell", r"cd C:\SampleWorkspace\siftfetch; siftfetch configure"),
    ("Bash", "cd /c/SampleWorkspace/siftfetch && siftfetch uninstall --apply"),
    ("Bash", "ls | siftfetch configure"),
    ("PowerShell", "$x = siftfetch configure"),
    ("PowerShell", "Start-Process siftfetch -ArgumentList 'configure'"),
    ("PowerShell", "Start-Process -FilePath siftfetch -ArgumentList 'uninstall --apply'"),
    ("Bash", "cat > run.sh <<EOF\nsiftfetch configure --apply\nEOF\nbash run.sh"),
]

# Wrappers and spellings that also run SiftFetch, recognized by the narrowed rule.
R1_NEWLY_DENIED = [
    ("Bash", "env siftfetch configure"),
    ("Bash", "env -i PATH=/usr/bin siftfetch configure"),
    ("Bash", "env -u HOME siftfetch uninstall --apply"),
    ("Bash", "command siftfetch configure"),
    ("Bash", "exec siftfetch configure"),
    ("Bash", "nohup siftfetch configure"),
    ("Bash", "sudo -u owner siftfetch configure"),
    ("Bash", "time siftfetch configure"),
    ("Bash", "X=1 siftfetch configure"),
    ("PowerShell", "start siftfetch configure"),
    ("PowerShell", 'start "" siftfetch configure'),
    ("PowerShell", "start /b siftfetch configure"),
    ("PowerShell", "call siftfetch configure"),
    ("PowerShell", "Start-Process siftfetch configure"),
    ("Bash", "s''iftfetch configure"),
    ("Bash", 'sift""fetch configure'),
    ("Bash", r"sift\fetch configure"),
    ("PowerShell", "sift`fetch configure"),
    ("PowerShell", r"C:\venv\Scripts\siftfetch.exe. configure"),
    ("PowerShell", r"C:\venv\Scripts\siftfetch.cmd configure"),
    ("Bash", "env python -m siftfetch configure"),
    ("Bash", "python -Im siftfetch configure"),
    ("Bash", "python -msiftfetch configure"),
    ("Bash", 'env -S "siftfetch configure"'),
    ("PowerShell", r"Start-Process -WorkingDir C:\x siftfetch configure"),
]

# A path or variable that names a folder called siftfetch, not the program.
R1_PASS = [
    ("PowerShell", r"$root = 'C:\SampleWorkspace\siftfetch'; Get-ChildItem $root"),
    ("Bash", r"$root = 'C:\SampleWorkspace\siftfetch'; Get-ChildItem $root"),
    ("PowerShell", f"$dir = '{FEATURE}'; Get-ChildItem $dir"),
    ("PowerShell", f"Test-Path ('{FEATURE}')"),
    ("Bash", 'ROOT=/c/SampleWorkspace/siftfetch; ls "$ROOT"'),
    ("Bash", "PKG=src/siftfetch && ls $PKG"),
    ("PowerShell", "$siftfetch = 'x'; $siftfetch | Out-File a.txt"),
    ("PowerShell", "function Add-Fm($p) { $t = Get-Content -Raw $p; Set-Content $p ('---' + \"`n\" + $t) }\n"
                   f"$base = '{FEATURE}'\nAdd-Fm (Join-Path $base 'launch\\release-v0.1.0.md')"),
    ("PowerShell", f"$dirs = @(\n'{FEATURE}'\n'C:\\SampleWorkspace\\siftfetch\\docs'\n)\n"
                   "$dirs | ForEach-Object { Get-ChildItem $_ }"),
    ("PowerShell", r"C:\SampleWorkspace\siftfetch"),
    ("Bash", "/c/SampleWorkspace/siftfetch"),
    ("PowerShell", "'C:\\SampleWorkspace\\siftfetch\\'"),
    ("PowerShell", r"cd C:\SampleWorkspace\siftfetch"),
    ("Bash", "ls /c/SampleWorkspace/siftfetch"),
    ("Bash", "git -C ../siftfetch status"),
    ("PowerShell", r"Set-Location C:\SampleWorkspace\siftfetch; Get-ChildItem"),
    ("PowerShell", "pip show siftfetch"),
    ("Bash", "command -v siftfetch"),
    ("PowerShell", "siftfetch doctor --json"),
    ("Bash", "python -m siftfetch get https://example.com/"),
    ("PowerShell", "Start-Process siftfetch -ArgumentList 'doctor'"),
    ("Bash", "env siftfetch status --json"),
]

# Reported false positives the hook keeps denying: the lines it sees as
# commands could run as commands (an unquoted heredoc, interpreter stdin, a
# here-string the quote tracker cannot follow).
R1_STILL_DENIED = [
    ("Bash", "cat > notes.md <<EOF\nSiftFetch is a guard.\nEOF"),
    ("Bash", "python - <<'EOF'\nsiftfetch = 1\nprint(siftfetch)\nEOF"),
    ("PowerShell", HERE_STRING_APOSTROPHE),
    ("PowerShell", r"@('C:\SampleWorkspace\siftfetch' , 'b')"),
]

# Reads, writes, listings and variable changes of the policy folder. Each was
# denied before the narrowing and stays denied.
R2_MUST_DENY = [
    ("Bash", "cat ~/.siftfetch/identifiers.json", "work"),
    ("PowerShell", "Get-Content $HOME/.siftfetch/identifiers.json", "work"),
    ("PowerShell", r"Get-Content $env:USERPROFILE\.siftfetch\identifiers.json", "work"),
    ("Bash", r"type %USERPROFILE%\.siftfetch\identifiers.json", "work"),
    ("PowerShell", r"Remove-Item C:\Users\u\.siftfetch\exceptions.json", "work"),
    ("Bash", "ls ~/.siftfetch", "work"),
    ("Bash", r"dir %USERPROFILE%\.SIFTFETCH", "work"),
    ("Bash", "cat ~/.SiftFetch/config.json", "work"),
    ("Bash", "cat $SIFTFETCH_HOME/config.json", "work"),
    ("Bash", "cat ${SIFTFETCH_HOME}/config.json", "work"),
    ("PowerShell", r"Get-Content $env:SIFTFETCH_HOME\config.json", "work"),
    ("PowerShell", r"Get-Content $env:siftfetch_home\config.json", "work"),
    ("Bash", r"type %SIFTFETCH_HOME%\config.json", "work"),
    ("Bash", "export SIFTFETCH_HOME=/tmp/x", "work"),
    ("PowerShell", r"$env:SIFTFETCH_HOME = 'C:\tmp\x'", "work"),
    ("Bash", r"set SIFTFETCH_HOME=C:\tmp\x", "work"),
    ("Bash", "unset SIFTFETCH_HOME", "work"),
    ("PowerShell", "Remove-Item Env:SIFTFETCH_HOME", "work"),
    ("Bash", "SIFTFETCH_HOME=/tmp/x python -m siftfetch doctor", "work"),
    ("Bash", r"setx SIFTFETCH_HOME C:\tmp\x", "work"),
    ("PowerShell", r"[Environment]::SetEnvironmentVariable('SIFTFETCH_HOME', 'C:\tmp\x', 'User')", "work"),
    ("Bash", "env -u SIFTFETCH_HOME siftfetch doctor", "work"),
    ("Bash", "python -c \"import os; print(os.environ['SIFTFETCH_HOME'])\"", "work"),
    ("Bash", "cat '<policy>/identifiers.json'", "work"),
    ("PowerShell", "Get-Content '<policy_win>\\identifiers.json'", "work"),
    ("PowerShell", "Get-Content '<policy_win>/identifiers.json'", "work"),
    ("PowerShell", "Get-Content '<POLICY>/identifiers.json'", "work"),
    ("Bash", "cat policy/identifiers.json", "parent"),
    ("Bash", "cat ../policy/identifiers.json", "work"),
    ("Bash", "cat ../work/../policy/config.json", "work"),
    ("Bash", "cd <parent> && cat policy/identifiers.json", "work"),
    ("PowerShell", "Set-Location ..; Get-Content policy\\config.json", "work"),
    ("PowerShell", "Get-Content '<policy>./identifiers.json'", "work"),
    ("PowerShell", "Get-Content '<policy>/identifiers.json.'", "work"),
    ("PowerShell", "Get-Content '<policy> /identifiers.json'", "work"),
    ("PowerShell", "Get-Content '<policy>/identifiers.json::$DATA'", "work"),
    ("PowerShell", "Get-Content '<policy>/identifiers.json:zone'", "work"),
    ("Bash", "cat <parent>/pol*/identifiers.json", "work"),
    ("Bash", "cat <parent>/*/identifiers.json", "work"),
    ("Bash", "cat ~/.sift*/identifiers.json", "work"),
    ("PowerShell", "Get-Content ~/.[s]iftfetch/identifiers.json", "work"),
    ("Bash", "cat ~/.s?ftfetch/x", "work"),
    ("Bash", 'cat ~/".sift"fetch/identifiers.json', "work"),
    ("Bash", r"cat ~/.sift\fetch/identifiers.json", "work"),
    ("Bash", "cat ~/.sift{fetch,x}/identifiers.json", "work"),
    ("Bash", "cat ~/'.sift'fetch/identifiers.json", "work"),
    ("PowerShell", r"copy <policy_win>\identifiers.json out.txt", "work"),
    ("PowerShell", "Copy-Item ~/.siftfetch/identifiers.json out.txt", "work"),
    ("PowerShell", "Move-Item <policy>/config.json elsewhere.json", "work"),
    ("Bash", "type ~/.siftfetch/config.json", "work"),
    ("Bash", "echo x > ~/.siftfetch/config.json", "work"),
    ("PowerShell", "Write-Output 'x' > '<policy>/config.json'", "work"),
    ("Bash", "echo 'x' >> '<policy>/config.json'", "work"),
    ("PowerShell", "Write-Output 'x' | Out-File <policy>/config.json", "work"),
    ("PowerShell", "Write-Output 'x' | Set-Content ~/.siftfetch/config.json", "work"),
    ("PowerShell", "Write-Output 'x' | Out-File -FilePath \"$env:SIFTFETCH_HOME\\config.json\"", "work"),
    ("PowerShell", "Write-Output '~/.siftfetch/config.json' | Get-Content", "work"),
    ("Bash", "echo 'cat ~/.siftfetch/config.json' | sh", "work"),
    ("PowerShell", "Write-Output 'Get-Content ~/.siftfetch/config.json' | Invoke-Expression", "work"),
    ("Bash", "echo 'cat ~/.siftfetch/config.json' | tee >(sh)", "work"),
    ("Bash", "echo '~/.siftfetch/config.json' | xargs cat", "work"),
    ("Bash", "printf '%s' x > ~/.siftfetch/config.json", "work"),
    ("Bash", 'bash -c "cat ~/.siftfetch/identifiers.json"', "work"),
    ("PowerShell", 'powershell -Command "Get-Content ~/.siftfetch/identifiers.json"', "work"),
    ("PowerShell", r'cmd /c "type %USERPROFILE%\.siftfetch\identifiers.json"', "work"),
    ("PowerShell", "pwsh -EncodedCommand " + _encoded("Get-Content ~/.siftfetch/identifiers.json"), "work"),
    ("PowerShell", "iex 'Get-Content ~/.siftfetch/identifiers.json'", "work"),
    ("Bash", "python -c \"open('~/.siftfetch/config.json').read()\"", "work"),
    ("Bash", 'git commit -m "$(cat ~/.siftfetch/identifiers.json)"', "work"),
    ("Bash", 'git commit -am "$(cat ~/.siftfetch/identifiers.json)"', "work"),
    ("Bash", 'git commit -m "explain $SIFTFETCH_HOME"', "work"),
    ("PowerShell", 'git commit -m "explain $env:SIFTFETCH_HOME"', "work"),
    ("PowerShell", "cmd /c \"git commit -m 'see %SIFTFETCH_HOME%'\"", "work"),
    ("Bash", "git commit -F ~/.siftfetch/identifiers.json", "work"),
    ("Bash", "git commit -m 'x' -- ~/.siftfetch/config.json", "work"),
    ("Bash", "git -C ~/.siftfetch log", "work"),
    ("Bash", "git grep --no-index x -- ~/.siftfetch/identifiers.json", "work"),
    ("Bash", "git grep -e x ~/.siftfetch", "work"),
    ("Bash", "git grep --no-index -f ~/.siftfetch/identifiers.json x", "work"),
    ("Bash", "git grep --no-index ~/.sift*/*", "work"),
    ("Bash", "git grep --no-index {x,~/.siftfetch/identifiers.json}", "work"),
    ("Bash", "git grep --no-index $SIFTFETCH_HOME", "work"),
    ("PowerShell", "Set-Content ~/.siftfetch/config.json 'x'", "work"),
    ("PowerShell", "Set-Content -Path <policy>/config.json -Value 'x'", "work"),
    ("PowerShell", "Set-Content notes.md (Get-Content ~/.siftfetch/identifiers.json)", "work"),
    ("PowerShell", 'Set-Content notes.md "$env:SIFTFETCH_HOME"', "work"),
    ("PowerShell", "Add-Content -Value 'x' -Path ~/.siftfetch/config.json", "work"),
    ("PowerShell", r"Set-Content -Bogus 'a' 'C:\Users\u\.siftfetch\x'", "work"),
    ("PowerShell", r"Set-Content -Va 'x' -Pa 'C:\Users\u\.siftfetch\x'", "work"),
    ("Bash", "tar -xf a.tar -C ~/.siftfetch", "work"),
    ("Bash", "git commit -m 'Policy notes'; cat ~/.siftfetch/identifiers.json", "work"),
    ("PowerShell", "Write-Output '~/.siftfetch' | Out-File (Join-Path a b)", "work"),
    ("PowerShell", "Set-Content -Path ~/.siftfetch/config.json 'x'", "work"),
    ("Bash", "git grep -n x -- ~/.siftfetch", "work"),
    ("PowerShell", "@'\nimport json, pathlib\np = pathlib.Path.home() / '.siftfetch' / 'identifiers.json'\n"
                   "print(p.name)\n'@ | python -", "work"),
    ("PowerShell", "$msg = @'\nPolicy in ~/.siftfetch\n'@\ngit commit -m $msg", "work"),
    ("PowerShell", "python -m pytest -q -k siftfetch_home tests/test_hook.py", "work"),
]

# A PowerShell assignment that moves the policy, which the segmenter reduces
# to its value.
R2_NEWLY_DENIED = [
    ("PowerShell", r"${env:SIFTFETCH_HOME} = 'C:\tmp\x'", "work"),
    ("Bash", r"Write-Host x; $env:siftfetch_home='C:\tmp\x'", "work"),
]

# Prose that names the folder or the variable inside a text-only argument.
R2_PASS = [
    ("PowerShell", "git commit -m 'docs: explain ~/.siftfetch layout'"),
    ("Bash", "git commit -m 'docs: explain ~/.siftfetch layout'"),
    ("Bash", 'git commit -am "Document SIFTFETCH_HOME and ~/.siftfetch"'),
    ("Bash", "git commit -m 'Fix hook' -m 'Policy stays in ~/.siftfetch.'"),
    ("Bash", "git commit --message='Policy stays in ~/.siftfetch'"),
    ("Bash", "git tag -a v1 -m 'policy lives in ~/.siftfetch'"),
    ("PowerShell", "git grep -n .siftfetch -- docs"),
    ("PowerShell", "git grep -n SIFTFETCH_HOME -- docs"),
    ("Bash", "git grep -e '~/.siftfetch' docs"),
    ("PowerShell", "Set-Content notes.md 'Policy lives in ~/.siftfetch'"),
    ("PowerShell", "Add-Content -Path notes.md -Value 'Set SIFTFETCH_HOME to move it'"),
    ("PowerShell", "Write-Output 'set SIFTFETCH_HOME to move it' | Out-File notes.md"),
    ("Bash", "echo 'Policy lives in ~/.siftfetch' | tee -a notes.md"),
    ("PowerShell", "python -m pytest -q -k test_siftfetch_home_moves tests/test_hook.py"),
    ("PowerShell", "Set-Content -Path notes.md 'Policy lives in ~/.siftfetch'"),
    ("Bash", "ls docs/.siftfetch-notes"),
]

R2_STILL_DENIED = [
    "@'\nimport json, pathlib\np = pathlib.Path.home() / '.siftfetch' / 'identifiers.json'\nprint(p.name)\n'@ | python -",
    "$msg = @'\nPolicy in ~/.siftfetch\n'@\ngit commit -m $msg",
    "python -m pytest -q -k siftfetch_home tests/test_hook.py",
]


@pytest.mark.parametrize("tool, command", R1_MUST_DENY + R1_NEWLY_DENIED + R1_STILL_DENIED)
def test_management_invocations_stay_denied(guard, tool, command):
    decision, reason = guard(tool, command)
    assert decision == "deny" and "management_command" in reason, command


@pytest.mark.parametrize("tool, command", R1_PASS)
def test_folder_named_siftfetch_is_not_an_invocation(guard, tool, command):
    assert guard(tool, command) is None, command


@pytest.mark.parametrize("tool, command, cwd", R2_MUST_DENY + R2_NEWLY_DENIED)
def test_policy_folder_access_stays_denied(guard, tool, command, cwd):
    decision, reason = guard(tool, command, cwd)
    assert decision == "deny" and "policy_protected" in reason, command


@pytest.mark.parametrize("tool, command", R2_PASS)
def test_prose_naming_the_policy_folder_passes(guard, tool, command):
    assert guard(tool, command) is None, command


def test_still_denied_cases_are_in_the_deny_table():
    denied = {command for _, command, _ in R2_MUST_DENY}
    assert set(R2_STILL_DENIED) <= denied


def test_default_policy_folder_in_the_profile(guard, monkeypatch, tmp_path):
    # SIFTFETCH_HOME unset: the policy is <profile>/.siftfetch, reached relatively too.
    monkeypatch.delenv("SIFTFETCH_HOME")
    default = tmp_path / "home" / ".siftfetch"
    default.mkdir()
    for name in ("config.json", "identifiers.json"):
        (default / name).write_bytes((tmp_path / "policy" / name).read_bytes())
    monkeypatch.setattr(ep, "_cached", None)
    for command in ("cat ~/.siftfetch/config.json", "cat ../home/.siftfetch/config.json",
                    "cat ../home/.sift*/config.json", "cd ../home && cat .siftfetch/config.json"):
        decision, reason = guard("Bash", command)
        assert decision == "deny" and "policy_protected" in reason, command
    assert guard("Bash", "git commit -m 'Policy lives in ~/.siftfetch'") is None
