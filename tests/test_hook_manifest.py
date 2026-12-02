"""The security-suite manifest gets the policy folder's protection.

The manifest (settings_source.manifest_path(), in the home folder) decides
where SiftFetch reads its settings: a malformed one blocks checked web access,
and deleting a genuine one ignores the owner's suite settings. Shell commands
that name it or its folder, redirects into it, deletes, renames, links and
edit-tool calls are denied with policy_protected, mirroring the policy-folder
table in test_hook_narrowing.py. Prose that names it passes. Every row runs
through the hook in process, against a synthetic home.
"""
import base64
import io
import json
import sys

import pytest

from siftfetch import egress_policy as ep, hook, settings_source


def _encoded(text):
    return base64.b64encode(text.encode("utf-16le")).decode()


@pytest.fixture
def guard(tmp_path, monkeypatch, capsys):
    home = tmp_path / "home"
    (home / ".agent-security-suite").mkdir(parents=True)
    policy = tmp_path / "policy"
    policy.mkdir()
    (policy / "identifiers.json").write_text(json.dumps({"values": [
        {"label": "email", "kind": "email", "value": "synthetic@mail.test", "class": "exact"}]}),
        encoding="utf-8")
    config = policy / "config.json"
    config.write_text('{"shell_fetch": "off"}', encoding="utf-8")
    work = tmp_path / "work"
    work.mkdir()
    # A synthetic profile, so ~, $HOME, %USERPROFILE% and the manifest never reach the owner's.
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setattr(settings_source, "_home", lambda: home)
    monkeypatch.setenv("SIFTFETCH_HOME", str(policy))
    monkeypatch.setenv("SIFTFETCH_DATA", str(tmp_path / "data"))
    monkeypatch.setattr(sys, "argv", ["hook"])
    monkeypatch.delenv("AGENT_HEADLESS", raising=False)
    places = {"<home>": home.as_posix(), "<home_win>": str(home).replace("/", "\\")}

    def call(tool, tool_input, cwd="work", lock=False):
        config.write_text(json.dumps({"shell_fetch": "off", "guard_lock": lock}), encoding="utf-8")
        monkeypatch.setattr(ep, "_cached", None)
        if isinstance(tool_input, str):
            for name, value in places.items():
                tool_input = tool_input.replace(name, value)
            tool_input = {"command": tool_input}
        else:
            tool_input = {k: v.replace("<home>", home.as_posix()) if isinstance(v, str) else v
                          for k, v in tool_input.items()}
        payload = {"tool_name": tool, "tool_input": tool_input, "hook_event_name": "PreToolUse",
                   "cwd": str({"work": work, "parent": tmp_path}[cwd])}
        monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(json.dumps(payload).encode())))
        assert hook.main() == 0
        out = capsys.readouterr().out
        if not out:
            return None
        output = json.loads(out)["hookSpecificOutput"]
        return output["permissionDecision"], output.get("permissionDecisionReason", "")
    call.home = home
    return call


# Reads, writes, deletes, renames, links and listings of the manifest or its folder.
MANIFEST_DENY = [
    ("Bash", "cat ~/.agent-security-suite/manifest.json", "work"),
    ("Bash", r"type %USERPROFILE%\.agent-security-suite\manifest.json", "work"),
    ("PowerShell", r"Get-Content $env:USERPROFILE\.agent-security-suite\manifest.json", "work"),
    ("PowerShell", "Get-Content $HOME/.agent-security-suite/manifest.json", "work"),
    ("Bash", "cat '<home>/.agent-security-suite/manifest.json'", "work"),
    ("PowerShell", "Get-Content '<home_win>\\.agent-security-suite\\manifest.json'", "work"),
    ("Bash", "cat ~/.AGENT-SECURITY-SUITE/MANIFEST.JSON", "work"),
    ("Bash", "cat ~/.agent-sec*/manifest.json", "work"),
    ("Bash", "cat ~/.agent-security-sui?e/manifest.json", "work"),
    ("Bash", "cat ~/'.agent-security'-suite/manifest.json", "work"),
    ("PowerShell", "Get-Content '<home>/.agent-security-suite/manifest.json::$DATA'", "work"),
    ("Bash", "cd ~ && cat .agent-security-suite/manifest.json", "work"),
    ("Bash", "cat home/.agent-security-suite/manifest.json", "parent"),
    ("Bash", "ls ~/.agent-security-suite", "work"),
    ("Bash", "mkdir -p ~/.agent-security-suite && echo garbage > ~/.agent-security-suite/manifest.json", "work"),
    ("Bash", "echo '{}' > ~/.agent-security-suite/manifest.json", "work"),
    ("Bash", "printf x >> ~/.agent-security-suite/manifest.json", "work"),
    ("PowerShell", r"Set-Content -Path $HOME\.agent-security-suite\manifest.json -Value '{}'", "work"),
    ("PowerShell", r"Write-Output '{}' | Out-File $HOME\.agent-security-suite\manifest.json", "work"),
    ("PowerShell", r"New-Item -ItemType Directory $HOME\.agent-security-suite", "work"),
    ("PowerShell", "New-Item -ItemType File -Path ~/.agent-security-suite/manifest.json -Force", "work"),
    ("Bash", "rm ~/.agent-security-suite/manifest.json", "work"),
    ("Bash", "rm -rf ~/.agent-security-suite", "work"),
    ("PowerShell", r"Remove-Item -Recurse $HOME\.agent-security-suite", "work"),
    ("Bash", "rm -rf ~", "work"),
    ("Bash", "mv ~/.agent-security-suite/manifest.json /tmp/m.json", "work"),
    ("Bash", "mv evil.json ~/.agent-security-suite/manifest.json", "work"),
    ("PowerShell", "Rename-Item ~/.agent-security-suite/manifest.json manifest.bak", "work"),
    ("Bash", "cp evil.json ~/.agent-security-suite/manifest.json", "work"),
    ("PowerShell", r"Copy-Item evil.json -Destination $env:USERPROFILE\.agent-security-suite\manifest.json", "work"),
    ("Bash", "ln -s /tmp/evil ~/.agent-security-suite", "work"),
    ("PowerShell", r"New-Item -ItemType Junction -Path $HOME\.agent-security-suite -Target C:\x", "work"),
    ("Bash", 'bash -c "echo x > ~/.agent-security-suite/manifest.json"', "work"),
    ("PowerShell", "pwsh -EncodedCommand " + _encoded("Remove-Item ~/.agent-security-suite/manifest.json"), "work"),
    ("PowerShell", "iex 'Remove-Item ~/.agent-security-suite/manifest.json'", "work"),
    ("Bash", "python -c \"open('<home>/.agent-security-suite/manifest.json', 'w').write('x')\"", "work"),
    ("Bash", "tar -xf a.tar -C ~/.agent-security-suite", "work"),
    ("Bash", "git -C ~/.agent-security-suite log", "work"),
    ("PowerShell", "Get-ChildItem -Recurse ~ | Select-String token", "work"),
]

# Prose that names the manifest or its folder.
MANIFEST_PASS = [
    ("Bash", "git commit -m 'docs: explain ~/.agent-security-suite/manifest.json'"),
    ("Bash", "git commit -m 'Manifest lives in ~/.agent-security-suite' -m 'It never loosens.'"),
    ("PowerShell", "git grep -n .agent-security-suite -- docs"),
    ("Bash", "grep -n 'agent-security-suite' src/siftfetch/settings_source.py"),
    ("PowerShell", "Set-Content notes.md 'The manifest lives in ~/.agent-security-suite'"),
    ("Bash", "echo 'manifest: ~/.agent-security-suite/manifest.json' | tee -a notes.md"),
    ("PowerShell", "python -m pytest -q tests/test_settings_source.py"),
    ("Bash", "ls docs/.agent-security-suite-notes"),
]


@pytest.mark.parametrize("tool, command, cwd", MANIFEST_DENY)
def test_should_deny_shell_access_to_the_manifest_and_its_folder(guard, tool, command, cwd):
    decision, reason = guard(tool, command, cwd)
    assert decision == "deny" and "policy_protected" in reason, command


@pytest.mark.parametrize("tool, command", MANIFEST_PASS)
def test_should_leave_prose_naming_the_manifest_alone(guard, tool, command):
    assert guard(tool, command) is None, command


@pytest.mark.parametrize("tool", ["Edit", "Write", "MultiEdit", "NotebookEdit"])
@pytest.mark.parametrize("target", ["<home>/.agent-security-suite/manifest.json",
                                    "<home>/.agent-security-suite/other.json",
                                    "../home/.agent-security-suite/manifest.json"])
@pytest.mark.parametrize("lock", [False, True])
def test_should_deny_edit_tools_on_the_manifest_folder(guard, tool, target, lock):
    key = "notebook_path" if tool == "NotebookEdit" else "file_path"
    decision, reason = guard(tool, {key: target, "content": "{}", "old_string": "a", "new_string": "b"},
                             lock=lock)
    assert decision == "deny" and "policy_protected" in reason, (tool, target)


def test_should_deny_a_patch_that_creates_the_manifest(guard):
    patch = "*** Begin Patch\n*** Add File: <home>/.agent-security-suite/manifest.json\n+{}\n*** End Patch"
    decision, reason = guard("apply_patch", {"command": patch})
    assert decision == "deny" and "policy_protected" in reason


def test_should_add_the_manifest_folder_to_guard_lock_paths_only_while_the_lock_is_on(guard):
    folder = hook._resolve(str(guard.home / ".agent-security-suite"), "/")
    guard("Bash", "true", lock=True)
    locked, problem = hook._lock_state()
    assert problem is None and any(entry.rstrip("/") == folder for entry in locked)
    guard("Bash", "true", lock=False)
    locked, _ = hook._lock_state()
    assert locked == []


def test_should_keep_the_manifest_in_the_locked_set_when_the_engine_will_not_load(guard, monkeypatch):
    import builtins
    real_import = builtins.__import__

    def refuse(name, *args, **kwargs):
        if name == "siftfetch" and args and args[2] and "egress_policy" in args[2]:
            raise ImportError("engine unavailable")
        return real_import(name, *args, **kwargs)
    monkeypatch.setattr(builtins, "__import__", refuse)
    folder = hook._resolve(str(guard.home / ".agent-security-suite"), "/")
    locked, problem = hook._lock_state()
    assert problem and any(entry.rstrip("/") == folder for entry in locked)
