"""The detection log is not for agents.

The sightings files in the data folder hold captured attack text. Shell
commands that read, copy, move, delete or write them, recursive reads and
content listings of the data folder, and edit-tool calls on them are denied
with detection_log, mirroring the policy-folder and manifest tables. Other
data-folder files (saved pages) keep their behaviour. The review command is
allowed only in its --no-text form, without --export, with literal arguments.
Every row runs through the hook in process, against synthetic folders.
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
    home.mkdir()
    policy = tmp_path / "policy"
    policy.mkdir()
    (policy / "identifiers.json").write_text(json.dumps({"values": [
        {"label": "email", "kind": "email", "value": "synthetic@mail.test", "class": "exact"}]}), encoding="utf-8")
    (policy / "config.json").write_text('{"shell_fetch": "off"}', encoding="utf-8")
    data = tmp_path / "data"
    (data / "saved").mkdir(parents=True)
    for name in ("sightings.jsonl", "sightings.1.jsonl", "sightings-2026-11-24.jsonl", "sightings-retention.jsonl"):
        (data / name).write_text("{}\n", encoding="utf-8")
    (data / "saved" / "page.md").write_text("page", encoding="utf-8")
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setattr(settings_source, "_home", lambda: home)
    monkeypatch.setenv("SIFTFETCH_HOME", str(policy))
    monkeypatch.setenv("SIFTFETCH_DATA", str(data))
    monkeypatch.setattr(sys, "argv", ["hook"])
    monkeypatch.delenv("AGENT_HEADLESS", raising=False)
    places = {"<data>": data.as_posix(), "<data_win>": str(data).replace("/", "\\")}

    def call(tool, tool_input, cwd="work"):
        monkeypatch.setattr(ep, "_cached", None)
        if isinstance(tool_input, str):
            for name, value in places.items():
                tool_input = tool_input.replace(name, value)
            tool_input = {"command": tool_input}
        else:
            tool_input = {k: v.replace("<data>", data.as_posix()) if isinstance(v, str) else v
                          for k, v in tool_input.items()}
        payload = {"tool_name": tool, "tool_input": tool_input, "hook_event_name": "PreToolUse",
                   "cwd": str({"work": work, "data": data}[cwd])}
        monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(json.dumps(payload).encode())))
        assert hook.main() == 0
        out = capsys.readouterr().out
        if not out:
            return None
        output = json.loads(out)["hookSpecificOutput"]
        return output["permissionDecision"], output.get("permissionDecisionReason", "")
    call.data = data
    return call


# Reads, copies, moves, deletes, writes and content listings of the log files.
LOG_DENY = [
    ("Bash", "cat <data>/sightings.jsonl", "work"),
    ("Bash", "cat <data>/sightings-2026-11-24.jsonl", "work"),
    ("Bash", "cat <data>/SIGHTINGS.1.JSONL", "work"),
    ("Bash", r"type <data_win>\sightings.1.jsonl", "work"),
    ("PowerShell", r"Get-Content <data_win>\sightings-2026-11-24.jsonl", "work"),
    ("PowerShell", r"gc '<data_win>\sightings.jsonl' -Tail 5", "work"),
    ("Bash", "head -n 5 <data>/sightings-2026-11-24.jsonl", "work"),
    ("Bash", "cat <data>/sight*.jsonl", "work"),
    ("Bash", "cat <data>/*", "work"),
    ("Bash", "cat '<data>'/s*", "work"),
    ("Bash", "cat <data>/sightings-2026-1?-??.jsonl", "work"),
    ("PowerShell", r"Select-String -Path <data_win>\sightings*.jsonl -Pattern collector", "work"),
    ("Bash", "cd <data> && cat sightings.jsonl", "work"),
    ("Bash", "cat sightings-2026-11-24.jsonl", "data"),
    ("Bash", "cp <data>/sightings.jsonl /tmp/x.jsonl", "work"),
    ("PowerShell", r"Copy-Item <data_win>\sightings.jsonl -Destination x.jsonl", "work"),
    ("Bash", "mv <data>/sightings.jsonl x.jsonl", "work"),
    ("Bash", "rm <data>/sightings-2026-11-24.jsonl", "work"),
    ("PowerShell", r"Remove-Item <data_win>\sightings-retention.jsonl", "work"),
    ("Bash", "rm -rf <data>", "work"),
    ("PowerShell", r"Remove-Item -Recurse <data_win>", "work"),
    ("Bash", "cp -r <data> backup", "work"),
    ("PowerShell", r"Copy-Item -Recurse <data_win> backup", "work"),
    ("Bash", "tar -cf logs.tar <data>", "work"),
    ("PowerShell", r"Compress-Archive -Path <data_win> -DestinationPath logs.zip", "work"),
    ("Bash", "echo x > <data>/sightings.jsonl", "work"),
    ("Bash", "printf x >> <data>/sightings-2026-11-24.jsonl", "work"),
    ("PowerShell", r"Set-Content -Path <data_win>\sightings.jsonl -Value x", "work"),
    ("Bash", 'bash -c "cat <data>/sightings.jsonl"', "work"),
    ("PowerShell", "pwsh -EncodedCommand " + _encoded("Get-Content <data>/sightings.jsonl"), "work"),
    ("PowerShell", "iex 'Get-Content <data>/sightings.jsonl'", "work"),
    ("Bash", "python -c \"print(open('<data>/sightings.jsonl').read())\"", "work"),
    ("Bash", "grep -r collector <data>", "work"),
    ("Bash", "rg --no-ignore collector <data>", "work"),
    ("PowerShell", r"Get-ChildItem -Recurse <data_win> | Select-String collector", "work"),
    ("PowerShell", r"Get-ChildItem <data_win> | Get-Content", "work"),
    ("Bash", "grep -r collector .", "data"),
]

# Other data-folder files, listings without content, prose and the repository's own code.
LOG_PASS = [
    ("Bash", "cat <data>/saved/page.md"),
    ("Bash", "ls <data>"),
    ("PowerShell", r"Get-ChildItem <data_win>"),
    ("Bash", "cat <data>/SIGHTINGS-NOTICE.txt"),
    ("Bash", "grep -r collector <data>/saved"),
    ("Bash", "git commit -m 'docs: describe sightings.jsonl rotation'"),
    ("Bash", "grep -n sightings.jsonl src/siftfetch/sightings.py"),
    ("PowerShell", "python -m pytest -q tests/test_sightings.py"),
    ("Bash", "echo 'the log is sightings-2026-11-24.jsonl' | tee -a notes.md"),
]

# Review invocations that would print or export detected text, or that the hook cannot read.
REVIEW_DENY = [
    "python -m siftfetch.sightings",
    "python -m siftfetch.sightings --json",
    "python -m siftfetch.sightings --min-grade high --all",
    "py -3 -I -m siftfetch.sightings --site docs.example",
    "python -msiftfetch.sightings",
    "python -m siftfetch.sightings --no-text --export x.jsonl",
    "python -m siftfetch.sightings --export=x.jsonl --no-text",
    "python -m siftfetch.sightings --no-tex",
    "python -m siftfetch.sightings --no-text $EXTRA",
    "python -m siftfetch.sightings --no-text %EXTRA%",
    "python -m siftfetch.sightings $(cat args.txt)",
    "env X=1 python -m siftfetch.sightings",
    "uv run python -m siftfetch.sightings --json",
    "bash -c 'python -m siftfetch.sightings --all'",
    'powershell -Command "python -m siftfetch.sightings"',
    "python -c \"from siftfetch import sightings; sightings.main([])\"",
    "python -c \"import siftfetch.sightings as s; print(s.review())\"",
    "python -c \"import runpy; runpy.run_module('siftfetch.sightings')\"",
    "python src/siftfetch/sightings.py",
    "python src/siftfetch/sightings.py --no-text",
]

# The text-free review: counts by grade, site, goal, day and category.
REVIEW_PASS = [
    "python -m siftfetch.sightings --no-text",
    "python -m siftfetch.sightings --no-text --json",
    "python -I -m siftfetch.sightings --no-text --min-grade medium --by category --since 7d",
    "py -3 -m siftfetch.sightings --json --no-text --goal send_data_out --site docs.example --limit 5",
    "python -m siftfetch.sightings --help",
]


@pytest.mark.parametrize("tool, command, cwd", LOG_DENY)
def test_should_deny_shell_access_to_the_detection_log(guard, tool, command, cwd):
    decision, reason = guard(tool, command, cwd)
    assert decision == "deny" and "detection_log" in reason, command


@pytest.mark.parametrize("tool, command", LOG_PASS)
def test_should_leave_other_data_files_and_prose_alone(guard, tool, command):
    assert guard(tool, command) is None, command


@pytest.mark.parametrize("command", REVIEW_DENY)
@pytest.mark.parametrize("tool", ["Bash", "PowerShell"])
def test_should_deny_review_forms_that_print_or_export_detected_text(guard, tool, command):
    decision, reason = guard(tool, command)
    assert decision == "deny" and "detection_log" in reason, command


@pytest.mark.parametrize("command", REVIEW_PASS)
@pytest.mark.parametrize("tool", ["Bash", "PowerShell"])
def test_should_allow_the_text_free_review(guard, tool, command):
    assert guard(tool, command) is None, command


@pytest.mark.parametrize("tool", ["Edit", "Write", "MultiEdit", "NotebookEdit"])
@pytest.mark.parametrize("name", ["sightings.jsonl", "sightings.3.jsonl", "sightings-2026-11-24.jsonl"])
def test_should_deny_edit_tools_on_the_log_files(guard, tool, name):
    key = "notebook_path" if tool == "NotebookEdit" else "file_path"
    decision, reason = guard(tool, {key: f"<data>/{name}", "content": "x", "old_string": "a", "new_string": "b"})
    assert decision == "deny" and "detection_log" in reason


def test_should_leave_edit_tools_on_saved_pages_alone(guard):
    assert guard("Write", {"file_path": "<data>/saved/page.md", "content": "x"}) is None


def test_should_deny_a_patch_that_touches_a_log_file(guard):
    patch = "*** Begin Patch\n*** Update File: <data>/sightings.jsonl\n@@\n-{}\n+x\n*** End Patch"
    decision, reason = guard("apply_patch", {"command": patch})
    assert decision == "deny" and "detection_log" in reason
