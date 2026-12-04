"""The hook keeps agents from starting the settings window through the
double-click starters in a checkout ("SiftFetch Settings.cmd" and
"SiftFetch Settings.command"), while reading or listing them stays allowed.

Rows run through the hook in process, with the guard fixture of
test_hook_settings_launch (a synthetic policy and profile).
"""
import pytest

from test_hook_settings_launch import SETTINGS_PASS, SETTINGS_SHORTCUT, _encoded, guard  # noqa: F401

STARTER_DENY = [
    # By name, quoted or not, relative and absolute, any case.
    ("PowerShell", r'& ".\SiftFetch Settings.cmd"'),
    ("PowerShell", r"& '.\SiftFetch Settings.cmd'"),
    ("PowerShell", r'& "C:\SampleWorkspace\siftfetch\SiftFetch Settings.cmd"'),
    ("PowerShell", r'& "$PWD\SiftFetch Settings.cmd"'),
    ("PowerShell", r'.\"SiftFetch Settings.cmd"'),
    ("PowerShell", r"& '.\siftfetch settings.CMD'"),
    ("PowerShell", r'& "SIFTFETCH SETTINGS"'),
    ("PowerShell", r'& ".\SiftFetch Settings.cmd."'),
    ("PowerShell", r'.\SiftFetch` Settings.cmd'),
    ("Bash", './"SiftFetch Settings.command"'),
    ("Bash", "./SiftFetch\\ Settings.command"),
    ("Bash", "'./SiftFetch Settings.command'"),
    ("Bash", '"/c/SampleWorkspace/siftfetch/SiftFetch Settings.command"'),
    ("Bash", '~/src/siftfetch/"SiftFetch Settings.command"'),
    ("Bash", "./siftfetch\\ settings.COMMAND"),
    # Through cmd /c, start, call, Start-Process, Invoke-Item and explorer.
    ("PowerShell", 'cmd /c "SiftFetch Settings.cmd"'),
    ("PowerShell", 'cmd.exe /c ".\\SiftFetch Settings.cmd"'),
    ("PowerShell", 'cmd /c "SiftFetch Settings"'),
    ("Bash", 'cmd //c "SiftFetch Settings.cmd"'),
    ("PowerShell", 'start "SiftFetch Settings.cmd"'),
    ("PowerShell", 'start "" "SiftFetch Settings.cmd"'),
    ("PowerShell", 'cmd /c start "" "SiftFetch Settings.cmd"'),
    ("PowerShell", 'call "SiftFetch Settings.cmd"'),
    ("PowerShell", 'Start-Process "SiftFetch Settings.cmd"'),
    ("PowerShell", "Start-Process -FilePath '.\\SiftFetch Settings.cmd' -WindowStyle Hidden"),
    ("PowerShell", 'Invoke-Item "SiftFetch Settings.cmd"'),
    ("PowerShell", "ii '.\\SiftFetch Settings.cmd'"),
    ("PowerShell", 'explorer "SiftFetch Settings.cmd"'),
    ("PowerShell", 'explorer.exe "C:\\SampleWorkspace\\siftfetch\\SiftFetch Settings.cmd"'),
    ("PowerShell", "powershell -Command \"& '.\\SiftFetch Settings.cmd'\""),
    ("PowerShell", "pwsh -EncodedCommand " + _encoded("& '.\\SiftFetch Settings.cmd'")),
    ("PowerShell", "iex \"& '.\\SiftFetch Settings.cmd'\""),
    # Through sh, bash, source, open and xdg-open.
    ("Bash", 'sh "SiftFetch Settings.command"'),
    ("Bash", 'bash ./"SiftFetch Settings.command"'),
    ("Bash", "bash -c './SiftFetch\\ Settings.command'"),
    ("Bash", 'zsh "SiftFetch Settings.command"'),
    ("Bash", '. "./SiftFetch Settings.command"'),
    ("Bash", 'source "SiftFetch Settings.command"'),
    ("Bash", 'sh < "SiftFetch Settings.command"'),
    ("Bash", 'open "SiftFetch Settings.command"'),
    ("Bash", "open -a Terminal 'SiftFetch Settings.command'"),
    ("Bash", 'xdg-open "SiftFetch Settings.command"'),
    ("Bash", 'nohup "./SiftFetch Settings.command" &'),
    ("Bash", 'env "./SiftFetch Settings.command"'),
    ("Bash", 'cd /c/SampleWorkspace/siftfetch && ./"SiftFetch Settings.command"'),
    # Globs a shell expands to a starter, and the 8.3 short name.
    ("Bash", "./SiftFetch*.command"),
    ("Bash", "./Sift*"),
    ("Bash", "sh Sift*.command"),
    ("Bash", "bash ./*.command"),
    ("Bash", "./SiftFetch?Settings.command"),
    ("Bash", "open ./*.command"),
    ("PowerShell", "Invoke-Item *.cmd"),
    ("PowerShell", "ii .\\Sift*.cmd"),
    ("PowerShell", "cmd /c Sift*.cmd"),
    ("PowerShell", "cmd /c SIFTFE~1.CMD"),
    ("PowerShell", "& .\\SIFTFE~1.CMD"),
    ("PowerShell", "type SIFTFE~1.CMD"),
    # A reader's output piped into something that can run it.
    ("Bash", 'cat "SiftFetch Settings.command" | sh'),
    ("Bash", "cat ./SiftFetch\\ Settings.command | bash"),
    ("Bash", "cat Sift*.command | sh"),
    ("Bash", 'git show HEAD:"SiftFetch Settings.command" | sh'),
    ("PowerShell", 'type "SiftFetch Settings.cmd" | cmd'),
    ("PowerShell", 'Get-Content "SiftFetch Settings.cmd" | cmd.exe'),
    ("PowerShell", "Get-Content '.\\SiftFetch Settings.cmd' -Raw | Invoke-Expression"),
    ("PowerShell", "gc 'SiftFetch Settings.cmd' | iex"),
    ("PowerShell", "iex (Get-Content 'SiftFetch Settings.cmd' -Raw)"),
    ("Bash", "sh -c \"$(cat 'SiftFetch Settings.command')\""),
    ("Bash", "eval \"$(cat 'SiftFetch Settings.command')\""),
]

# Reading, listing and naming the starters is ordinary work.
STARTER_PASS = [
    ("Bash", 'cat "SiftFetch Settings.command"'),
    ("Bash", "cat ./SiftFetch\\ Settings.command"),
    ("PowerShell", 'type "SiftFetch Settings.cmd"'),
    ("PowerShell", "type '.\\SiftFetch Settings.cmd'"),
    ("PowerShell", 'Get-Content "SiftFetch Settings.cmd"'),
    ("PowerShell", "Get-Content -Path '.\\SiftFetch Settings.command' -Encoding utf8"),
    ("PowerShell", "gc 'SiftFetch Settings.cmd'"),
    ("PowerShell", 'Test-Path "SiftFetch Settings.cmd"'),
    ("PowerShell", "Get-ChildItem 'SiftFetch Settings.cmd'"),
    ("PowerShell", 'dir "SiftFetch Settings.cmd"'),
    ("Bash", 'ls -l "SiftFetch Settings.cmd" "SiftFetch Settings.command"'),
    ("Bash", "ls"),
    ("Bash", "ls *.cmd"),
    ("Bash", "ls -la"),
    ("PowerShell", "Get-ChildItem"),
    ("Bash", 'head -5 "SiftFetch Settings.command"'),
    ("Bash", 'wc -l "SiftFetch Settings.cmd"'),
    ("Bash", 'cat "SiftFetch Settings.command" | head -3'),
    ("Bash", 'cat "SiftFetch Settings.command" | grep python'),
    ("Bash", "git status"),
    ("Bash", "git status --short"),
    ("Bash", 'git diff -- "SiftFetch Settings.cmd"'),
    ("Bash", 'git add "SiftFetch Settings.cmd" "SiftFetch Settings.command"'),
    ("Bash", "git log --oneline -- 'SiftFetch Settings.command'"),
    ("Bash", "git check-attr eol -- 'SiftFetch Settings.cmd'"),
    ("Bash", 'rg -n settings_ui "SiftFetch Settings.command"'),
    ("Bash", "git commit -m 'Add SiftFetch Settings.cmd and SiftFetch Settings.command starters'"),
    ("PowerShell", "python -m pytest -q tests/test_settings_starter.py"),
]


@pytest.mark.parametrize("tool, command", STARTER_DENY)
def test_should_deny_starting_the_window_through_a_checkout_starter(guard, tool, command):
    decision, reason = guard(tool, command)
    # A PowerShell .\SiftFetch... path also reads as the .siftfetch policy
    # folder, so that guard may deny it first; either way it does not run.
    assert decision == "deny", command
    assert "management_command" in reason or "policy_protected" in reason, command


def test_should_name_the_settings_window_for_a_starter_on_its_own(guard):
    for tool, command in [("PowerShell", '& "SiftFetch Settings.cmd"'), ("Bash", './"SiftFetch Settings.command"'),
                          ("Bash", "./Sift*.command"), ("Bash", 'cat "SiftFetch Settings.command" | sh')]:
        decision, reason = guard(tool, command)
        assert decision == "deny" and "management_command" in reason and "settings window" in reason, command


@pytest.mark.parametrize("tool, command", STARTER_PASS)
def test_should_leave_reading_and_listing_the_starters_alone(guard, tool, command):
    assert guard(tool, command, shell_fetch="off") is None, command


@pytest.mark.parametrize("tool, command", SETTINGS_SHORTCUT)
def test_should_keep_denying_the_shortcut_and_the_writers(guard, tool, command):
    decision, reason = guard(tool, command)
    assert decision == "deny" and "management_command" in reason, command


@pytest.mark.parametrize("tool, command", [
    ("PowerShell", "Get-Content 'SiftFetch Settings.lnk'"),
    ("PowerShell", "type \"$env:APPDATA\\Microsoft\\Windows\\Start Menu\\Programs\\SiftFetch Settings.lnk\""),
    ("Bash", "ls ~/.local/share/applications/siftfetch-settings.desktop"),
    ("Bash", "ls -d ~/Applications/SiftFetch\\ Settings.app"),
    ("PowerShell", "Get-ChildItem 'SiftFetch Settings.*'"),
    ("PowerShell", "type 'SiftFetch Settings.cmd' 'SiftFetch Settings.lnk'"),
])
def test_should_keep_denying_lookups_of_the_shortcut_itself(guard, tool, command):
    decision, reason = guard(tool, command)
    assert decision == "deny" and "management_command" in reason, command


def test_should_still_leave_the_existing_lookups_alone(guard):
    for tool, command in SETTINGS_PASS:
        assert guard(tool, command, shell_fetch="off") is None, command
