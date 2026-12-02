"""Git Bash detection on synthetic Git layouts: the verdict never depends on the launch shell or this machine."""
import json
import os
import shutil
import sys

import pytest

from siftfetch import cli


def build(base, files):
    for name in files:
        (base / name).parent.mkdir(parents=True, exist_ok=True)
        (base / name).touch()


def environ_for(base, **extra):
    """An environment naming only folders under base; Program Files variables only when given."""
    return {'SystemRoot': str(base / 'Windows'), **{key: str(base / value) for key, value in extra.items()}}


GIT_FILES = ('Git/cmd/git.exe', 'Git/mingw64/bin/git.exe', 'Git/bin/bash.exe', 'Git/usr/bin/bash.exe')

# (layout, files under base, git that PATH resolves first or None, Program Files folder or None, expected)
LAYOUTS = [
    ('cmd', GIT_FILES, 'Git/cmd/git.exe', None, True),
    ('mingw64-bin', GIT_FILES, 'Git/mingw64/bin/git.exe', None, True),
    ('usr-bin-only-bash', ('Git/usr/bin/git.exe', 'Git/usr/bin/bash.exe'), 'Git/usr/bin/git.exe', None, True),
    ('portable-git', ('tools/PortableGit/mingw64/bin/git.exe', 'tools/PortableGit/bin/bash.exe'),
     'tools/PortableGit/mingw64/bin/git.exe', None, True),
    ('program-files-not-on-path', ('Programs/Git/bin/bash.exe',), None, 'Programs', True),
    ('git-absent', (), None, 'Programs', False),
    ('mingit-without-bash', ('Git/cmd/git.exe', 'Git/mingw64/bin/git.exe'), 'Git/mingw64/bin/git.exe', 'Programs',
     False),
    ('wsl-launcher-only', ('Windows/System32/bash.exe',), None, 'Programs', False),
    ('git-under-windows-folder', ('Windows/System32/git.exe', 'Windows/bin/bash.exe'), 'Windows/System32/git.exe',
     None, False),
]


@pytest.mark.parametrize('layout,files,git,program_files,expected', LAYOUTS, ids=[row[0] for row in LAYOUTS])
def test_should_find_git_bash_only_in_a_git_install_when_given_a_layout(tmp_path, layout, files, git,
                                                                         program_files, expected):
    build(tmp_path, files)
    extra = {'ProgramFiles': program_files} if program_files else {}
    found = cli._git_bash(which=lambda name: str(tmp_path / git) if git and name == 'git' else None,
                          environ=environ_for(tmp_path, **extra))
    assert found is expected


@pytest.mark.parametrize('variable', ['ProgramW6432', 'ProgramFiles', 'ProgramFiles(x86)'])
def test_should_find_git_bash_in_each_program_files_folder_when_git_is_not_on_path(tmp_path, variable):
    build(tmp_path, ('Programs/Git/usr/bin/bash.exe',))
    assert cli._git_bash(which=lambda name: None, environ=environ_for(tmp_path, **{variable: 'Programs'}))


def test_should_not_walk_above_the_git_root_when_git_is_deeply_nested(tmp_path):
    # A bash.exe three folders above git belongs to some other tree.
    build(tmp_path, ('bin/bash.exe', 'a/b/c/git.exe'))
    assert not cli._git_bash(which=lambda name: str(tmp_path / 'a/b/c/git.exe'), environ=environ_for(tmp_path))


def test_should_resolve_a_linked_git_to_its_real_install(tmp_path):
    build(tmp_path, GIT_FILES)
    link = tmp_path / 'shims' / 'git.exe'
    link.parent.mkdir()
    try:
        link.symlink_to(tmp_path / 'Git/cmd/git.exe')
    except OSError:
        pytest.skip('creating symbolic links needs a privilege this account lacks')
    assert cli._git_bash(which=lambda name: str(link), environ=environ_for(tmp_path))


@pytest.mark.skipif(os.name != 'nt', reason='PATHEXT lookup of git.exe is Windows-only')
def test_should_give_the_same_verdict_from_powershell_and_git_bash_path_orders(fake_git):
    verdicts = {}
    for shell in fake_git.shells:
        fake_git(shell)
        assert shutil.which('git') is not None
        verdicts[shell] = cli._git_bash()
    assert verdicts == {shell: True for shell in fake_git.shells}
    for name in ('bin/bash.exe', 'usr/bin/bash.exe'):
        (fake_git.root / name).unlink()
    for shell in fake_git.shells:
        fake_git(shell)
        assert cli._git_bash() is False, shell


@pytest.mark.skipif(os.name != 'nt', reason='Windows shell selection')
def test_doctor_should_fail_a_quoted_hook_from_either_shell_only_without_git_bash(tmp_path, monkeypatch, capsys,
                                                                                    fake_git):
    monkeypatch.setattr(cli.Path, 'home', lambda: tmp_path)
    monkeypatch.setattr(cli, '_hook_program', lambda: '"' + sys.executable.replace('\\', '/') + '"')
    assert cli.install('claude', apply=True, home=tmp_path) == 0
    def hook_failures():
        capsys.readouterr()
        cli.doctor('claude', home=tmp_path, json_output=True)
        return [c for c in json.loads(capsys.readouterr().out)['checks']
                if c['status'] == 'FAIL' and c['check'] == 'claude hook command']
    for shell in fake_git.shells:
        fake_git(shell)
        assert hook_failures() == [], shell
    for name in ('bin/bash.exe', 'usr/bin/bash.exe'):
        (fake_git.root / name).unlink()
    for shell in fake_git.shells:
        fake_git(shell)
        assert len(hook_failures()) == 1, shell
