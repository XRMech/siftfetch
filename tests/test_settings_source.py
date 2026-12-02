"""Two-source settings: product-manifest mode detection and the policy gate it drives.

Every test uses a synthetic home. An autouse guard fails the test if the real
home's manifest path, or its folder, is ever stat'ed or opened.
"""
import builtins
import io
import json
import os
import sys
from pathlib import Path

import pytest

from siftfetch import egress_policy, settings_source, tools
from siftfetch.egress_policy import EgressDenied, PolicyError

# Resolved once at import, before any fixture runs, only to recognise the path; never opened.
_REAL_HOME = Path.home()
_REAL_SUITE = os.path.normcase(os.path.abspath(_REAL_HOME / ".agent-security-suite"))
_ORIGINAL_HOME = settings_source._home
CANARY = "canary-7Q4ZK"


def _touches_real_manifest(target) -> bool:
    try:
        text = os.path.normcase(os.path.abspath(os.fspath(target)))
    except (TypeError, ValueError):
        return False
    return text == _REAL_SUITE or text.startswith(_REAL_SUITE + os.sep)


@pytest.fixture(autouse=True)
def real_home_guard(monkeypatch):
    hits = []

    def watch(original):
        def checked(target, *args, **kwargs):
            if _touches_real_manifest(target):
                hits.append(original.__name__)
                raise AssertionError("the real home's product manifest was touched")
            return original(target, *args, **kwargs)
        checked.__name__ = original.__name__
        return checked

    for module, name in ((os, "lstat"), (os, "stat"), (os, "open"), (builtins, "open"), (io, "open")):
        monkeypatch.setattr(module, name, watch(getattr(module, name)))
    yield
    assert not hits, hits


@pytest.fixture
def home(tmp_path, monkeypatch):
    fake = tmp_path / "synthetic-home"
    fake.mkdir()
    monkeypatch.setattr(settings_source, "_home", lambda: fake)
    monkeypatch.setattr(settings_source, "_last", None)
    return fake


@pytest.fixture
def policy(tmp_path, monkeypatch):
    folder = tmp_path / "synthetic-policy"
    folder.mkdir()
    (folder / "identifiers.json").write_text(json.dumps({"version": 1, "values": [
        {"label": "personal_email", "kind": "email", "value": "pat@mail.example", "class": "exact"},
    ]}), encoding="utf-8")
    monkeypatch.setenv("SIFTFETCH_HOME", str(folder))
    monkeypatch.setattr(egress_policy, "_cached", None)
    return folder


def write_manifest(home, content):
    folder = home / ".agent-security-suite"
    folder.mkdir(exist_ok=True)
    path = folder / "manifest.json"
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content if isinstance(content, str) else json.dumps(content), encoding="utf-8")
    return path


def manifest(modules, schema=1, **extra):
    return {"schema": schema, "modules": {name: {"package_version": "1.0", "api_version": [1, 0],
                                                 "command": "x"} for name in modules}, **extra}


STANDALONE_ABSENT = {"mode": "standalone", "reason": None, "manifest": "absent"}
STANDALONE_PRESENT = {"mode": "standalone", "reason": None, "manifest": "present"}
UNSUPPORTED = {"mode": "blocked", "reason": "suite-settings-unsupported", "manifest": "present"}
UNREADABLE = {"mode": "blocked", "reason": "suite-manifest-unreadable", "manifest": "present"}


# --- mode detection: one test per row of two-source-settings @ Mode detection ---

def test_should_be_standalone_when_no_manifest_exists(home):
    assert settings_source.mode() == STANDALONE_ABSENT


def test_should_be_standalone_when_manifest_lists_other_modules_only(home):
    write_manifest(home, manifest(["privatedataguard"], settings={"privatedataguard": {}}))
    assert settings_source.mode() == STANDALONE_PRESENT


def test_should_be_standalone_when_manifest_lists_no_modules(home):
    write_manifest(home, manifest([]))
    assert settings_source.mode() == STANDALONE_PRESENT


@pytest.mark.parametrize("name", ["siftfetch", "SiftFetch", "SIFTFETCH"])
def test_should_block_unsupported_when_manifest_lists_siftfetch(home, name):
    # This version cannot read its product section, so the suite row resolves to blocked.
    write_manifest(home, manifest(["privatedataguard", name], settings={"siftfetch": {"spotlight": "off"}}))
    assert settings_source.mode() == UNSUPPORTED


@pytest.mark.parametrize("modules", [[], ["privatedataguard"], ["siftfetch"]])
def test_should_block_unsupported_when_schema_is_newer(home, modules):
    write_manifest(home, manifest(modules, schema=2))
    assert settings_source.mode() == UNSUPPORTED


def test_should_block_unsupported_when_newer_schema_changes_the_layout(home):
    write_manifest(home, {"schema": 2, "modules": ["siftfetch"]})
    assert settings_source.mode() == UNSUPPORTED


@pytest.mark.parametrize("content", [
    "{not json",
    "",
    "[]",
    "null",
    '"schema"',
    '{"modules": {}}',
    '{"schema": "1", "modules": {}}',
    '{"schema": true, "modules": {}}',
    '{"schema": 1.0, "modules": {}}',
    '{"schema": 0, "modules": {}}',
    '{"schema": -1, "modules": {}}',
    '{"schema": 1}',
    '{"schema": 1, "modules": ["privatedataguard"]}',
    '{"schema": 1, "modules": null}',
    '{"schema": 1, "modules": {"privatedataguard": "1.0"}}',
    '{"schema": 1, "modules": {}, "settings": []}',
    '{"schema": 1, "modules": {}, "sources": "x"}',
    '{"schema": 1, "modules": {}, "modules": {"siftfetch": {}}}',
    '{"schema": 1, "modules": {}, "x": NaN}',
    '{"schema": 1, "modules": {}, "x": Infinity}',
    "[" * 100_000 + "]" * 100_000,
], ids=lambda c: c[:40] or "empty")
def test_should_block_unreadable_when_manifest_is_malformed(home, content):
    write_manifest(home, content)
    assert settings_source.mode() == UNREADABLE


@pytest.mark.parametrize("raw", [b"\xff\xfe{\x00}\x00", b'{"schema": 1, "modules": {"\xc0\xaf": {}}}'])
def test_should_block_unreadable_when_manifest_is_not_utf8(home, raw):
    write_manifest(home, raw)
    assert settings_source.mode() == UNREADABLE


def test_should_accept_a_utf8_bom(home):
    write_manifest(home, b"\xef\xbb\xbf" + json.dumps(manifest(["privatedataguard"])).encode())
    assert settings_source.mode() == STANDALONE_PRESENT


def test_should_block_unreadable_when_manifest_exceeds_one_mebibyte(home):
    body = json.dumps(manifest(["privatedataguard"]))
    write_manifest(home, body + " " * (settings_source.MAX_MANIFEST_BYTES - len(body) + 1))
    assert settings_source.mode() == UNREADABLE


def test_should_read_a_manifest_of_exactly_one_mebibyte(home):
    body = json.dumps(manifest(["privatedataguard"]))
    path = write_manifest(home, body + " " * (settings_source.MAX_MANIFEST_BYTES - len(body)))
    assert path.stat().st_size == settings_source.MAX_MANIFEST_BYTES
    assert settings_source.mode() == STANDALONE_PRESENT


def test_should_stop_reading_at_the_cap_when_the_file_grows(home, monkeypatch):
    # A file whose size grows after stat is still cut at the cap, never read to the end.
    path = write_manifest(home, json.dumps(manifest([])) + " " * (2 * settings_source.MAX_MANIFEST_BYTES))
    real_fstat = os.fstat

    class Small:
        def __init__(self, st):
            self._st = st

        def __getattr__(self, name):
            return 10 if name == "st_size" else getattr(self._st, name)

    monkeypatch.setattr(os, "fstat", lambda fd: Small(real_fstat(fd)))
    reads = []
    real_read = os.read
    monkeypatch.setattr(os, "read", lambda fd, n: reads.append(n) or real_read(fd, n))
    assert settings_source.mode() == UNREADABLE
    assert sum(reads) <= settings_source.MAX_MANIFEST_BYTES + 1 + 65536
    assert path.exists()


def test_should_block_unreadable_when_manifest_is_a_folder(home):
    (home / ".agent-security-suite" / "manifest.json").mkdir(parents=True)
    assert settings_source.mode() == UNREADABLE


@pytest.mark.skipif(sys.platform != "win32", reason="junctions are Windows-only")
def test_should_block_unreadable_when_suite_folder_is_a_junction(home, tmp_path):
    import _winapi
    target = tmp_path / "elsewhere"
    target.mkdir()
    (target / "manifest.json").write_text(json.dumps(manifest(["privatedataguard"])), encoding="utf-8")
    _winapi.CreateJunction(str(target), str(home / ".agent-security-suite"))
    assert settings_source.mode() == UNREADABLE


def test_should_block_unreadable_when_manifest_is_a_symlink(home, tmp_path):
    target = tmp_path / "elsewhere.json"
    target.write_text(json.dumps(manifest(["privatedataguard"])), encoding="utf-8")
    (home / ".agent-security-suite").mkdir()
    try:
        os.symlink(target, home / ".agent-security-suite" / "manifest.json")
    except OSError:
        pytest.skip("this account cannot create symlinks")
    assert settings_source.mode() == UNREADABLE


def test_should_block_unreadable_when_the_file_is_swapped_after_the_check(home, monkeypatch):
    # The opened file must be the one that was checked; a swap in between is refused.
    write_manifest(home, manifest(["privatedataguard"]))
    real_fstat = os.fstat

    class Other:
        def __init__(self, st):
            self._st = st

        def __getattr__(self, name):
            return self._st.st_ino + 1 if name == "st_ino" else getattr(self._st, name)

    monkeypatch.setattr(os, "fstat", lambda fd: Other(real_fstat(fd)))
    assert settings_source.mode() == UNREADABLE


@pytest.mark.parametrize("call", ["lstat", "open"])
def test_should_block_unreadable_when_the_manifest_cannot_be_accessed(home, monkeypatch, call):
    path = write_manifest(home, manifest(["privatedataguard"]))
    real = getattr(os, call)

    def denied(target, *args, **kwargs):
        if os.fspath(target) == os.fspath(path):
            raise PermissionError("denied")
        return real(target, *args, **kwargs)

    monkeypatch.setattr(os, call, denied)
    assert settings_source.mode() == UNREADABLE


def test_should_be_absent_when_suite_path_is_a_file(home):
    (home / ".agent-security-suite").write_text("not a folder", encoding="utf-8")
    assert settings_source.mode() == STANDALONE_ABSENT


def test_should_block_unreadable_when_home_cannot_be_resolved(monkeypatch):
    def no_home():
        raise RuntimeError("Could not determine home directory.")
    monkeypatch.setattr(settings_source, "_home", no_home)
    assert settings_source.mode()["mode"] == "blocked"
    assert settings_source.mode()["reason"] == "suite-manifest-unreadable"


def test_should_never_raise_on_unexpected_errors(home, monkeypatch):
    write_manifest(home, manifest(["privatedataguard"]))
    monkeypatch.setattr(settings_source.json, "loads", lambda *a, **k: (_ for _ in ()).throw(MemoryError()))
    assert settings_source.mode() == UNREADABLE


def test_should_reread_the_manifest_on_every_call(home):
    assert settings_source.mode() == STANDALONE_ABSENT
    path = write_manifest(home, manifest(["siftfetch"]))
    assert settings_source.mode() == UNSUPPORTED
    path.write_text(json.dumps(manifest(["privatedataguard"])), encoding="utf-8")
    assert settings_source.mode() == STANDALONE_PRESENT
    path.unlink()
    assert settings_source.mode() == STANDALONE_ABSENT


def test_unchanged_manifest_should_not_be_reopened(home, monkeypatch):
    write_manifest(home, manifest(["privatedataguard"]))
    assert settings_source.mode() == STANDALONE_PRESENT
    opened = []
    real_open = os.open
    monkeypatch.setattr(os, "open", lambda *a, **k: opened.append(a[0]) or real_open(*a, **k))
    assert settings_source.mode() == STANDALONE_PRESENT
    assert opened == []


@pytest.mark.skipif(sys.platform != "win32", reason="junctions are Windows-only")
def test_cached_verdict_should_not_skip_the_link_check(home, tmp_path):
    # The same file reached through a junction keeps its identity and times,
    # so only the link check, which runs before the cache, can refuse it.
    import _winapi
    write_manifest(home, manifest(["privatedataguard"]))
    assert settings_source.mode() == STANDALONE_PRESENT
    moved = tmp_path / "moved-suite"
    (home / ".agent-security-suite").rename(moved)
    _winapi.CreateJunction(str(moved), str(home / ".agent-security-suite"))
    assert settings_source.mode() == UNREADABLE


# --- where the manifest lives ---

def test_should_place_manifest_under_the_account_home(tmp_path, monkeypatch):
    fake = tmp_path / "account"
    monkeypatch.setattr(settings_source, "_home", _ORIGINAL_HOME)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake))
    assert settings_source.manifest_path() == fake / ".agent-security-suite" / "manifest.json"


def test_siftfetch_home_should_not_move_the_manifest(home, tmp_path, monkeypatch):
    moved = tmp_path / "moved-policy"
    moved.mkdir()
    write_manifest(moved, manifest(["siftfetch"]))
    monkeypatch.setenv("SIFTFETCH_HOME", str(moved))
    assert settings_source.manifest_path() == home / ".agent-security-suite" / "manifest.json"
    assert settings_source.mode() == STANDALONE_ABSENT


def test_conftest_should_keep_the_suite_off_the_real_home():
    # No fixture here: the shared conftest alone must point the lookup at a synthetic home.
    assert not _touches_real_manifest(settings_source.manifest_path())
    assert settings_source.mode() == STANDALONE_ABSENT


def test_absent_manifest_should_cost_one_stat_and_no_open(home, monkeypatch):
    calls = []
    for name in ("lstat", "stat", "open"):
        real = getattr(os, name)
        monkeypatch.setattr(os, name, lambda target, *a, _real=real, _name=name, **k:
                            calls.append(_name) or _real(target, *a, **k))
    assert settings_source.mode() == STANDALONE_ABSENT
    assert calls == ["lstat"]


# --- the policy gate ---

def test_absent_manifest_should_leave_policy_loading_unchanged(home, policy):
    status = egress_policy.policy_status()
    assert status["loaded"] is True and status["error"] is None
    assert egress_policy.check_url("https://docs.example/a").action == "allow"
    assert egress_policy.check_url("https://api.example/?e=pat@mail.example").reason_code == "protected_value"


def test_other_modules_manifest_should_leave_policy_loading_unchanged(home, policy):
    write_manifest(home, manifest(["privatedataguard"]))
    assert egress_policy.policy_status()["error"] is None
    assert egress_policy.check_url("https://docs.example/a").action == "allow"


@pytest.mark.parametrize("content, reason", [
    (manifest(["siftfetch"]), "suite-settings-unsupported"),
    (manifest([], schema=2), "suite-settings-unsupported"),
    ("{not json", "suite-manifest-unreadable"),
])
def test_blocked_mode_should_raise_fixed_policy_error(home, policy, content, reason):
    write_manifest(home, content)
    for name in ("identifiers.json", "exceptions.json", "config.json"):
        with pytest.raises(PolicyError) as raised:
            egress_policy._read_policy(name, optional=True)
        assert str(raised.value).startswith("product settings: ")
        assert str(raised.value) == settings_source.MESSAGES[reason]


@pytest.mark.parametrize("content", [manifest(["siftfetch"]), "{not json"])
def test_blocked_mode_should_set_policy_status_error(home, policy, content):
    write_manifest(home, content)
    status = egress_policy.policy_status()
    assert status["loaded"] is False
    assert status["error"].startswith("product settings: ")
    assert tools.policy_status()["error"] == status["error"]


@pytest.mark.parametrize("content", [manifest(["siftfetch"]), "{not json"])
def test_blocked_mode_should_refuse_checked_web_access(home, policy, content, monkeypatch):
    write_manifest(home, content)
    assert egress_policy.check_url("https://docs.example/a").reason_code == "policy_unavailable"
    assert egress_policy.check_search("httpx transports").reason_code == "policy_unavailable"
    requests = []
    monkeypatch.setattr(tools, "fetch", lambda *args, **kwargs: requests.append(args))
    with pytest.raises(EgressDenied) as denied:
        tools.fetch_url_sync("https://docs.example/page")
    assert denied.value.decision.reason_code == "policy_unavailable"
    assert "product settings: " in str(denied.value)
    assert requests == []


def test_blocked_mode_should_keep_other_guards_closed(home, policy):
    write_manifest(home, manifest(["siftfetch"]))
    (policy / "config.json").write_text('{"secret_file_mode": "off"}', encoding="utf-8")
    assert egress_policy.secret_file_mode() == "strict"
    paths, cause = egress_policy.guard_lock_state()
    assert set(egress_policy.GUARD_LOCK_PATHS) <= set(paths) and cause.startswith("product settings: ")
    assert egress_policy.enabled() is True


def test_manifest_appearing_should_refuse_a_cached_policy(home, policy):
    # A long-running server holds a cached policy; the manifest is checked on the next load.
    assert egress_policy.check_url("https://docs.example/a").action == "allow"
    assert egress_policy._cached is not None
    path = write_manifest(home, manifest(["siftfetch"]))
    assert egress_policy.check_url("https://docs.example/a").reason_code == "policy_unavailable"
    path.unlink()
    assert egress_policy.check_url("https://docs.example/a").action == "allow"


@pytest.mark.parametrize("content", [
    manifest(["siftfetch", CANARY], settings={"siftfetch": {"contact_alias": CANARY}}, sources={CANARY: {}}),
    manifest([CANARY], schema=2),
    '{"schema": 1, "modules": {"' + CANARY + '": "' + CANARY + '"}}',
    "{" + CANARY,
])
def test_should_never_echo_manifest_content(home, policy, content, monkeypatch):
    write_manifest(home, content)
    state = settings_source.mode()
    status = egress_policy.policy_status()
    decision = egress_policy.check_url("https://docs.example/a")
    monkeypatch.setattr(tools, "fetch", lambda *args, **kwargs: None)
    with pytest.raises(EgressDenied) as denied:
        tools.fetch_url_sync("https://docs.example/page")
    log = (policy / "egress-decisions.jsonl").read_text(encoding="utf-8")
    for text in (json.dumps(state), json.dumps(status), decision.message(), str(denied.value), log):
        assert CANARY not in text
        assert str(home) not in text
