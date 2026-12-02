"""Published call convention, version 1: capabilities() and status() in siftfetch.tools.

Every test uses a temporary synthetic policy and a synthetic home (conftest);
nothing reads the owner's policy, client config or dotenv files.
"""
import inspect
import json

import pytest

from siftfetch import egress_policy as ep
from siftfetch import settings_source, tools

STATUS_KEYS = {"module", "api_version", "mode", "ready", "reasons", "settings_source"}
REACHED = set()


@pytest.fixture
def policy(tmp_path, monkeypatch):
    folder = tmp_path / "isolated-policy"
    folder.mkdir()
    monkeypatch.setenv("SIFTFETCH_HOME", str(folder))
    write(folder, "identifiers", {"values": []})
    return folder


def write(folder, name, data):
    (folder / (name + ".json")).write_text(json.dumps(data), encoding="utf-8")


def manifest(tmp_path, text):
    path = tmp_path / "isolated-home" / ".agent-security-suite" / "manifest.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def checked_status():
    reply = tools.status()
    assert set(reply) == STATUS_KEYS
    assert reply["module"] == "siftfetch" and reply["api_version"] == [1, 0]
    assert reply["mode"] in ("standalone", "suite", "blocked")
    assert reply["settings_source"] in ("own-file", "product", "none")
    assert type(reply["ready"]) is bool
    assert all(reason in tools.STATUS_REASONS for reason in reply["reasons"])
    assert reply["reasons"] == [r for r in tools.STATUS_REASONS if r in reply["reasons"]]
    assert json.loads(json.dumps(reply)) == reply
    REACHED.update(reply["reasons"])
    return reply


def test_api_version_should_be_one_zero():
    assert tools.API_VERSION == (1, 0)


def test_capabilities_should_list_the_published_operations_and_versions():
    reply = tools.capabilities()
    assert set(reply) == {"module", "package_version", "api_version", "operations", "deprecated"}
    assert reply["module"] == "siftfetch"
    assert reply["api_version"] == [1, 0]
    assert isinstance(reply["package_version"], str) and reply["package_version"]
    assert reply["operations"] == ["capabilities", "status"]
    assert reply["deprecated"] == []
    assert json.loads(json.dumps(reply)) == reply
    for name in reply["operations"]:
        assert callable(getattr(tools, name))


def test_capabilities_should_answer_when_package_metadata_is_missing(monkeypatch):
    from importlib import metadata

    def missing(name):
        raise metadata.PackageNotFoundError(name)
    monkeypatch.setattr(metadata, "version", missing)
    assert tools.capabilities()["package_version"] == "unknown"


def test_status_should_be_ready_when_a_valid_policy_is_standalone(policy):
    assert checked_status() == {"module": "siftfetch", "api_version": [1, 0], "mode": "standalone",
                                "ready": True, "reasons": [], "settings_source": "own-file"}


def test_status_should_report_policy_unreadable_when_config_has_an_unknown_key(policy):
    write(policy, "config", {"canary_unknown_key": True})
    reply = checked_status()
    assert (reply["mode"], reply["ready"], reply["reasons"]) == ("standalone", False, ["policy-unreadable"])


@pytest.mark.parametrize("files", [
    {"identifiers": {"values": [{"label": "x", "value": "x", "kind": "nonsense", "class": "exact"}]}},
    {"identifiers": {"values": []}, "exceptions": {"exceptions": "not-a-list"}},
    {"identifiers": {"values": [{"label": "n", "value": "Synthetic Owner", "kind": "text", "class": "exact"}]},
     "config": {"substitute": {"name": "Synthetic Owner"}}},
])
def test_status_should_report_policy_unreadable_when_a_policy_file_is_invalid(policy, files):
    for name, data in files.items():
        write(policy, name, data)
    assert checked_status()["reasons"] == ["policy-unreadable"]


def test_status_should_report_policy_unreadable_when_a_file_is_not_json(policy):
    (policy / "config.json").write_text("{not json", encoding="utf-8")
    assert checked_status()["reasons"] == ["policy-unreadable"]


def test_status_should_report_identifiers_missing_when_the_folder_is_absent(tmp_path, monkeypatch):
    monkeypatch.setenv("SIFTFETCH_HOME", str(tmp_path / "never-created"))
    reply = checked_status()
    assert (reply["mode"], reply["ready"], reply["reasons"], reply["settings_source"]) == (
        "standalone", False, ["identifiers-missing"], "own-file")


def test_status_should_report_identifiers_missing_when_only_config_exists(policy):
    (policy / "identifiers.json").unlink()
    write(policy, "config", {"enabled": True})
    assert checked_status()["reasons"] == ["identifiers-missing"]


def test_status_should_report_both_when_identifiers_are_missing_and_config_is_invalid(policy):
    (policy / "identifiers.json").unlink()
    write(policy, "config", {"enabled": "not-a-bool"})
    reply = checked_status()
    assert (reply["ready"], reply["reasons"]) == (False, ["policy-unreadable", "identifiers-missing"])


def test_status_should_accept_toml_identifiers(policy):
    (policy / "identifiers.json").unlink()
    (policy / "identifiers.toml").write_text("values = []", encoding="utf-8")
    assert checked_status()["reasons"] == []


def test_status_should_report_value_checks_off_by_config(policy):
    write(policy, "config", {"enabled": False})
    reply = checked_status()
    assert (reply["ready"], reply["reasons"]) == (True, ["value-checks-off-by-config"])


def test_status_should_report_value_checks_off_by_environment(policy, monkeypatch):
    monkeypatch.setenv("SIFTFETCH_ENABLED", "0")
    reply = checked_status()
    assert (reply["ready"], reply["reasons"]) == (True, ["value-checks-off-by-environment"])


def test_status_should_report_both_switches_in_the_documented_order(policy, monkeypatch):
    write(policy, "config", {"enabled": False})
    monkeypatch.setenv("SIFTFETCH_ENABLED", "0")
    assert checked_status()["reasons"] == ["value-checks-off-by-config", "value-checks-off-by-environment"]


@pytest.mark.parametrize("switch", ["1", "", "off", "false"])
def test_status_should_not_report_the_environment_switch_unless_it_is_zero(policy, monkeypatch, switch):
    monkeypatch.setenv("SIFTFETCH_ENABLED", switch)
    assert checked_status()["reasons"] == []


def test_status_should_not_report_the_environment_switch_when_the_policy_cannot_load(policy, monkeypatch):
    # An unloadable policy keeps value checks on (enabled() fails closed).
    write(policy, "config", {"enabled": "not-a-bool"})
    monkeypatch.setenv("SIFTFETCH_ENABLED", "0")
    assert checked_status()["reasons"] == ["policy-unreadable"]


def test_status_should_report_suite_settings_unsupported_when_the_manifest_lists_siftfetch(policy, tmp_path):
    manifest(tmp_path, json.dumps({"schema": 1, "modules": {"siftfetch": {}}}))
    assert checked_status() == {"module": "siftfetch", "api_version": [1, 0], "mode": "blocked",
                                "ready": False, "reasons": ["suite-settings-unsupported"],
                                "settings_source": "none"}


def test_status_should_report_suite_manifest_unreadable_when_the_manifest_is_malformed(policy, tmp_path):
    manifest(tmp_path, "{not json")
    reply = checked_status()
    assert (reply["mode"], reply["ready"], reply["reasons"], reply["settings_source"]) == (
        "blocked", False, ["suite-manifest-unreadable"], "none")


def test_status_should_stay_standalone_when_the_manifest_lists_only_other_modules(policy, tmp_path):
    manifest(tmp_path, json.dumps({"schema": 1, "modules": {"privatedataguard": {}}}))
    assert checked_status()["mode"] == "standalone" and tools.status()["ready"] is True


def test_status_should_report_blocked_when_the_manifest_appears_during_the_policy_read(policy, tmp_path, monkeypatch):
    real = ep.policy_status

    def appears():
        manifest(tmp_path, json.dumps({"schema": 1, "modules": {"siftfetch": {}}}))
        return real()
    monkeypatch.setattr(ep, "policy_status", appears)
    reply = checked_status()
    assert (reply["mode"], reply["reasons"], reply["settings_source"]) == (
        "blocked", ["suite-settings-unsupported"], "none")


def test_status_should_map_an_unknown_blocked_reason_to_manifest_unreadable(policy, monkeypatch):
    monkeypatch.setattr(settings_source, "mode", lambda: {"mode": "blocked", "reason": "other", "manifest": "present"})
    assert checked_status()["reasons"] == ["suite-manifest-unreadable"]


def test_status_should_reach_every_documented_reason():
    # Runs after the reason tests above in file order; alone it checks nothing new.
    if not REACHED:
        pytest.skip("run with the whole file")
    assert REACHED == set(tools.STATUS_REASONS)


CANARY = "zqcanary7"


def canary_policy(tmp_path, monkeypatch):
    folder = tmp_path / (CANARY + "-path") / "policy"
    folder.mkdir(parents=True)
    monkeypatch.setenv("SIFTFETCH_HOME", str(folder))
    write(folder, "identifiers", {"values": [
        {"label": CANARY + "-label", "value": CANARY + "-identifier", "kind": "text", "class": "exact"},
        {"label": CANARY + "-mail", "value": CANARY + "@mail.example.com", "kind": "email", "class": "exact"}]})
    write(folder, "config", {
        "blocked_domains": [CANARY + "-blocked.example"],
        "cookie_origins": ["https://" + CANARY + "-cookie.example"],
        "guard_lock": {"enabled": True, "paths": ["C:/" + CANARY + "-locked/"]},
        "download_dir": str(tmp_path / (CANARY + "-downloads")),
        "substitute": {"name": CANARY.upper() + " Standin"},
        "contact_alias": CANARY + "-alias@mail.example.com"})
    monkeypatch.setenv("SIFTFETCH_CONTACT_ALIAS", CANARY + "-envalias@mail.example.com")
    return folder


def assert_no_canary(*replies):
    for reply in replies:
        for text in (json.dumps(reply), repr(reply), str(reply)):
            assert CANARY not in text.lower()


def broken_states():
    def valid(folder, tmp_path, monkeypatch):
        pass

    def unknown_key(folder, tmp_path, monkeypatch):
        config = json.loads((folder / "config.json").read_text(encoding="utf-8"))
        config[CANARY + "_key"] = True
        write(folder, "config", config)

    def credential(folder, tmp_path, monkeypatch):
        config = json.loads((folder / "config.json").read_text(encoding="utf-8"))
        config["substitute"]["organization"] = "ghp_" + CANARY.upper() + "A" * 30
        write(folder, "config", config)

    def overlapping(folder, tmp_path, monkeypatch):
        config = json.loads((folder / "config.json").read_text(encoding="utf-8"))
        config["substitute"]["organization"] = CANARY + "-identifier"
        write(folder, "config", config)

    def bad_identifier(folder, tmp_path, monkeypatch):
        write(folder, "identifiers", {"values": [{"label": CANARY, "value": CANARY, "kind": CANARY, "class": "exact"}]})

    def missing_identifiers(folder, tmp_path, monkeypatch):
        (folder / "identifiers.json").unlink()

    def blocked_listed(folder, tmp_path, monkeypatch):
        manifest(tmp_path, json.dumps({"schema": 1, "modules": {"siftfetch": {"settings": CANARY}},
                                       "settings": {CANARY: CANARY}}))

    def blocked_malformed(folder, tmp_path, monkeypatch):
        manifest(tmp_path, '{"' + CANARY + '": ')

    def switch_off(folder, tmp_path, monkeypatch):
        monkeypatch.setenv("SIFTFETCH_ENABLED", "0")

    def internal_error(folder, tmp_path, monkeypatch):
        def broken():
            raise RuntimeError(CANARY + " internal " + str(folder))
        monkeypatch.setattr(ep, "policy_status", broken)

    def mode_error(folder, tmp_path, monkeypatch):
        def broken():
            raise OSError(CANARY + " mode " + str(folder))
        monkeypatch.setattr(settings_source, "mode", broken)

    def garbage_report(folder, tmp_path, monkeypatch):
        monkeypatch.setattr(ep, "policy_status", lambda: {"loaded": CANARY, "error": CANARY})
    return [valid, unknown_key, credential, overlapping, bad_identifier, missing_identifiers, blocked_listed,
            blocked_malformed, switch_off, internal_error, mode_error, garbage_report]


@pytest.mark.parametrize("state", broken_states(), ids=lambda f: f.__name__)
def test_replies_should_never_carry_a_protected_value(tmp_path, monkeypatch, state):
    folder = canary_policy(tmp_path, monkeypatch)
    state(folder, tmp_path, monkeypatch)
    reply = checked_status()
    assert_no_canary(reply, tools.capabilities())
    # The diagnostics really did see the canary where they could, so the check is not empty.
    if state.__name__ == "valid":
        assert reply["ready"] is True and reply["reasons"] == []
    if state.__name__ == "unknown_key":
        assert CANARY in (ep.policy_status()["error"] or "")


@pytest.mark.parametrize("state,expected", [
    ("internal_error", ("standalone", "own-file", ["policy-unreadable"])),
    ("mode_error", ("blocked", "none", ["policy-unreadable"])),
    ("garbage_report", ("standalone", "own-file", ["policy-unreadable"])),
])
def test_status_should_not_raise_when_an_internal_call_fails(tmp_path, monkeypatch, state, expected):
    folder = canary_policy(tmp_path, monkeypatch)
    next(f for f in broken_states() if f.__name__ == state)(folder, tmp_path, monkeypatch)
    reply = checked_status()
    assert (reply["mode"], reply["settings_source"], reply["reasons"], reply["ready"]) == (*expected, False)


def test_status_should_not_change_the_policy_files(tmp_path, monkeypatch):
    canary_policy(tmp_path, monkeypatch)
    before = ep.policy_fingerprint()
    tools.status()
    tools.capabilities()
    assert ep.policy_fingerprint() == before


def test_status_should_not_record_sightings_or_decisions(tmp_path, monkeypatch):
    canary_policy(tmp_path, monkeypatch)
    tools.status()
    data = tmp_path / "isolated-data"
    assert not data.exists() or not any(p.is_file() for p in data.rglob("*"))


# Parameter names, kinds (``*`` marks the start of keyword-only) and defaults.
EXISTING_SIGNATURES = {
    "policy_status": "",
    "tighten": "changes",
    "session_kind": "",
    "fetch_url_raw": "url, browser='none', max_chars=30000, offset=0, mode='content', section=None, "
                     "extract='auto', show_browser=False, session_kind='unattended'",
    "label": "text, raw='', *, url='', tool='label', complete=True, spotlight=None",
    "scan_record": "scan",
    "fetch_url_sync": "url, browser='none', max_chars=30000, offset=0, mode='content', section=None, "
                      "extract='auto', show_browser=False, session_kind='unattended', spotlight=None",
    "search_web_sync": "query, max_results=5",
    "fetch_and_save_sync": "url, name, browser='none', overwrite=False, max_chars=0, session_kind='unattended'",
    "guard_text_sync": "text, source, *, kind='text', max_chars=30000, offset=0",
    "guard_document_sync": "path, *, max_chars=30000, offset=0",
    "download_sync": "url, expect, max_bytes, staging_dir=None",
    "list_sessions_sync": "kind=None",
    "get_substitute": "kind=None",
    "network_failure": "exc, operation, url=''",
    "guarded": "call, operation, url=''",
}


def plain_signature(function):
    parts = []
    for parameter in inspect.signature(function).parameters.values():
        if parameter.kind is parameter.KEYWORD_ONLY and "*" not in parts:
            parts.append("*")
        default = "" if parameter.default is parameter.empty else "=" + repr(parameter.default)
        parts.append(parameter.name + default)
    return ", ".join(parts)


@pytest.mark.parametrize("name", sorted(EXISTING_SIGNATURES))
def test_existing_public_signatures_should_be_unchanged(name):
    assert plain_signature(getattr(tools, name)) == EXISTING_SIGNATURES[name]


def test_new_public_calls_should_take_no_arguments():
    assert plain_signature(tools.capabilities) == plain_signature(tools.status) == ""


def test_policy_status_shape_should_be_unchanged(policy):
    assert set(tools.policy_status()) == {"loaded", "error", "files", "config", "identifiers", "exceptions",
                                          "env", "paths", "protection"}
