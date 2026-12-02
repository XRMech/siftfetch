"""`siftfetch call`: the published call convention's command surface, version 1."""
import io
import json
import sys

import pytest

from siftfetch import cli, egress_policy as ep, tools

CANARY = "canary.owner@mailhost.test"
BAD = {"ok": False, "error": "bad-request"}


@pytest.fixture
def policy(tmp_path, monkeypatch):
    folder = tmp_path / "policy"
    folder.mkdir()
    (folder / "identifiers.json").write_text(json.dumps({"version": 1, "values": [
        {"label": "canary_label_x", "kind": "email", "value": CANARY, "class": "exact"}]}), encoding="utf-8")
    monkeypatch.setenv("SIFTFETCH_HOME", str(folder))
    monkeypatch.setattr(ep, "_cached", None)
    return folder


def run(capsys, monkeypatch, stdin, *extra):
    data = stdin if isinstance(stdin, bytes) else stdin.encode("utf-8")
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(data), encoding="utf-8"))
    code = cli.main(["call", *extra])
    out = capsys.readouterr()
    return code, out.out, out.err


def request(op, args=None, api=(1, 0)):
    return json.dumps({"op": op, "args": {} if args is None else args, "api": list(api)})


def test_should_return_capabilities_as_the_only_output(policy, capsys, monkeypatch):
    code, out, err = run(capsys, monkeypatch, request("capabilities"))
    assert code == 0 and err == ""
    assert json.loads(out) == tools.capabilities()
    assert out.count("\n") == 1


def test_should_return_status_with_the_library_shape(policy, capsys, monkeypatch):
    code, out, err = run(capsys, monkeypatch, request("status"))
    assert code == 0 and err == ""
    assert json.loads(out) == json.loads(json.dumps(tools.status()))
    assert set(json.loads(out)) == {"module", "api_version", "mode", "ready", "reasons", "settings_source"}


def test_should_report_a_refusal_reason_with_exit_zero(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("SIFTFETCH_HOME", str(tmp_path / "absent"))
    monkeypatch.setattr(ep, "_cached", None)
    code, out, _ = run(capsys, monkeypatch, request("status"))
    reply = json.loads(out)
    assert code == 0 and reply["ready"] is False and "identifiers-missing" in reply["reasons"]


def test_should_never_reply_with_a_protected_value(policy, capsys, monkeypatch):
    (policy / "config.json").write_text(json.dumps({"unknown_" + CANARY.split("@")[0]: 1}), encoding="utf-8")
    for op in ("capabilities", "status"):
        code, out, err = run(capsys, monkeypatch, request(op))
        assert code == 0
        assert CANARY not in out + err and "canary" not in (out + err).lower()
    assert "policy-unreadable" in json.loads(out)["reasons"]


@pytest.mark.parametrize("stdin", [
    request("uninstall"),
    request("Status"),
    request("tighten", {"setting": "guard-lock"}),
    request("status", {"x": 1}),
    request("status", api=(2, 0)),
    request("status", api=(0, 9)),
    json.dumps({"op": "status", "args": {}, "api": [1]}),
    json.dumps({"op": "status", "args": {}, "api": [1, -1]}),
    json.dumps({"op": "status", "args": {}, "api": [True, 0]}),
    json.dumps({"op": "status", "args": {}, "api": "1.0"}),
    json.dumps({"op": "status", "args": []}),
    json.dumps({"op": "status", "api": [1, 0]}),
    json.dumps({"args": {}, "api": [1, 0]}),
    json.dumps({"op": "status", "args": {}, "api": [1, 0], "extra": 1}),
    json.dumps({"op": 1, "args": {}, "api": [1, 0]}),
    '{"op": "status", "op": "capabilities", "args": {}, "api": [1, 0]}',
    '{"op": "status", "args": {}, "api": [NaN, 0]}',
    "[]",
    '"status"',
    "",
    "not json",
    request("status") + " trailing",
    b"\xff\xfe\x00",
    "[" * 5000 + "]" * 5000,
    " " * (cli._CALL_LIMIT + 1),
], ids=lambda stdin: repr(stdin)[:48])
def test_should_refuse_a_broken_request_with_the_fixed_reply(policy, capsys, monkeypatch, stdin):
    code, out, err = run(capsys, monkeypatch, stdin)
    assert code == 2 and err == ""
    assert json.loads(out) == BAD


def test_should_refuse_command_line_arguments(policy, capsys, monkeypatch):
    for extra in (["--help"], ["status"], ["--op", "status"]):
        code, out, err = run(capsys, monkeypatch, request("status"), *extra)
        assert (code, json.loads(out), err) == (2, BAD, "")


def test_should_accept_a_newer_minor_and_a_byte_order_mark(policy, capsys, monkeypatch):
    code, out, _ = run(capsys, monkeypatch, b"\xef\xbb\xbf" + request("capabilities", api=(1, 7)).encode())
    assert code == 0 and json.loads(out)["api_version"] == [1, 0]


def test_should_print_nothing_and_fail_when_an_operation_breaks(policy, capsys, monkeypatch):
    def broken():
        print("leaked text")
        raise RuntimeError("C:/Users/owner/private")
    monkeypatch.setattr(tools, "status", broken)
    code, out, err = run(capsys, monkeypatch, request("status"))
    assert code == 1 and out == "" and err == ""


def test_should_keep_stray_prints_out_of_the_reply(policy, capsys, monkeypatch):
    real = tools.capabilities
    def chatty():
        print("noise")
        print("more noise", file=sys.stderr)
        return real()
    monkeypatch.setattr(tools, "capabilities", chatty)
    code, out, err = run(capsys, monkeypatch, request("capabilities"))
    assert code == 0 and err == "" and json.loads(out) == real()


def test_should_write_nothing_to_the_policy_folder(policy, capsys, monkeypatch):
    before = {p: p.read_bytes() for p in policy.parent.rglob("*") if p.is_file()}
    for op in ("capabilities", "status"):
        run(capsys, monkeypatch, request(op))
    assert {p: p.read_bytes() for p in policy.parent.rglob("*") if p.is_file()} == before
