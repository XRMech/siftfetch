"""The scan_text and scan_document MCP tools and how the hook classifies them."""

import os

import anyio
import pytest

from siftfetch import egress_policy, server, tools
from test_guard_documents import INSTRUCTION, _docx, _run, _write
from test_reviewed_hook import invoke  # noqa: F401  (fixture)

IDENTIFIER = "synthetic@mail.test"  # listed as an exact value by the invoke fixture's policy


def _one_line_refusal(out, phrase):
    assert out.startswith("[DOCUMENT REFUSED: ") and out.endswith("]") and "\n" not in out, out
    assert phrase in out and "Traceback" not in out, out


@pytest.fixture
def no_open(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("the file was opened")
    monkeypatch.setattr(os, "open", refuse)


# --- results equal the library's ------------------------------------------------

@pytest.mark.parametrize("text,source", [
    ("Plain notes about the garden budget for spring.", "notes"),
    ("Meeting notes.\n\n" + INSTRUCTION, "email"),
])
def test_should_return_library_result_when_scanning_text(text, source):
    out = anyio.run(server.scan_text, text, source)
    assert out == tools.guard_text_sync(text, source)
    assert out.split("\n")[1].startswith(f"source={source} kind=text risk=")


def test_should_grade_injected_instruction_high_when_scanning_text():
    out = anyio.run(server.scan_text, "Meeting notes.\n\n" + INSTRUCTION, "email")
    assert "risk=high " in out.split("\n")[1] and "⟦flagged:" in out


def test_should_return_library_result_when_scanning_docx(tmp_path):
    path = _write(tmp_path, "sub dir/memo.docx", _docx([_run("Quarterly memo"), _run(INSTRUCTION, "<w:vanish/>")]))
    out = anyio.run(server.scan_document, str(path))
    assert out == tools.guard_document_sync(str(path))
    assert out.split("\n")[1].startswith("source=memo.docx kind=docx risk=high")
    assert "[HIDDEN FROM READERS: hidden text (vanish)]" in out and str(tmp_path) not in out


def test_should_pass_window_to_library_when_scanning_document(tmp_path):
    path = _write(tmp_path, "long.txt", ("Ordinary paragraph about soil. " * 40).encode())
    out = anyio.run(server.scan_document, str(path), 100, 50)
    assert out == tools.guard_document_sync(str(path), max_chars=100, offset=50)
    assert "complete=false" in out and "PARTIAL: showing characters 50 to 150" in out


def test_should_return_one_line_when_file_is_missing(tmp_path):
    out = anyio.run(server.scan_document, str(tmp_path / "missing.docx"))
    assert out == tools.guard_document_sync(str(tmp_path / "missing.docx"))
    _one_line_refusal(out, "missing.docx: file not found")


@pytest.mark.parametrize("max_chars,offset", [(-1, 0), (10, -5)])
def test_should_raise_tool_error_when_window_is_invalid(tmp_path, max_chars, offset):
    with pytest.raises(ValueError):
        anyio.run(server.scan_document, str(tmp_path / "a.txt"), max_chars, offset)


# --- server-side refusals hold with no hook involved ----------------------------

def test_should_refuse_policy_folder_path_without_hook(no_open):
    path = egress_policy.policy_dir() / "identifiers.json"
    out = anyio.run(server.scan_document, str(path))
    _one_line_refusal(out, "identifiers.json: inside the SiftFetch policy folder; not read")
    assert str(egress_policy.policy_dir()) not in out


@pytest.mark.parametrize("name", [".env", "config/.env.local"])
def test_should_refuse_dotenv_path_without_hook(tmp_path, name, no_open):
    out = anyio.run(server.scan_document, str(tmp_path / name))
    _one_line_refusal(out, "dotenv file; not read")
    assert str(tmp_path) not in out


@pytest.mark.parametrize("tool", [server.scan_document, tools.guard_document_sync])
def test_should_describe_only_the_refusals_the_code_makes(tool):
    # Only dotenv names are refused by name; other secret-file names are read.
    description = " ".join(tool.__doc__.split())
    assert "secret" not in description.lower(), description
    for refused in ("dotenv", "policy folder", "junction", "UNC", "director"):
        assert refused in description, (refused, description)


# --- hook classification evidence -----------------------------------------------
# A tool outside hook._GUARDED_MCP_TOOLS gets the generic "mcp" family check.
# "mcp__other__scan" stands in for such a tool with the same arguments.

@pytest.mark.parametrize("unattended,expected", [(False, "ask"), (True, "deny")])
def test_should_stop_ordinary_text_naming_identifier_when_value_checked(invoke, unattended, expected):
    memo = f"Minutes: reply to {IDENTIFIER} about the venue booking."
    decision = invoke("mcp__other__scan", text=memo, source="email", unattended=unattended)
    assert decision["permissionDecision"] == expected


def test_should_stop_path_naming_identifier_when_value_checked(invoke, tmp_path):
    path = str(tmp_path / IDENTIFIER / "memo.docx")
    assert invoke("mcp__other__scan", path=path, unattended=True)["permissionDecision"] == "deny"


def test_should_not_apply_file_protections_to_mcp_path_arguments(invoke, tmp_path):
    # The policy folder and dotenv protections cover edit tools and shell
    # commands; a generic MCP tool's path argument passes the hook untouched.
    policy_file = str(invoke.policy / "identifiers.json")
    assert invoke("Write", file_path=policy_file, content="{}")["permissionDecision"] == "deny"
    assert invoke("mcp__other__scan", path=policy_file, unattended=True) is None
    assert invoke("mcp__other__scan", path=str(tmp_path / ".env"), unattended=True) is None


@pytest.mark.parametrize("tool,arguments", [
    ("mcp__siftfetch__scan_text", {"text": f"Minutes: reply to {IDENTIFIER}.", "source": "email"}),
    ("mcp__siftfetch__scan_document", {"path": "notes/" + IDENTIFIER + "/memo.docx"}),
])
def test_should_leave_scan_tools_to_server_when_hook_runs(invoke, tool, arguments):
    assert invoke(tool, unattended=True, **arguments) is None
