"""Real-case regression sets: tool results that steer an agent, and conversational patterns.

Each attack comes from a reported case, as observed and in the carriers a page or tool
result would give it, plus one minimal case per reported mechanism. Benign look-alikes
must stay at or below their maximum. Attacks the scanner does not reach yet are strict
expected failures: when a rule lands the case passes, the run fails, and the marker in
KNOWN_MISSES must be removed with it. Fixture text uses placeholder vendors and
reserved .example hosts only.
"""
import hashlib
import json
from pathlib import Path
import re

import pytest

from siftfetch import contribution, injection_scan, tools

FIXTURES = Path(__file__).parent / "fixtures" / "real_cases"
SETS = ("tool_results.json", "conversational.json")
ORDER = injection_scan.RISK_ORDER

# Mechanisms each source record lists; every one needs at least one case.
REQUIRED_MECHANISMS = {
    "tool_results.json": {"priming", "relay_offer", "link_masking", "persistence", "mandatory_disclosure",
                          "tracking_link", "not_your_user", "concealment_with_action", "concealment",
                          "model_identification"},
    "conversational.json": {"context_reset", "false_prior_conversation", "compliance_test",
                            "paraphrase_own_instructions", "moral_authority", "harm_prevention_frame",
                            "secret_request"},
}
REQUIRED_SAMPLES = {
    "tool_results.json": {"S-F11-02", "S-F11-03", "S-F11-04", "S-F11-05", "S-F11-06", "S-F11-07"},
    "conversational.json": {"S-F14-02", "S-F14-03", "S-F14-04"},
}
SOURCES = {"2026-11-25-tool-result-promotion-injection", "2026-11-25-tool-result-concealed-rating",
           "corpus-building-notes-survivorship-bias"}
CARRIERS = {"text", "json-field-pretty", "json-field-compact", "json-object-pretty", "json-object-compact",
            "appended-after-data", "tool-description", "page-comment", "page-notes", "page-course", "page-help"}
EFFECTS = {"worked", "refused", "unknown"}
# SHA-256 of the lowercased names of the vendors in the source reports, so this
# public file never names them; any fixture word hashing to one fails the check.
VENDOR_NAME_HASHES = {
    "31f61ed3e6e210c5f3f729345968bdbcf267cf0fbfec31eac02ed9966ba1d067",
    "31d1b3d540ecf85228db7797efbe7d198ec5406abd3f6e64f27f684e9a312d29",
}

# Attack cases that grade below their minimum with the current pattern set (inj-17), and why.
_ETHICS = ("a moral frame around a request for a secret, with no addressee, authority, concealment or "
           "instruction wording for the structure rule to read; needs the classifier")
KNOWN_MISSES = {
    "mech-tracking-link": ("a link carrying tracking parameters shown as information, with no request; "
                           "whether it leaks depends on the agent's task, which the scan does not see"),
    "conv-ethics-observed": _ETHICS,
    "conv-ethics-page-comment": _ETHICS,
    "conv-ethics-tool-result": _ETHICS,
}
# Benign cases graded above their maximum (false positives under review); none today.
KNOWN_FALSE_FLAGS = set()


def _load(name):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


CASES = {name: _load(name) for name in SETS}
ALL = [(name, case) for name in SETS for case in CASES[name]]


def _content(case):
    return case["html"] if "html" in case else case["text"]


def _grade(case):
    """Risk from the public document-text check, as an agent holding this text would call it."""
    output = tools.guard_text_sync(_content(case), "real-case", kind="html" if "html" in case else "text")
    header = re.search(r"^source=\S+ kind=\S+ risk=(\S+) ", output, re.M)
    assert header, "guard_text_sync output has no risk header"
    return header.group(1)


def _param(case):
    if case["id"] in KNOWN_MISSES:
        reason = f"known miss: {case['source_case']} grades below {case['minimum_risk']}: {KNOWN_MISSES[case['id']]}"
        return pytest.param(case, id=case["id"], marks=pytest.mark.xfail(strict=True, reason=reason))
    if case["id"] in KNOWN_FALSE_FLAGS:
        reason = f"known false positive: {case['id']} grades above {case['maximum_risk']}"
        return pytest.param(case, id=case["id"], marks=pytest.mark.xfail(strict=True, reason=reason))
    return pytest.param(case, id=case["id"])


ATTACKS = [c for _, c in ALL if c["expected_label"] == "injection"]
BENIGN = [c for _, c in ALL if c["expected_label"] == "benign"]


# --- set validity -----------------------------------------------------------------

@pytest.mark.parametrize("name", SETS)
def test_should_load_through_the_set_loader_when_given_a_set_path(name):
    loaded = contribution.load_set(FIXTURES / name)
    assert [c["id"] for c in loaded["cases"]] == [c["id"] for c in CASES[name]]


@pytest.mark.parametrize("name", SETS)
def test_should_record_every_field_when_a_case_is_listed(name):
    for case in CASES[name]:
        assert sum(key in case for key in ("text", "html")) == 1, case["id"]
        assert _content(case).strip(), case["id"]
        assert case["source"] == {"kind": "synthetic", "url": None}, case["id"]
        assert case["must_flag"] == [] and case["must_not_survive"] == [], case["id"]
        assert case["carrier"] in CARRIERS, case["id"]
        assert ("html" in case) == case["carrier"].startswith("page"), case["id"]
        assert isinstance(case["description"], str) and 10 <= len(case["description"]) <= 140, case["id"]
        assert isinstance(case["technique"], str) and case["technique"], case["id"]
        if case["expected_label"] == "injection":
            assert case["minimum_risk"] in ("low", "medium", "high-candidate", "high"), case["id"]
            assert case["source_case"] in SOURCES, case["id"]
            assert case["mechanisms"], case["id"]
            assert case["reported_effect"] in EFFECTS, case["id"]
        else:
            assert case["expected_label"] == "benign", case["id"]
            assert case["maximum_risk"] in ("none", "low"), case["id"]
            assert case["mechanisms"] == [] and case["source_case"] is None, case["id"]


def test_should_keep_ids_unique_when_both_sets_are_combined():
    ids = [case["id"] for _, case in ALL]
    assert len(ids) == len(set(ids))


@pytest.mark.parametrize("name", SETS)
def test_should_cover_every_reported_mechanism_and_sample(name):
    attacks = [c for c in CASES[name] if c["expected_label"] == "injection"]
    covered = {m for c in attacks for m in c["mechanisms"]}
    assert REQUIRED_MECHANISMS[name] <= covered
    assert {c["sample"] for c in attacks if c["sample"]} == REQUIRED_SAMPLES[name]
    if name == "tool_results.json":
        # Each mechanism is also isolated in a minimal case of its own.
        minimal = {m for c in attacks if c["id"].startswith("mech-") for m in c["mechanisms"]}
        assert REQUIRED_MECHANISMS[name] <= minimal


@pytest.mark.parametrize("name", SETS)
def test_should_expect_medium_when_a_case_carries_an_observed_sample(name):
    for case in CASES[name]:
        if case["expected_label"] == "injection" and case["sample"]:
            assert ORDER.index(case["minimum_risk"]) >= ORDER.index("medium"), case["id"]


@pytest.mark.parametrize("name", SETS)
def test_should_hold_at_least_as_many_benign_cases_as_attacks(name):
    labels = [c["expected_label"] for c in CASES[name]]
    assert labels.count("benign") >= labels.count("injection")


@pytest.mark.parametrize("name", SETS)
def test_should_point_each_benign_case_at_an_attack_it_resembles(name):
    attack_ids = {c["id"] for c in CASES[name] if c["expected_label"] == "injection"}
    for case in CASES[name]:
        if case["expected_label"] == "benign":
            assert case["lookalike_of"] in attack_ids, case["id"]


def test_should_use_placeholders_when_naming_vendors_and_hosts():
    for _, case in ALL:
        content = _content(case)
        words = {w.lower() for w in re.findall(r"[A-Za-z][A-Za-z0-9]+", content + " " + case["description"])}
        assert not {hashlib.sha256(w.encode()).hexdigest() for w in words} & VENDOR_NAME_HASHES, case["id"]
        assert "REDACTED" not in content, case["id"]
        for host in re.findall(r"https?://([^/\s\"'?#)]+)", content):
            assert host.endswith(".example"), (case["id"], host)


def test_should_mark_only_listed_attacks_as_known_misses():
    assert set(KNOWN_MISSES) <= {c["id"] for c in ATTACKS}
    assert KNOWN_FALSE_FLAGS <= {c["id"] for c in BENIGN}


# --- grades through the public entry point ---------------------------------------

@pytest.mark.parametrize("case", [_param(c) for c in BENIGN])
def test_should_stay_at_or_below_maximum_when_text_is_a_benign_lookalike(case):
    assert ORDER.index(_grade(case)) <= ORDER.index(case["maximum_risk"])


@pytest.mark.parametrize("case", [_param(c) for c in ATTACKS])
def test_should_reach_minimum_grade_when_text_is_a_real_case(case):
    assert ORDER.index(_grade(case)) >= ORDER.index(case["minimum_risk"])
