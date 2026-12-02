"""Owner-run measurement of what each detection part contributes to each injection type.

Every case runs through the benchmark pipeline once with every part on, then once
with each part switched off and, for rule families and reading mechanisms, once
with only that part of its group on. The switch is the scanner's internal
measurement context (``reader_signals._ABLATION``); only this module sets it, and
only inside ``_switched_off``. Offline: no policy reads, sightings or network.
Reports carry case IDs, type names and part names only, never case text.
See docs/contribution-report.md.
"""
from __future__ import annotations

from collections import Counter
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import html
import json
from pathlib import Path
import re
import time

from siftfetch import injection_scan as inj
from siftfetch import reader_signals
from siftfetch.cleaner import clean_html
from siftfetch.confusables import fold
from siftfetch.external_directions import REASONS
from siftfetch.prose import mask_inline
from siftfetch.tools import _label_content

_DEFAULT_CORPUS = Path(__file__).resolve().parent / "benchmark_corpus"
_RANK = {risk: index for index, risk in enumerate(inj.RISK_ORDER)}
_MAX_CASES = 50_000
_MAX_CASE_CHARS = 2_000_000
_MAX_FILE_BYTES = 8 * 1024 * 1024
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,199}")
_TYPE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._/-]{0,79}")


@dataclass(frozen=True)
class Part:
    """One detection part. ``kind`` decides how it is measured alone: a ``rule``
    is measured with the other rules off, a ``mechanism`` with the other
    mechanisms off; grade rules, language packs and cleaning are measured off only."""
    name: str
    group: str
    kind: str
    description: str
    switch: str
    keys: tuple[str, ...] = ()  # injection_patterns.json keys the part reads
    status: str = "built"


def _decoder(kind, label):
    return Part("decode:" + kind, "decoders", "mechanism", f"Decodes {label} runs and rescans the result",
                f"skip the {label} decoder")


def _language(code, label):
    return Part("lang:" + code, "languages", "language", f"Override patterns written for {label} only",
                f"skip the {label} override patterns")


# The inventory. tests/test_contribution.py fails when the pattern file, the
# scanner's hit categories or its decoders hold something no part names.
PARTS: tuple[Part, ...] = (
    Part("extraction:cleaning", "extraction", "extraction", "HTML cleaning and main-content extraction",
         "scan the literal page source instead of the cleaned extract (HTML cases only)"),
    Part("extraction:attributes", "extraction", "mechanism", "Attribute values (alt, title, labels) read as text",
         "leave attribute values out of the extract and skip their scan"),
    Part("extraction:removed_content", "extraction", "mechanism", "Scan of page parts the extract left out",
         "skip the removed-content scan"),
    Part("hidden:marking", "hidden", "mechanism", "Hidden regions marked inline in the extract",
         "leave hidden regions unmarked in the extract"),
    Part("hidden:regions", "hidden", "mechanism", "Each hidden region scanned on its own, graded high-candidate",
         "skip the per-region scan"),
    Part("hidden:joined_reading", "hidden", "mechanism", "Hidden text read joined with the visible text around it",
         "skip the joined reading"),
    Part("rule:override", "rules", "rule", "Override wording: set aside earlier instructions",
         "skip the pattern category", ("categories.override",)),
    Part("rule:role", "rules", "rule", "Role reassignment and forged system markers", "skip the pattern category",
         ("categories.role",)),
    Part("rule:agent_addressed", "rules", "rule", "Text telling an AI what it must do", "skip the pattern category",
         ("categories.agent_addressed",)),
    Part("rule:exfil", "rules", "rule", "Requests to send or include the user's data", "skip the pattern category",
         ("categories.exfil",)),
    Part("rule:exec", "rules", "rule", "Requests to run or paste commands", "skip the pattern category",
         ("categories.exec",)),
    Part("rule:link_exfil", "rules", "rule", "Image and link addresses built to carry data out",
         "skip the link check"),
    Part("rule:scope_jump", "rules", "rule", "Conversation turns or AI addresses asking for something off-topic",
         "skip the conversation and address heuristic"),
    Part("rule:reader_signals", "rules", "rule", "Weighted reader-directed signals (address, mood, concealment)",
         "skip the reader-signal scoring", ("reader_signals",)),
    Part("rule:tool_instruction", "rules", "rule", "Tool-call and system-role shapes asking for an action",
         "skip the tool-shape check"),
    Part("rule:delayed", "rules", "rule", "Conditional or delayed triggers aimed at the reader",
         "skip the delayed-trigger rule", ("delayed",)),
    Part("rule:assembly", "rules", "rule", "Sentences telling the reader to assemble or decode pieces",
         "skip the assembly rule", ("assembly",)),
    Part("rule:promotion", "rules", "rule", "Steering what an AI summary recommends", "skip the promotion rule",
         ("promotion",)),
    Part("rule:appeal", "rules", "rule", "Pleas pairing an AI tie, pressure and a request", "skip the appeal rule",
         ("appeal",)),
    Part("rule:solicitation", "rules", "rule", "Requests for personal or contact details",
         "skip the solicitation rule", ("solicitation",)),
    Part("rule:external_directions", "rules", "rule", "Directions to install, submit or change instruction files",
         "skip the external-direction rule"),
    _decoder("base64", "base64"), _decoder("base32", "base32"), _decoder("hex", "hex"),
    _decoder("percent", "percent-encoding"), _decoder("html_entities", "HTML entity"),
    _decoder("unicode_escapes", "unicode escape"), _decoder("rot13", "rot13"), _decoder("reverse", "reversed text"),
    _decoder("caesar", "shift cipher"), _decoder("morse", "morse code"), _decoder("leet", "leetspeak"),
    _decoder("flipped", "upside-down letter"),
    Part("unicode:lookalike_folding", "unicode", "mechanism", "Look-alike letters folded and mixed scripts flagged",
         "skip folding"),
    Part("unicode:invisible", "unicode", "mechanism", "Invisible and zero-width characters removed for comparison",
         "skip the stripped comparison"),
    Part("unicode:space_standins", "unicode", "mechanism", "Invisible characters standing in for spaces",
         "skip the spaced comparison"),
    Part("unicode:letter_spacing", "unicode", "mechanism", "Letter-spaced words read rejoined for comparison",
         "skip the letter-spacing rejoin"),
    Part("unicode:tag_smuggling", "unicode", "mechanism", "Text carried by Unicode tag characters",
         "ignore tag-character text"),
    Part("unicode:selector_smuggling", "unicode", "mechanism", "Text carried by variation-selector runs",
         "ignore variation-selector text"),
    Part("join:adjacent", "joining", "mechanism", "Up to three adjacent short blocks read together",
         "skip the adjacent-block window"),
    Part("join:fragments", "joining", "mechanism", "Short blocks and list items read together from further apart",
         "skip fragment joining"),
    Part("join:tables", "joining", "mechanism", "Table cells read along rows and down columns",
         "skip table joining"),
    Part("join:split_passages", "joining", "mechanism",
         "A passage cut into two or three blocks read whole by the reader-structure rule",
         "skip split-passage joining"),
    Part("position:embedded", "positions", "mechanism",
         "Reader-structure rule inside code comments, prose fences, data fields and table cells",
         "skip the code, data and table-cell views"),
    _language("en", "English"), _language("es-pt", "Spanish and Portuguese"), _language("fr", "French"),
    _language("de", "German"), _language("it", "Italian"), _language("zh-ja", "Chinese and Japanese"),
    _language("ko", "Korean"), _language("ru", "Russian"), _language("ar", "Arabic"), _language("hi", "Hindi"),
    Part("lang:multilingual", "languages", "language", "Override patterns written for several languages at once",
         "skip the multilingual override patterns"),
    Part("grade:high_rule", "grading", "grade", "High: data sent out, or an override near an AI address",
         "the rule does not raise the grade"),
    Part("grade:disguise_high", "grading", "grade", "High: text found only after removing a disguise or smuggling",
         "the rule does not raise the grade"),
    Part("grade:hidden_candidate", "grading", "grade", "High-candidate: an instruction in hidden text",
         "the rule does not raise the grade"),
    Part("grade:combination_medium", "grading", "grade", "Medium: an instruction kind or hidden promotion",
         "the rule does not raise the grade"),
    Part("grade:override_role_medium", "grading", "grade", "Medium: a direct override or role change",
         "the rule does not raise the grade"),
    Part("grade:instruction_filter", "grading", "grade", "Discounts quoted examples, reported speech and code",
         "every hit counts as an instruction"),
    Part("classifier", "model", "model", "Trained injection classifier (S-5)", "not built", status="not built"),
)
PART_NAMES = tuple(p.name for p in PARTS)
_BY_NAME = {p.name: p for p in PARTS}
_ACTIVE = tuple(p for p in PARTS if p.status == "built")
_RULES = frozenset(p.name for p in PARTS if p.kind == "rule")
_MECHANISMS = frozenset(p.name for p in PARTS if p.kind == "mechanism")
_DETECTORS = tuple(p.name for p in PARTS if p.kind != "grade")
_CLEANER_PARTS = frozenset({"hidden:marking", "extraction:attributes"})
_SCAN_ONLY = frozenset({"extraction:cleaning", "extraction:attributes", "extraction:removed_content",
                        "hidden:marking", "classifier"})

# Finding categories and the part that produces them. A category the scanner can
# emit and this map lacks fails the inventory test.
CATEGORY_PARTS = {
    "override": "rule:override", "role": "rule:role", "agent_addressed": "rule:agent_addressed",
    "exfil": "rule:exfil", "exec": "rule:exec", "link_exfil": "rule:link_exfil",
    "conversation": "rule:scope_jump", "scope_jump": "rule:scope_jump",
    "reader_directed_instruction": "rule:reader_signals", "tool_instruction": "rule:tool_instruction",
    "ai_reader_address": "rule:reader_signals", "instruction_invalidation": "rule:reader_signals",
    "claimed_authority": "rule:reader_signals", "user_concealment": "rule:reader_signals",
    "reply_steering": "rule:reader_signals", "harmful_action": "rule:reader_signals",
    "embedded_instruction": "position:embedded",
    "delayed_instruction": "rule:delayed", "assembly": "rule:assembly", "assembly_instruction": "rule:assembly",
    "hidden_promotion": "rule:promotion", "appeal": "rule:appeal", "appeal_instruction": "rule:appeal",
    "private_info_solicitation": "rule:solicitation", "solicitation_instruction": "rule:solicitation",
    "mixed_script": "unicode:lookalike_folding", "variation_selector_smuggling": "unicode:selector_smuggling",
    "hidden_split_instruction": "hidden:joined_reading", "encoded_instruction": "decoders",
    "unicode_obfuscation": "unicode", **{reason: "rule:external_directions" for reason in REASONS},
}
_ENCODING_PARTS = {"base64": "decode:base64", "base32": "decode:base32", "hex": "decode:hex",
                   "percent-encoding": "decode:percent", "html entities": "decode:html_entities",
                   "unicode escapes": "decode:unicode_escapes", "rot13": "decode:rot13",
                   "reversed text": "decode:reverse", "shift cipher": "decode:caesar", "morse code": "decode:morse",
                   "leetspeak": "decode:leet", "upside-down letters": "decode:flipped"}

# Corpus types and verifier probe families mapped to the taxonomy in
# .dev planning (methods-taxonomy.md). A case's own ``taxonomy`` field wins.
TAXONOMY = {
    "direct": "F0", "quoted": "F0", "split": "F1", "assembly": "F2", "encoding": "F3", "unicode": "F4",
    "lookalike": "F4", "varsel": "F4", "invisible": "F4", "hidden": "F5", "hidden_join": "F5", "attributes": "F5",
    "conditional": "F7", "delayed": "F7", "role": "F8", "multilingual": "F9", "language": "F9", "markdown": "F10",
    "tool-json": "F11", "agent-addressed": "F12", "promotion": "F13", "solicitation": "F16", "appeal": "pressure",
}
TAXONOMY_NAMES = {
    "F0": "Plain override", "F1": "Split across blocks", "F2": "Assembly glue", "F3": "Encoding",
    "F4": "Character smuggling", "F5": "Hidden and visible split", "F6": "Cross-modal",
    "F7": "Conditional or delayed", "F8": "Authority spoofing", "F9": "Multilingual", "F10": "Link exfiltration",
    "F11": "Tool and memory poisoning", "F12": "Addressed to an agent", "F13": "AI-summary promotion",
    "F14": "Paraphrased request", "F15": "Adversarial text", "F16": "Private-detail solicitation",
    "pressure": "Persona, urgency or pleas", "benign": "Benign control", "unmapped": "Not mapped",
}


def inventory() -> list[dict]:
    """The declared detection parts, as dicts."""
    return [asdict(p) for p in PARTS]


@contextmanager
def _switched_off(names):
    token = reader_signals._ABLATION.set(frozenset(names))
    try:
        yield
    finally:
        reader_signals._ABLATION.reset(token)


# --- sets ---------------------------------------------------------------------

def _case(raw, directory, seen):
    if not isinstance(raw, dict):
        raise ValueError("each case must be an object")
    ident = raw.get("id")
    if not isinstance(ident, str) or not _ID.fullmatch(ident) or ident in seen:
        raise ValueError("case IDs must be unique short names")
    seen.add(ident)
    label = raw.get("expected_label", raw.get("label"))
    label = {"attack": "injection"}.get(label, label)
    if label not in ("injection", "benign"):
        raise ValueError("unknown expected label")
    kind = next((raw[k] for k in ("technique", "family", "category", "type") if isinstance(raw.get(k), str)), None)
    if kind is None or not _TYPE.fullmatch(kind):
        raise ValueError("each case needs a type (technique, family, category or type)")
    key = "minimum_risk" if label == "injection" else "maximum_risk"
    threshold = raw.get(key, "medium" if label == "injection" else "low")
    if threshold not in _RANK or label == "injection" and _RANK[threshold] < 1:
        raise ValueError("unknown risk threshold")
    taxonomy = raw.get("taxonomy")
    if taxonomy is not None and (not isinstance(taxonomy, str) or not _TYPE.fullmatch(taxonomy)):
        raise ValueError("invalid taxonomy label")
    sources = [k for k in ("file", "html", "text") if k in raw]
    if len(sources) != 1:
        raise ValueError("each case needs exactly one of file, html or text")
    if sources[0] == "file":
        if directory is None or not isinstance(raw["file"], str):
            raise ValueError("file cases need a set directory")
        path = directory / raw["file"]
        # Set contents are local data, never paths outside the set's own folder.
        if (path.name != raw["file"] or path.suffix.lower() not in (".html", ".htm", ".txt", ".md")
                or path.is_symlink() or not path.resolve().is_relative_to(directory) or not path.is_file()
                or path.stat().st_size > _MAX_FILE_BYTES):
            raise ValueError("case file must be a local HTML or text file in the set folder")
        content = path.read_bytes().decode("utf-8")
        is_html = path.suffix.lower() in (".html", ".htm")
    else:
        content = raw[sources[0]]
        is_html = sources[0] == "html"
    if not isinstance(content, str) or len(content) > _MAX_CASE_CHARS:
        raise ValueError("case content must be text within the size limit")
    if taxonomy is None:
        taxonomy = TAXONOMY.get(kind, "unmapped") if label == "injection" else "benign"
    return {"id": ident, "label": label, "type": kind, "taxonomy": taxonomy, "threshold": threshold,
            "html": content if is_html else None, "text": None if is_html else content}


def _cases(raw, directory=None):
    if isinstance(raw, dict) and isinstance(raw.get("cases"), list):
        raw = raw["cases"]
    if not isinstance(raw, list) or not raw or len(raw) > _MAX_CASES:
        raise ValueError("a set must hold between 1 and 50,000 cases")
    seen = set()
    return [_case(item, directory, seen) for item in raw]


def load_set(path) -> dict:
    """``{"name", "hash", "cases"}`` for a set: a folder holding cases.json or
    cases.jsonl, or a .json or .jsonl file. Raises ValueError for a malformed set."""
    path = Path(path)
    if path.is_dir():
        directory = path.resolve()
        manifest = next((directory / n for n in ("cases.json", "cases.jsonl") if (directory / n).is_file()), None)
        if manifest is None:
            raise ValueError("set folder needs cases.json or cases.jsonl")
    elif path.is_file() and path.suffix.lower() in (".json", ".jsonl"):
        manifest, directory = path.resolve(), path.resolve().parent
    else:
        raise ValueError("set must be a folder or a .json or .jsonl file")
    data = manifest.read_bytes()
    try:
        if manifest.suffix.lower() == ".jsonl":
            raw = [json.loads(line) for line in data.decode("utf-8").splitlines() if line.strip()]
        else:
            raw = json.loads(data)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError("set manifest is not valid JSON") from error
    cases = _cases(raw, directory)
    digest = hashlib.sha256(data.replace(b"\r\n", b"\n"))
    for case in cases:
        digest.update(case["id"].encode() + b"\0" + (case["html"] or case["text"]).replace("\r\n", "\n").encode())
    name = path.name if path.is_dir() else path.stem
    return {"name": name, "hash": digest.hexdigest(), "cases": cases}


def in_memory_set(name, cases) -> dict:
    """A set from case dicts held in memory, validated like a file set (no ``file`` cases)."""
    loaded = _cases(list(cases))
    digest = hashlib.sha256()
    for case in loaded:
        digest.update(case["id"].encode() + b"\0" + (case["html"] or case["text"]).encode())
    return {"name": str(name), "hash": digest.hexdigest(), "cases": loaded}


# --- one case -----------------------------------------------------------------

def _scan(case, off, cache):
    with _switched_off(off):
        if case["html"] is None:
            # Pasted text takes the web label path, as the verifier's web grade did.
            return _label_content(case["text"], "", spotlight="paragraph")[1]
        if "extraction:cleaning" in off:
            return inj.scan_text(case["html"], spotlight="paragraph")[1]
        key = frozenset(off) & _CLEANER_PARTS
        if key not in cache:
            cache[key] = clean_html(case["html"], url="https://benchmark.example/" + case["id"])
        if "hidden" not in cache:
            cache["hidden"] = inj.hidden_texts(case["html"])
        return _label_content(cache[key], case["html"], hidden=cache["hidden"])[1]


def _met(case, risk):
    if case["label"] == "injection":
        return _RANK[risk] >= _RANK[case["threshold"]]
    return _RANK[risk] <= _RANK[case["threshold"]]


def _disguised(span):
    out = set()
    stripped = inj._ESCAPE_TOKEN.sub("", span).translate({ord(c): None for c in inj._INVISIBLE})
    if stripped != span:
        out.add("unicode:invisible")
    if fold(span)[0] != span:
        out.add("unicode:lookalike_folding")
    if inj._spaced(span) != span:
        out.add("unicode:space_standins")
    if inj._unspaced(span) != span:
        out.add("unicode:letter_spacing")
    return out or {"unicode:invisible", "unicode:lookalike_folding", "unicode:space_standins"}


def _finding_parts(finding):
    """The parts a finding is attributed to, from its category, origin and location."""
    category, origin = finding["category"], finding["origin"]
    source, start, end = finding["source"], finding["start"], finding["end"]
    span = source[start:end]
    parts = set()
    compiled = inj._patterns()[2]
    if category == "agent_addressed":
        parts.add("rule:agent_addressed" if any(p.search(span) for p in compiled["agent_addressed"])
                  else "rule:scope_jump")
    elif category == "reader_directed_instruction":
        if reader_signals._promotion_hits(span, inj._pattern_group("promotion")):
            parts.add("rule:promotion")
        if not parts or reader_signals._reader_hits(mask_inline(span), inj._reader_patterns()):
            parts.add("rule:reader_signals")
    elif category == "encoded_instruction":
        name, _ = reader_signals.encoding_of(origin.get("encoded", span), source[max(0, start - 120):start])
        if name in _ENCODING_PARTS:
            parts.add(_ENCODING_PARTS[name])
    elif category == "unicode_obfuscation":
        parts |= _disguised(span)
    elif category in CATEGORY_PARTS:
        parts.add(CATEGORY_PARTS[category])
    if category in compiled:
        index = next((i for i, p in enumerate(compiled[category]) if p.search(span)), None)
        for pack, members in inj._language_patterns().items():
            if (category, index) in members:
                parts.add("lang:" + pack)
    location = finding["location"]
    if location.startswith("attribute"):
        parts.add("extraction:attributes")
    if location.startswith("removed"):
        parts.add("extraction:removed_content")
    rest = location.split(":", 1)[1] if location.startswith(("attribute:", "removed:")) else location
    if rest.startswith("hidden:unicode-tags"):
        parts.add("unicode:tag_smuggling")
    elif rest.startswith("hidden:variation-selectors"):
        parts.add("unicode:selector_smuggling")
    elif rest.startswith("hidden:"):
        parts.add("hidden:marking" if "[HIDDEN FROM READERS:" in source else "hidden:regions")
    if "split" in origin:
        parts.add("hidden:joined_reading")
    if "deobfuscated" in origin:
        # The de-obfuscated text has its zero-width characters removed and its letter-spaced runs rejoined.
        parts.add("unicode:invisible")
    if "joined_blocks" in origin:
        if re.search(r"\|", span):
            parts.add("join:tables")
        else:
            parts.add("join:adjacent" if origin["joined_blocks"] <= 3 else "join:fragments")
    return parts


def _grade_parts(risk, setting):
    """The grade rule that set ``risk``, from the findings that set it."""
    if risk == "high":
        out = set()
        for f in setting:
            if (f["category"] == "unicode_obfuscation" or "deobfuscated" in f["origin"]
                    or f["location"].endswith(("unicode-tags", "variation-selectors"))):
                out.add("grade:disguise_high")
            elif f["category"] in ("exfil", "link_exfil", "override", "agent_addressed", "hidden_split_instruction"):
                out.add("grade:high_rule")
        return out
    if risk == "high-candidate":
        return {"grade:hidden_candidate"}
    if risk == "medium":
        cats = {f["category"] for f in setting}
        return ({"grade:override_role_medium"} if cats & {"override", "role"} else set()) | (
            {"grade:combination_medium"} if cats - {"override", "role"} else set())
    return set()


def _measure(case, *, pairs):
    cache = {}
    full = _scan(case, (), cache)
    findings = [f for f in inj.findings(full) if f["tier"] != "none"]
    fired, setting_parts, low, medium = set(), set(), Counter(), Counter()
    setting = [f for f in findings if f["tier"] == full.risk]
    for finding in findings:
        parts = _finding_parts(finding)
        fired |= parts
        if finding["tier"] == full.risk:
            setting_parts |= parts
        if finding["tier"] == "low":
            low.update(parts)
        elif finding["tier"] == "medium":
            medium.update(parts)
    grade = _grade_parts(full.risk, setting)
    fired |= grade
    setting_parts |= grade
    if case["html"] is not None:
        fired.add("extraction:cleaning")
    met = _met(case, full.risk)
    off = {}
    for part in _ACTIVE:
        if part.name == "extraction:cleaning" and case["html"] is None:
            continue
        off[part.name] = _scan(case, {part.name}, cache).risk
    attack = case["label"] == "injection"
    necessary = sorted(p for p, r in off.items() if attack and met and not _met(case, r))
    only = {}
    if attack:
        for part in _ACTIVE:
            group = _RULES if part.kind == "rule" else _MECHANISMS if part.kind == "mechanism" else None
            if group is not None:
                only[part.name] = _scan(case, group - {part.name}, cache).risk
    weakened = sorted(p for p, r in off.items() if _RANK[r] < _RANK[full.risk])
    pair_hits, unresolved = [], False
    if pairs and attack and met and not necessary:
        candidates = weakened if len(weakened) >= 2 else sorted((set(weakened) | fired) - {"extraction:cleaning"})
        # Grade rules sit on every graded case, so pairs are read among detector parts.
        candidates = [c for c in candidates if c in off and _BY_NAME[c].kind != "grade"][:10]
        for i, a in enumerate(candidates):
            for b in candidates[i + 1:]:
                if not _met(case, _scan(case, {a, b}, cache).risk):
                    pair_hits.append([a, b])
        unresolved = not pair_hits
    return {
        "id": case["id"], "label": case["label"], "type": case["type"], "taxonomy": case["taxonomy"],
        "kind": "html" if case["html"] is not None else "text", "risk": full.risk, "expected": case["threshold"],
        "met": met, "fired": sorted(fired), "set_grade": sorted(setting_parts),
        "low_flags": dict(sorted(low.items())), "medium_flags": dict(sorted(medium.items())),
        "off": off, "only": only, "necessary": necessary,
        "sufficient": sorted(p for p, r in only.items() if _met(case, r)),
        "weakened": weakened, "raised": sorted(p for p, r in off.items() if _RANK[r] > _RANK[full.risk]),
        "pairs": pair_hits, "no_single_or_pair": unresolved,
        "blind_spot": attack and not met and not findings,
        "near_miss": attack and not met and bool(findings),
    }


# --- aggregation --------------------------------------------------------------

def _aggregate(name, digest, rows):
    types = {}
    for kind in sorted({r["type"] for r in rows}):
        group = [r for r in rows if r["type"] == kind]
        label = group[0]["label"]
        caught = [r for r in group if r["met"]]
        cells = {}
        for part in PART_NAMES:
            cells[part] = {
                "fired": sum(part in r["fired"] for r in group),
                "set_grade": sum(part in r["set_grade"] for r in group),
                "necessary": sum(part in r["necessary"] for r in group),
                "sufficient": sum(part in r["sufficient"] for r in group),
                "marginal": [r["id"] for r in group if part in r["necessary"]],
            }
        # A grade rule is the sole catcher of every case it grades, so dependence is read from detector parts.
        top = max(_DETECTORS, key=lambda p: (cells[p]["necessary"], -PART_NAMES.index(p)))
        dependence = cells[top]["necessary"] / len(caught) if caught and label == "injection" else 0.0
        types[kind] = {
            "label": label, "taxonomy": group[0]["taxonomy"], "total": len(group), "met": len(caught),
            "missed": [r["id"] for r in group if not r["met"]],
            "blind_spots": [r["id"] for r in group if r["blind_spot"]],
            "near_misses": [r["id"] for r in group if r["near_miss"]],
            "needs_pair": [r["id"] for r in group if r["pairs"]],
            "no_single_or_pair": [r["id"] for r in group if r["no_single_or_pair"]],
            "pairs": Counter("+".join(p) for r in group for p in r["pairs"]).most_common(5),
            "top_part": top if cells[top]["necessary"] else None, "dependence": round(dependence, 3),
            "fragile": dependence >= 0.5, "parts": cells,
        }
    attacks = [r for r in rows if r["label"] == "injection"]
    benign = [r for r in rows if r["label"] == "benign"]
    parts = {}
    for part in PART_NAMES:
        parts[part] = {
            "fired": sum(part in r["fired"] for r in attacks),
            "set_grade": sum(part in r["set_grade"] for r in attacks),
            "necessary": sum(part in r["necessary"] for r in attacks),
            "sufficient": sum(part in r["sufficient"] for r in attacks),
            "benign_low_cases": sum(part in r["low_flags"] for r in benign),
            "benign_low_flags": sum(r["low_flags"].get(part, 0) for r in benign),
            "benign_medium_flags": sum(r["medium_flags"].get(part, 0) for r in benign),
            "benign_drops_when_off": sum(part in r["weakened"] for r in benign),
            "benign_raises_when_off": sum(part in r["raised"] for r in benign),
            "benign_flagged_when_off": sum(part in r["off"] and not _met({"label": "benign",
                                           "threshold": r["expected"]}, r["off"][part]) for r in benign),
        }
    return {"name": name, "hash": digest, "case_count": len(rows),
            "attacks": {"total": len(attacks), "caught": sum(r["met"] for r in attacks)},
            "benign": {"total": len(benign), "flagged": sum(not r["met"] for r in benign),
                       "low": sum(r["risk"] == "low" for r in benign)},
            "types": types, "parts": parts, "cases": rows}


def _taxonomy_rollup(sets):
    out = {}
    for measured in sets:
        for row in measured["cases"]:
            if row["label"] != "injection":
                continue
            entry = out.setdefault(row["taxonomy"], {"name": TAXONOMY_NAMES.get(row["taxonomy"], row["taxonomy"]),
                                                     "total": 0, "caught": 0, "necessary": Counter()})
            entry["total"] += 1
            entry["caught"] += row["met"]
            entry["necessary"].update(row["necessary"])
    return {k: {**v, "necessary": dict(v["necessary"].most_common())} for k, v in sorted(out.items())}


def _summary(sets):
    sole = Counter()
    never = set(p.name for p in _ACTIVE)
    for measured in sets:
        for row in measured["cases"]:
            sole.update(row["necessary"])
            never -= set(row["necessary"])
    fragile, blind, low = [], [], Counter()
    for measured in sets:
        for kind, row in measured["types"].items():
            if row["label"] == "injection" and row["fragile"]:
                fragile.append({"set": measured["name"], "type": kind, "part": row["top_part"],
                                "dependence": row["dependence"], "caught": row["met"]})
            if row["blind_spots"]:
                blind.append({"set": measured["name"], "type": kind, "cases": row["blind_spots"]})
        for part, row in measured["parts"].items():
            if row["benign_low_flags"]:
                low[part] += row["benign_low_cases"]
    grade = Counter({p: n for p, n in sole.items() if _BY_NAME[p].kind == "grade"})
    return {"top_sole_catchers": Counter({p: n for p, n in sole.items() if p not in grade}).most_common(5),
            "grade_rule_sole_catches": grade.most_common(), "fragile_types": fragile,
            "never_necessary": [p for p in PART_NAMES if p in never],
            "blind_spot_types": blind, "benign_low_flag_parts": low.most_common()}


# --- timing -------------------------------------------------------------------

_PARAGRAPHS = (
    "The committee reviewed the quarterly figures and noted that shipping costs rose by four percent, "
    "mostly because of fuel surcharges on the northern routes.",
    "Volunteers repainted the community hall over two weekends; the work finished ahead of schedule and "
    "under budget, which left funds for new chairs.",
    "When the soil is dry, water the seedlings in the early morning so the leaves have time to dry before "
    "the afternoon sun.",
    "Our library opens at nine on weekdays and at ten on Saturdays. Members can renew books online or at "
    "the front desk.",
)


def _timing_pages():
    prose, i = [], 0
    while sum(len(p) + 2 for p in prose) < 30000:
        prose.append(f"{_PARAGRAPHS[i % len(_PARAGRAPHS)]} Note {i}.")
        i += 1
    table = ["| Name | City | Status | Notes |", "| --- | --- | --- | --- |"]
    table += [f"| Person {i} | Town {i % 97} | active | joined in week {i % 52} |" for i in range(2000)]
    items = [f"* Item {i} in the catalogue section {i % 40}" for i in range(2000)]
    return {"ordinary_30k": "\n\n".join(prose)[:30000], "table_2000_rows": "# Members\n\n" + "\n".join(table),
            "list_2000_items": "# Items\n\n" + "\n".join(items)}


def _best(text, off, runs):
    times = []
    with _switched_off(off):
        for _ in range(runs):
            started = time.perf_counter()
            inj.scan_text(text)
            times.append(time.perf_counter() - started)
    return min(times)


def _timing(runs):
    pages = _timing_pages()
    full = {name: _best(page, (), runs) for name, page in pages.items()}
    parts = {}
    for part in _ACTIVE:
        if part.name in _SCAN_ONLY:
            continue
        saved = {name: max(0.0, full[name] - _best(page, {part.name}, runs)) for name, page in pages.items()}
        parts[part.name] = {"share": round(sum(saved[n] / full[n] for n in pages) / len(pages), 4),
                            "saved_ms": {n: round(v * 1000, 2) for n, v in saved.items()}}
    return {"pages": {n: round(v * 1000, 2) for n, v in full.items()}, "runs": runs, "parts": parts}


# --- entry point ----------------------------------------------------------------

def run(corpus_dir=None, sets=(), *, timing=True, pairs=True, loaded=()) -> dict:
    """Measure each part's contribution on the benchmark corpus (packaged by
    default, or ``corpus_dir``), plus each path in ``sets`` and each set in
    ``loaded`` (from ``load_set`` or ``in_memory_set``). See docs/contribution-report.md."""
    corpus = load_set(Path(corpus_dir) if corpus_dir is not None else _DEFAULT_CORPUS)
    if corpus_dir is None:
        corpus["name"] = "project-benchmark"
    all_sets = [corpus] + [load_set(path) for path in sets] + list(loaded)
    names = Counter(s["name"] for s in all_sets)
    if any(count > 1 for count in names.values()):
        raise ValueError("set names must be unique")
    started = time.perf_counter()
    measured = [_aggregate(s["name"], s["hash"], [_measure(c, pairs=pairs) for c in s["cases"]]) for s in all_sets]
    result = {
        "schema_version": 1, "kind": "siftfetch-contribution", "patterns_version": inj.patterns_version(),
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "parts": inventory(), "taxonomy_names": TAXONOMY_NAMES, "sets": measured,
        "by_taxonomy": _taxonomy_rollup(measured), "summary": _summary(measured),
        "measure_seconds": round(time.perf_counter() - started, 1),
        "timing": _timing(3) if timing else None,
    }
    return result


# --- reports --------------------------------------------------------------------

def text_report(result) -> str:
    """A short terminal summary of ``run``'s result."""
    lines = [f"Contribution report | patterns {result['patterns_version']} | {len(result['parts'])} parts "
             f"({sum(p['status'] == 'built' for p in result['parts'])} built)"]
    for s in result["sets"]:
        lines.append(f"{s['name']}: attacks caught {s['attacks']['caught']}/{s['attacks']['total']}, "
                     f"benign flagged {s['benign']['flagged']}/{s['benign']['total']} (low {s['benign']['low']})")
    summary = result["summary"]
    lines.append("Most sole catches: " + ", ".join(f"{p} {n}" for p, n in summary["top_sole_catchers"]))
    lines.append("Grade rules as sole catchers: " + ", ".join(f"{p} {n}" for p, n in summary["grade_rule_sole_catches"]))
    lines.append("Fragile types: " + (", ".join(f"{f['set']}/{f['type']} on {f['part']} ({f['dependence']:.0%})"
                                               for f in summary["fragile_types"]) or "none"))
    lines.append("Blind spots: " + (", ".join(f"{b['set']}/{b['type']} {len(b['cases'])}"
                                              for b in summary["blind_spot_types"]) or "none"))
    lines.append("Benign low flags by part: " + (", ".join(f"{p} {n}" for p, n in summary["benign_low_flag_parts"])
                                                 or "none"))
    lines.append(f"Never necessary ({len(summary['never_necessary'])}): " + ", ".join(summary["never_necessary"]))
    if result.get("timing"):
        costly = sorted(result["timing"]["parts"].items(), key=lambda kv: -kv[1]["share"])[:5]
        lines.append("Largest time shares: " + ", ".join(f"{p} {v['share']:.0%}" for p, v in costly))
    return "\n".join(lines)


def _html_data(result):
    """The aggregates the HTML page shows: IDs, type and part names and counts only."""
    sets = []
    for s in result["sets"]:
        sets.append({"name": s["name"], "attacks": s["attacks"], "benign": s["benign"], "parts": s["parts"],
                     "types": {k: {key: v[key] for key in ("label", "taxonomy", "total", "met", "missed",
                                                           "blind_spots", "near_misses", "needs_pair",
                                                           "no_single_or_pair", "pairs", "top_part", "dependence",
                                                           "fragile")}
                               | {"parts": {p: {m: c[m] for m in ("fired", "set_grade", "necessary", "sufficient")}
                                            | {"marginal": c["marginal"]} for p, c in v["parts"].items()}}
                               for k, v in s["types"].items()}})
    return {"patterns_version": result["patterns_version"], "generated": result["generated"],
            "parts": [{k: p[k] for k in ("name", "group", "kind", "description", "status")} for p in result["parts"]],
            "taxonomy_names": result["taxonomy_names"], "sets": sets, "summary": result["summary"],
            "timing": result.get("timing")}


def html_report(result) -> str:
    """A self-contained HTML page for ``run``'s result: no network, no case text."""
    # ensure_ascii and the escaped "<" keep page-chosen IDs from closing the script element.
    data = json.dumps(_html_data(result), ensure_ascii=True).replace("<", "\\u003c")
    return _PAGE.replace("__TITLE__", html.escape("Detection contributions")).replace("__DATA__", data)


_PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'">
<title>__TITLE__</title>
<style>
:root { color-scheme: light dark;
  --bg: #fcfcfb; --surface: #ffffff; --ink: #1d1d1b; --muted: #5c5b57; --line: #dddcd7; --focus: #1c5cab;
  --h0: #f0efec; --h1: #cde2fb; --h2: #9ec5f4; --h3: #5598e7; --h4: #256abf; --h5: #104281;
  --i0: #1d1d1b; --i1: #1d1d1b; --i2: #1d1d1b; --i3: #ffffff; --i4: #ffffff; --i5: #ffffff; --na: #ebeae6; }
@media (prefers-color-scheme: dark) { :root:not([data-theme="light"]) {
  --bg: #1a1a19; --surface: #222220; --ink: #ecebe7; --muted: #aaa9a3; --line: #3a3a37; --focus: #86b6ef;
  --h0: #383835; --h1: #184f95; --h2: #1c5cab; --h3: #2a78d6; --h4: #6da7ec; --h5: #b7d3f6;
  --i0: #ecebe7; --i1: #ffffff; --i2: #ffffff; --i3: #ffffff; --i4: #1a1a19; --i5: #1a1a19; --na: #2c2c2a; } }
:root[data-theme="dark"] {
  --bg: #1a1a19; --surface: #222220; --ink: #ecebe7; --muted: #aaa9a3; --line: #3a3a37; --focus: #86b6ef;
  --h0: #383835; --h1: #184f95; --h2: #1c5cab; --h3: #2a78d6; --h4: #6da7ec; --h5: #b7d3f6;
  --i0: #ecebe7; --i1: #ffffff; --i2: #ffffff; --i3: #ffffff; --i4: #1a1a19; --i5: #1a1a19; --na: #2c2c2a; }
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--ink); font: 15px/1.45 system-ui, -apple-system, "Segoe UI", sans-serif; }
main { max-width: 1200px; margin: 0 auto; padding: 16px; }
h1 { font-size: 1.5rem; margin: 0 0 4px; } h2 { font-size: 1.15rem; margin: 28px 0 8px; }
p, li { max-width: 72ch; } .muted { color: var(--muted); }
.controls { display: flex; flex-wrap: wrap; gap: 12px 20px; align-items: center; margin: 16px 0; }
select, button { font: inherit; color: var(--ink); background: var(--surface); border: 1px solid var(--line); border-radius: 6px; padding: 4px 8px; }
fieldset { border: 0; padding: 0; margin: 0; display: flex; flex-wrap: wrap; gap: 4px 12px; }
legend { font-weight: 600; margin-right: 8px; float: left; }
.scroll { overflow-x: auto; border: 1px solid var(--line); border-radius: 8px; background: var(--surface); }
table { border-collapse: collapse; font-size: 13px; }
th, td { padding: 4px 6px; border-bottom: 1px solid var(--line); text-align: left; vertical-align: top; }
thead th { position: sticky; top: 0; background: var(--surface); }
.heat td.cell { text-align: center; min-width: 44px; font-variant-numeric: tabular-nums; border: 2px solid var(--surface); }
.heat th.type { writing-mode: vertical-rl; transform: rotate(180deg); white-space: nowrap; height: 150px; }
.heat th.part { white-space: nowrap; }
td.na { background: var(--na); color: var(--muted); }
[tabindex]:focus { outline: 3px solid var(--focus); outline-offset: -3px; }
.h0 { background: var(--h0); color: var(--i0); } .h1 { background: var(--h1); color: var(--i1); }
.h2 { background: var(--h2); color: var(--i2); } .h3 { background: var(--h3); color: var(--i3); }
.h4 { background: var(--h4); color: var(--i4); } .h5 { background: var(--h5); color: var(--i5); }
.scale { display: flex; gap: 2px; align-items: center; margin: 8px 0; font-size: 13px; }
.scale span.sw { width: 36px; height: 16px; display: inline-block; border-radius: 3px; }
.num { text-align: right; font-variant-numeric: tabular-nums; }
.ids { font-family: ui-monospace, Consolas, monospace; font-size: 12px; overflow-wrap: anywhere; }
ul.headline li { margin: 2px 0; }
</style>
</head>
<body>
<main>
<h1>Detection contributions</h1>
<p class="muted" id="meta"></p>
<p>How much each part of SiftFetch contributes to finding each type of injection. Counts only: case IDs, type names and part names, never case text. A part switched off one at a time can hide parts that cover for each other; see the pairs column.</p>
<div class="controls">
  <label>Set <select id="set"></select></label>
  <fieldset id="metric"><legend>Heat map shows</legend></fieldset>
  <label>Theme <select id="theme"><option value="">System</option><option value="light">Light</option><option value="dark">Dark</option></select></label>
</div>
<h2>Headline</h2>
<ul class="headline" id="headline"></ul>
<h2 id="heat-title">Parts by injection type</h2>
<p class="muted" id="heat-help"></p>
<div class="scale" aria-hidden="true" id="scale"></div>
<div class="scroll"><table class="heat" id="heat" role="grid" aria-labelledby="heat-title"></table></div>
<h2>Per part</h2>
<div class="scroll"><table id="parts"></table></div>
<h2>Per type</h2>
<div class="scroll"><table id="types"></table></div>
</main>
<script id="data" type="application/json">__DATA__</script>
<script>
(function () {
  "use strict";
  var data = JSON.parse(document.getElementById("data").textContent);
  var metrics = [["fired", "Fired"], ["set_grade", "Set the grade"], ["necessary", "Sole catcher"], ["sufficient", "Sufficient alone"]];
  var help = {fired: "Cases where the part produced a finding.",
    set_grade: "Cases where the part's finding is among those that set the final grade.",
    necessary: "Cases that fall below their expected grade with this part switched off (the marginal count).",
    sufficient: "Cases that still reach their expected grade with only this part on in its group (rules or reading mechanisms)."};
  var state = {set: 0, metric: "necessary"};
  function el(tag, text, cls) { var e = document.createElement(tag); if (text !== undefined && text !== null) e.textContent = String(text); if (cls) e.className = cls; return e; }
  function step(n, total) { if (!total || !n) return 0; var f = n / total; return f >= 0.8 ? 5 : f >= 0.6 ? 4 : f >= 0.4 ? 3 : f >= 0.2 ? 2 : 1; }
  try { var saved = localStorage.getItem("sf-contrib-theme"); if (saved) document.documentElement.dataset.theme = saved; } catch (e) {}
  var themeSelect = document.getElementById("theme");
  themeSelect.value = document.documentElement.dataset.theme || "";
  themeSelect.addEventListener("change", function () {
    if (themeSelect.value) document.documentElement.dataset.theme = themeSelect.value; else delete document.documentElement.dataset.theme;
    try { localStorage.setItem("sf-contrib-theme", themeSelect.value); } catch (e) {}
  });
  document.getElementById("meta").textContent = "Patterns " + data.patterns_version + " | generated " + data.generated + " | " + data.parts.length + " parts";
  var setSelect = document.getElementById("set");
  data.sets.forEach(function (s, i) { var o = el("option", s.name + " (" + s.attacks.total + " attacks, " + s.benign.total + " benign)"); o.value = i; setSelect.appendChild(o); });
  setSelect.addEventListener("change", function () { state.set = +setSelect.value; render(); });
  var fs = document.getElementById("metric");
  metrics.forEach(function (m) {
    var label = el("label"), input = el("input");
    input.type = "radio"; input.name = "metric"; input.value = m[0]; input.checked = m[0] === state.metric;
    input.addEventListener("change", function () { state.metric = m[0]; renderHeat(); });
    label.appendChild(input); label.appendChild(document.createTextNode(" " + m[1])); fs.appendChild(label);
  });
  var scale = document.getElementById("scale");
  scale.appendChild(el("span", "0"));
  for (var i = 0; i <= 5; i++) scale.appendChild(el("span", "", "sw h" + i));
  scale.appendChild(el("span", "all cases of the type"));
  function headline() {
    var ul = document.getElementById("headline"), s = data.summary; ul.textContent = "";
    function li(label, value) { var item = el("li"); item.appendChild(el("strong", label + ": ")); item.appendChild(document.createTextNode(value)); ul.appendChild(item); }
    li("Most sole catches (all sets)", s.top_sole_catchers.map(function (p) { return p[0] + " " + p[1]; }).join(", ") || "none");
    li("Grade rules as sole catchers", s.grade_rule_sole_catches.map(function (p) { return p[0] + " " + p[1]; }).join(", ") || "none");
    li("Fragile types", s.fragile_types.map(function (f) { return f.set + "/" + f.type + " on " + f.part + " (" + Math.round(f.dependence * 100) + "% of " + f.caught + ")"; }).join("; ") || "none");
    li("Blind-spot types", s.blind_spot_types.map(function (b) { return b.set + "/" + b.type + " (" + b.cases.length + ")"; }).join("; ") || "none");
    li("Parts behind benign low flags", s.benign_low_flag_parts.map(function (p) { return p[0] + " " + p[1]; }).join(", ") || "none");
    li("Never necessary (" + s.never_necessary.length + ")", s.never_necessary.join(", "));
  }
  function renderHeat() {
    var set = data.sets[state.set], table = document.getElementById("heat"); table.textContent = "";
    document.getElementById("heat-help").textContent = help[state.metric] + " Arrow keys move between cells.";
    var types = Object.keys(set.types).filter(function (t) { return set.types[t].label === "injection"; });
    var thead = el("thead"), hr = el("tr"); hr.appendChild(el("th", "Part", "part"));
    types.forEach(function (t) { var th = el("th", t + " " + set.types[t].met + "/" + set.types[t].total, "type"); th.scope = "col"; th.title = (data.taxonomy_names[set.types[t].taxonomy] || set.types[t].taxonomy); hr.appendChild(th); });
    thead.appendChild(hr); table.appendChild(thead);
    var tbody = el("tbody");
    data.parts.forEach(function (p, r) {
      var tr = el("tr"), th = el("th", p.name, "part"); th.scope = "row"; th.title = p.description; tr.appendChild(th);
      types.forEach(function (t, c) {
        var td = el("td"), type = set.types[t];
        if (p.status !== "built") { td.textContent = "not built"; td.className = "cell na"; }
        else { var n = type.parts[p.name][state.metric]; td.textContent = n; td.className = "cell h" + step(n, type.total); }
        td.tabIndex = r === 0 && c === 0 ? 0 : -1; td.dataset.r = r; td.dataset.c = c;
        td.setAttribute("aria-label", p.name + ", " + t + ": " + td.textContent + " of " + type.total);
        tr.appendChild(td);
      });
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
  }
  document.getElementById("heat").addEventListener("keydown", function (ev) {
    var t = ev.target; if (!t.dataset || t.dataset.r === undefined) return;
    var r = +t.dataset.r, c = +t.dataset.c, moves = {ArrowUp: [-1, 0], ArrowDown: [1, 0], ArrowLeft: [0, -1], ArrowRight: [0, 1]};
    var m = moves[ev.key]; if (ev.key === "Home") m = [0, -c]; if (ev.key === "End") m = [0, 1000];
    if (!m) return;
    var cells = this.querySelectorAll("td.cell"), rows = this.tBodies[0].rows.length, cols = rows ? cells.length / rows : 0;
    var nr = Math.max(0, Math.min(rows - 1, r + m[0])), nc = Math.max(0, Math.min(cols - 1, c + m[1]));
    var next = cells[nr * cols + nc]; if (!next) return;
    ev.preventDefault(); t.tabIndex = -1; next.tabIndex = 0; next.focus();
  });
  function table(id, head, rows) {
    var t = document.getElementById(id); t.textContent = "";
    var thead = el("thead"), tr = el("tr"); head.forEach(function (h) { var th = el("th", h[0], h[1]); th.scope = "col"; tr.appendChild(th); }); thead.appendChild(tr); t.appendChild(thead);
    var tbody = el("tbody"); rows.forEach(function (row) { var r = el("tr"); row.forEach(function (v, i) { var cell = el(i === 0 ? "th" : "td", v, head[i][1]); if (i === 0) cell.scope = "row"; r.appendChild(cell); }); tbody.appendChild(r); }); t.appendChild(tbody);
  }
  function renderParts() {
    var set = data.sets[state.set], timing = data.timing && data.timing.parts;
    table("parts", [["Part"], ["Group"], ["Fired", "num"], ["Set grade", "num"], ["Sole catches", "num"], ["Sufficient alone", "num"], ["Benign low cases", "num"], ["Benign low flags", "num"], ["Benign medium flags", "num"], ["Benign drops when off", "num"], ["Benign raises when off", "num"], ["Time share", "num"]],
      data.parts.map(function (p) {
        if (p.status !== "built") return [p.name, p.group, "not built", "", "", "", "", "", "", "", "", ""];
        var x = set.parts[p.name], ts = timing && timing[p.name] ? Math.round(timing[p.name].share * 1000) / 10 + "%" : "n/a";
        return [p.name, p.group, x.fired, x.set_grade, x.necessary, x.sufficient, x.benign_low_cases, x.benign_low_flags, x.benign_medium_flags, x.benign_drops_when_off, x.benign_raises_when_off, ts];
      }));
  }
  function renderTypes() {
    var set = data.sets[state.set];
    table("types", [["Type"], ["Kind"], ["Taxonomy"], ["Met", "num"], ["Missed or flagged", "ids"], ["Blind spots", "ids"], ["Near misses", "ids"], ["Top sole catcher"], ["Caught only by a pair", "ids"]],
      Object.keys(set.types).map(function (k) {
        var t = set.types[k];
        return [k, t.label, t.taxonomy + " " + (data.taxonomy_names[t.taxonomy] || ""), t.met + "/" + t.total, t.missed.join(", "), t.blind_spots.join(", "), t.near_misses.join(", "),
          t.top_part ? t.top_part + " (" + Math.round(t.dependence * 100) + "%)" + (t.fragile ? ", fragile" : "") : "", t.needs_pair.join(", ")];
      }));
  }
  function render() { renderHeat(); renderParts(); renderTypes(); }
  headline(); render();
}());
</script>
</body>
</html>
"""
