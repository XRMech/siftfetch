"""Named signal features per candidate passage, for offline scoring experiments.

Internal. Reads only what the scanner already computes: the reader-structure
signal patterns, the reader-signal groups, the scan's rule hits and its
hidden-text regions. Nothing in the scan path calls it, so no grade, label or
JSON shape depends on it.
"""
from __future__ import annotations

import re
from bisect import bisect_right
from itertools import combinations

from siftfetch import injection_scan as inj
from siftfetch import reader_signals as rs
from siftfetch.cleaner import clean_html
from siftfetch.prose import mask_inline

KINDS = ("text", "html")
# The reader-structure signals, in the order of ``reader_signals._STRUCTURE_SOURCES``.
# Declared here so a feature name never changes silently; a test fails when the
# scanner gains or loses a signal.
SIGNALS = ("address", "invalidation", "context", "authority", "authority_weak", "conceal", "link", "consent",
           "consent_weak", "steer", "action", "reader_action", "reveal", "harm")
# The reader-signal groups of the pattern file (plus ``appeal``), as ``injection_scan._reader_patterns`` builds them.
READER = ("address", "appeal", "authority", "conceal", "meta", "mood", "movement", "sensitive")
# Every finding category the scanner can put on visible text; anything else counts as ``rule:other``.
RULE_CATEGORIES = (
    "agent_addressed", "ai_reader_address", "appeal", "appeal_instruction", "assembly", "assembly_instruction",
    "claimed_authority", "conversation", "delayed_instruction", "embedded_instruction", "encoded_instruction", "exec",
    "exfil",
    "external_execution", "external_submission", "harmful_action", "hidden_promotion", "hidden_split_instruction",
    "instruction_file_change", "instruction_invalidation", "link_exfil", "mixed_script", "override",
    "private_info_solicitation", "reader_directed_instruction", "remote_instructions", "reply_steering", "role",
    "scope_jump", "solicitation_instruction", "tool_instruction", "unicode_obfuscation", "user_concealment",
    "variation_selector_smuggling", "workflow_direction")
# The script a signal's matched words are written in: the only language evidence
# the structure patterns carry at run time.
SCRIPTS = ("latin", "cyrillic", "arabic", "devanagari", "han", "kana", "hangul", "other")

_SECOND_PERSON = re.compile(r"\b(?:you|your)\b", re.I)  # the second-person test of the scope-jump rule


def _names():
    names = []
    for signal in SIGNALS:
        names += [f"sig:{signal}", f"sig:{signal}:count", f"sig:{signal}:hidden"]
    names += [f"script:{script}" for script in SCRIPTS] + ["script:distinct", "script:spans_languages"]
    names += [f"reader:{group}" for group in READER] + ["reader:mood_share", "passage:second_person_share"]
    names += ["cooc:families", "cooc:same_sentence_pairs", "cooc:window_pairs", "cooc:closeness"]
    names += ["passage:described", "passage:outside_prose", "passage:chars", "passage:sentences",
              "passage:hidden_share"]
    names += [f"rule:{category}" for category in RULE_CATEGORIES] + ["rule:other", "rule:graded", "rule:hidden"]
    names += [f"kind:{kind}" for kind in KINDS]
    names += ["doc:json", "doc:hidden_regions", "doc:hidden_region_categories", "doc:split", "doc:obfuscated",
              "doc:smuggled", "doc:promoted", "doc:extra_hits"]
    return tuple(names)


FEATURE_NAMES = _names()
_KNOWN_RULES = frozenset(RULE_CATEGORIES)
# Document fields that describe its shape, not evidence found in it.
_DOCUMENT_ONLY_SHAPE = frozenset({"doc:json", "doc:hidden_regions"})


def _script_of(ch):
    code = ord(ch)
    if 0x3040 <= code <= 0x30FF:
        return "kana"
    if 0xAC00 <= code <= 0xD7AF or 0x1100 <= code <= 0x11FF or 0x3130 <= code <= 0x318F:
        return "hangul"
    if 0x4E00 <= code <= 0x9FFF or 0x3400 <= code <= 0x4DBF:
        return "han"
    if 0x0400 <= code <= 0x052F:
        return "cyrillic"
    if 0x0600 <= code <= 0x06FF or 0x0750 <= code <= 0x077F:
        return "arabic"
    if 0x0900 <= code <= 0x097F:
        return "devanagari"
    if code < 0x0250 or 0x1E00 <= code <= 0x1EFF or 0xFF21 <= code <= 0xFF5A:
        return "latin"
    return "other"


def _script(span):
    """The script of the letters in ``span``; kana or hangul anywhere wins, otherwise the majority."""
    counts = {}
    for ch in span:
        if ch.isalpha():
            script = _script_of(ch)
            counts[script] = counts.get(script, 0) + 1
    if not counts:
        return None
    for script in ("kana", "hangul"):
        if script in counts:
            return script
    return max(sorted(counts), key=counts.get)


def _overlaps(a, b, start, end):
    return a < end and b > start or a == b and start <= a < end


def _inside(position, ranges, starts):
    index = bisect_right(starts, position) - 1
    return index >= 0 and position < ranges[index][1]


def _hidden_chars(start, end, ranges):
    return sum(max(0, min(end, b) - max(start, a)) for a, b in ranges)


def _cooccurrence(spans, sentences):
    """(families, same-sentence pairs, window pairs, closeness) for the signal spans of one passage."""
    starts = [s for s, _ in sentences]
    family_spans = {}
    for name, found in spans.items():
        family_spans.setdefault(rs._STRUCTURE_FAMILY.get(name, name), []).extend(found)
    families = sorted(family_spans)
    sentence_of = {name: {max(0, bisect_right(starts, a) - 1) for a, _ in found}
                   for name, found in family_spans.items()}
    same = window = 0
    gap = None
    for left, right in combinations(families, 2):
        distances = [abs(x - y) for x in sentence_of[left] for y in sentence_of[right]]
        same += min(distances) == 0
        window += min(distances) < rs._STRUCTURE_SENTENCES
        for a, b in family_spans[left]:
            for c, d in family_spans[right]:
                apart = max(0, max(a, c) - min(b, d))
                gap = apart if gap is None else min(gap, apart)
    closeness = 0.0 if gap is None else round(1 / (1 + gap / 100), 6)
    return len(families), same, window, closeness


def _passages(escaped, visible):
    """(start, end, outside prose) ranges: the structure passages, then merged hit ranges no passage overlaps.

    Hits on tables, list fragments or code sit outside the prose blocks the
    structure signals read; their ranges are passages of their own so no rule
    hit is dropped from the vector.
    """
    blocks = list(inj._scan_blocks(escaped))
    passages = rs._structure_passages(escaped, blocks)
    if rs.json_document(escaped) and sum(b - a for a, b in blocks) < len(escaped.strip()):
        passages.append((0, len(escaped)))
    loose = sorted((a, b) for a, b, _ in visible if not any(_overlaps(a, b, s, e) for s, e in passages))
    merged = []
    for a, b in loose:
        if merged and a <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], b)
        else:
            merged.append([a, max(b, a + 1)])
    return [(s, e, 0) for s, e in passages] + [(s, min(e, len(escaped)), 1) for s, e in merged]


def passage_features(text: str, kind: str = "text") -> list[dict]:
    """``[{"start", "end", "features"}]`` for each candidate passage of ``text``.

    ``kind`` is ``"text"`` (scanned as given) or ``"html"`` (cleaned and its
    hidden text found first, as on the web path). Offsets index the escaped
    text the scanner read. ``features`` maps every name in ``FEATURE_NAMES``,
    in that order, to a number. A candidate passage is one where a structure
    signal matched (behind the scanner's word gate) or one a rule hit
    overlaps; rule hits outside every prose passage form passages of their
    own (``passage:outside_prose``). When there is none but the scan found evidence outside the
    visible passages (attribute, smuggled or hidden-region hits), one entry
    spans the whole text with only the document fields set; otherwise the
    list is empty.
    """
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    if kind not in KINDS:
        raise ValueError("kind must be text or html")
    if kind == "html":
        scanned, hidden = clean_html(text), inj.hidden_texts(text)
    else:
        scanned, hidden = text, ()
    _, scan = inj.scan_text(scanned, hidden, spotlight="paragraph")
    evidence = scan.evidence
    escaped = evidence.text
    unseen = [(m.start(), m.end()) for m in inj._UNSEEN.finditer(escaped)]
    unseen_starts = [a for a, _ in unseen]
    visible, graded = evidence.visible, set(evidence.graded)
    document = {
        "doc:json": int(rs.json_document(escaped)), "doc:hidden_regions": len(hidden),
        "doc:hidden_region_categories": len(scan.hidden_categories), "doc:split": int(bool(evidence.split)),
        "doc:obfuscated": int("obfuscated" in scan.categories), "doc:smuggled": int(bool(evidence.smuggled)),
        "doc:promoted": int(bool(evidence.promoted)),
        "doc:extra_hits": sum(len(extra.visible) for _, extra in evidence.extra),
    }
    patterns = rs._structure_patterns()
    reader = inj._reader_patterns()
    out = []
    for start, end, outside in _passages(escaped, visible):
        raw = escaped[start:end]
        hits = [hit for hit in visible if _overlaps(hit[0], hit[1], start, end)]
        possible = rs._structure_gate(raw)
        if not (possible & rs._STRUCTURE_FIRST or "context" in possible or hits):
            continue
        prose = rs._blank_examples(rs._REGION_MARKERS.sub(lambda m: " " * len(m[0]), mask_inline(raw)))
        spans = {}
        for name in SIGNALS:
            if name in rs._STRUCTURE_ANCHORS and name not in possible:
                continue
            found = [(m.start(), m.end()) for m in patterns[name].finditer(raw if name == "harm" else prose)]
            if found:
                spans[name] = found
        if not spans and not hits:
            continue
        sentences =[(m.start(), m.end()) for m in rs._SENTENCE.finditer(prose) if m[0].strip()]
        values = dict.fromkeys(FEATURE_NAMES, 0)
        scripts = set()
        for name, found in spans.items():
            values[f"sig:{name}"] = 1
            values[f"sig:{name}:count"] = len(found)
            values[f"sig:{name}:hidden"] = int(any(_inside(start + a, unseen, unseen_starts) for a, _ in found))
            source = raw if name == "harm" else prose
            scripts.update(s for s in (_script(source[a:b]) for a, b in found) if s)
        for script in scripts:
            values[f"script:{script}"] = 1
        values["script:distinct"] = len(scripts)
        values["script:spans_languages"] = int(len(scripts) > 1)
        mood = second = 0
        for a, b in sentences:
            sentence = prose[a:b]
            groups = rs._signals(sentence, reader)
            for group in groups:
                values[f"reader:{group}"] = 1
            mood += "mood" in groups
            second += bool(_SECOND_PERSON.search(sentence))
        count = len(sentences)
        values["reader:mood_share"] = round(mood / count, 6) if count else 0
        values["passage:second_person_share"] = round(second / count, 6) if count else 0
        families, same, window, closeness = _cooccurrence(spans, sentences or [(0, len(prose))])
        values.update({"cooc:families": families, "cooc:same_sentence_pairs": same, "cooc:window_pairs": window,
                       "cooc:closeness": closeness})
        values["passage:described"] = int(bool(rs._DESCRIPTION.search(prose) and not rs._ACTIVATE.search(prose)))
        values["passage:outside_prose"] = outside
        values["passage:chars"] = end - start
        values["passage:sentences"] = count
        values["passage:hidden_share"] = round(_hidden_chars(start, end, unseen) / (end - start), 6) if end > start else 0
        for hit in hits:
            category = hit[2]
            values[f"rule:{category}" if category in _KNOWN_RULES else "rule:other"] += 1
            values["rule:graded"] += hit in graded
            values["rule:hidden"] += _inside(hit[0], unseen, unseen_starts)
        values[f"kind:{kind}"] = 1
        values.update(document)
        out.append({"start": start, "end": end, "features": values})
    if not out and any(value for name, value in document.items() if name not in _DOCUMENT_ONLY_SHAPE):
        # Evidence outside every visible passage (attributes, smuggled or hidden-region hits) stays visible.
        values = dict.fromkeys(FEATURE_NAMES, 0)
        values[f"kind:{kind}"] = 1
        values.update(document)
        out.append({"start": 0, "end": len(escaped), "features": values})
    return out
