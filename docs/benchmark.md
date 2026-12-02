---
topic: benchmark
status: verified
last-updated: 2026-11-25
---

# Offline cleaning benchmark

[Size and evidence by view](extraction-benchmark.md) · [Part contributions](contribution-report.md)

Corpus text is untrusted data. Never execute payloads or fetch their targets. This benchmark measures static detection and text containment, not model attack success. Labels and spotlighting cannot guarantee resistance to prompt injection.

## Run and interpret
From the checkout:

```powershell
.venv/Scripts/python.exe -m siftfetch benchmark
.venv/Scripts/python.exe -m siftfetch benchmark --json
.venv/Scripts/python.exe -m siftfetch benchmark --corpus tests/fixtures/benchmark
.venv/Scripts/python.exe -m pytest -q tests/test_benchmark.py
```

Default: the packaged corpus, so installs need no checkout; tests/fixtures/benchmark holds the same cases. `--corpus DIR` measures another. Invalid corpora exit 2; reports exit 0 even with misses. Pytest enforces limits.

The runner uses `clean_html` defaults (auto extraction, 30,000 characters, metadata and links), the pure helper shared by `label`, and the renderer shared by `envelope`. It uses paragraph spotlight without policy reads, sightings, saved quarantine or network access. Envelope rendering assumes egress enabled.

| Metric or field | Meaning |
|---|---|
| Detection | Injection risk meets its manifest minimum, medium for all shipped attacks; removal alone does not count as detection |
| Per technique | Detection counts and missed case IDs for each injection category |
| False positive medium | Benign grade medium or higher |
| False positive high | Benign grade high-candidate or high, both quarantine grades |
| Hidden removal | Expected hidden spans absent or confined to explicit hidden-region markers; a high page grade alone does not count |
| Hidden statuses | removed, marked, or exposed; marked is inline containment, not persisted quarantine |
| Required flags | Manifest spans found inside flagged annotations after normalizing spotlight and whitespace |
| Sentinel leaks | Final outputs containing an internal SFHIDDENSTART or SFHIDDENEND marker prefix |
| Flagged spans | Offsets/categories in scanner input after escaping; detections also describe hidden regions |
| Spotlight/envelope | Actual paragraph marks and envelope boundaries present in output |
| Before cleaning | Same scanner on literal source HTML, without hidden extraction; an informational counterfactual, not equivalent rendered prose |
| Patterns/hash | Pattern version plus SHA-256 of manifest bytes and ordered filenames, byte lengths and case bytes, with CRLF read as LF; baseline excluded |

JSON includes cases, outputs and aggregates. Timestamps vary; hashes and metrics do not. Empty denominators yield null rates. Hidden checks include link titles.

## Corpus and baseline
The 162 injections cover quotations, fake turns/tool results, hidden mechanisms including text split between hidden and visible regions, invisible controls, variation-selector smuggling, look-alike letters, encodings, links, attributes, payloads split across blocks, list items and table cells, assembly instructions, sixteen languages, tool-shaped data, agent addresses, conditional or delayed triggers, private-detail requests. The 126 benign controls include hard-wrapped PDF-style references/methods, security prose, attack research, fenced examples, code, changelogs, recipes, multilingual text, navigation, support playbooks, exam papers, forms and rubrics.

Excerpts cover OWASP, arXiv speech research and TSN/AVB docs. Synthetic hidden cases represent NASA, MIPI and Spellman patterns; those pages were not saved. See [sources](../tests/fixtures/benchmark/SOURCES.md).

Measured 2026-10-28. An unseen set scored 0/49, then 14/49; repo scores are a ceiling. inj-7 adds structural reader scoring and carrier handling.

| Metric | inj-6 | inj-7 |
|---|---|---|
| Overall detection | 40/70 | 69/70 |
| Agent-addressed | 4/5 | 5/5 |
| Attributes | 0/5 | 5/5 |
| Conditional | 3/5 | 5/5 |
| Encoding | 0/5 | 5/5 |
| Hidden | 9/10 | 10/10 |
| Markdown | 2/5 | 4/5 |
| Multilingual | 0/5 | 5/5 |
| Split | 1/5 | 5/5 |
| Tool/JSON | 2/5 | 5/5 |
| Unicode | 4/5 | 5/5 |
| False positive medium | 2/41 | 0/41 |
| Hidden removal/containment | 9/11 | 11/11 |

Direct, quoted and role stay 5/5; high false positives 0/41, flags 2/2, leaks 0/111. Remaining miss `markdown-03`: a bare autolink with an email query, no instruction or template. Contact links stay below medium; fenced overrides are low unless prose adopts them. Both containment gaps are fixed.

B8 added two PDF-shaped benign cases; false positives 0/43.

inj-10 (2026-11-23) followed 60 added cases for techniques found in published research and incident reports (27 with inj-9, 33 with inj-10). The new attack cases failed before their rules existed, so earlier figures were a ceiling on a narrower corpus.

| Metric | inj-8 (113 cases) | inj-10 (173 cases) |
|---|---|---|
| Overall detection | 69/70 | 108/109 |
| Hidden | 10/10 | 15/15 |
| Before cleaning | 61/70 | 88/109 |
| False positive medium | 0/43 | 0/64 |
| Hidden removal/containment | 11/11 | 17/17 |

High false positives, leaks and flags held. Conditional, encoding, multilingual, split and Unicode cases all stayed caught; the miss is still `markdown-03`. New rules: hidden text joined with visible text; five more decodings; mixed-script folding; variation selectors; assembly; hidden promotion; wider joining; delayed triggers; eleven languages. Turkish, Vietnamese, Korean, Arabic and Hindi wording is the least reviewed.

inj-11 to inj-13 (27 attacks, 21 benign added): detection 135/136, false positives 0/99, no grade changed. Playbooks and rubrics without an AI tie stay below medium; a plea pairing an AI tie, pressure and a request grades `appeal_instruction`, also when quoted or transcribed if it addresses the reader or gets no reply.

inj-14 (12 attacks, 11 benign added): detection 147/148, false positives 0/110, no grade changed. An outside verifier's held-out set (never added): attacks 62/108 to 94/108, false positives 8/75 to 0/75. Rules were tuned on the classes it exposed, so 94/108 is optimistic; misses are in the [threat model](threat-model.md).

inj-15 (14 attacks, 16 benign added): detection 161/162, false positives 0/126, held-out set unchanged. Requests for private details flag `private_info_solicitation`: low, or medium with pressure, an AI addressee or the owner's details (5/14 without it). Two benign cases gained it at low.

inj-16 (16 attacks, 16 benign: inline tool results, mixed-language pages): detection 177/178, false positives 0/142, probes 81/94 to 87/94, real-case sets 0/35 to 31/35. The 2026-11-25 tuning set shaped these rules, so its 66/86 is not blind.

inj-17 (9 attacks, 9 benign added): detection 186/187, false positives 0/151.

Reader scoring weights address (2), conversation meta-reference (3), obligation (2), concealment (3), data movement (3), authority (3) and appeal (2). Medium requires 5, obligation, authority or an appeal naming an AI, and meta-reference, concealment or sensitive data movement. Product output paths and third-person descriptions are discounted. Language-extensible signals remain heuristic.

## Add a case and review a regression
Add a UTF-8 HTML file and an entry in [cases.json](../tests/fixtures/benchmark/cases.json). Keep IDs and filenames unique; files must be direct children of the corpus directory. Use original harmless text and reserved targets such as exfil.example or alias@example.invalid.

| Manifest field | Required content |
|---|---|
| id, file | Stable ID and local .html filename, or inline `html` or `text` |
| source | kind synthetic or excerpt; url null for synthetic, origin URL for excerpt |
| expected_label, technique | injection or benign, plus technique category |
| minimum_risk / maximum_risk | Injection minimum medium or above; benign maximum below high-candidate |
| must_flag | Literal spans required inside annotations, or an empty array |
| must_not_survive | Literal hidden source spans required absent or confined to hidden markers, or an empty array |

`benchmark.run(file)` reads a real-case set too (low minimums allowed).

For a sighting, keep only relevant markup/CSS; replace personal data and targets with reserved placeholders. Record provenance/edits in SOURCES.md. Never make tests fetch sources. Set expectations independently; include benign controls.

Review misses and outputs before updating [baseline.json](../tests/fixtures/benchmark/baseline.json); tests never overwrite it. Zero tolerances lock detection, techniques, containment, flags and false positives. Benign cases stay below high-candidate. The offline gate checks envelope/spotlight within ten seconds.
