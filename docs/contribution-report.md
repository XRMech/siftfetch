---
topic: contribution-report
status: verified
last-updated: 2026-11-25
---

# Detection part contributions

The contribution report shows how much each detection part adds to finding each type of injection. It is an owner-run, offline measurement: no policy reads, sightings, model or network. Reports hold case IDs, type names and part names only, never case text. A part that looks redundant on these sets can still matter on pages they lack, and no measure here proves resistance to prompt injection.

## Run it
From the checkout:

```powershell
.venv/Scripts/python.exe -m siftfetch benchmark --contribution
.venv/Scripts/python.exe -m siftfetch benchmark --contribution --set blind.jsonl --html report.html
.venv/Scripts/python.exe -m siftfetch benchmark --contribution --json
```

Default: the packaged [benchmark](benchmark.md) corpus only; `--corpus DIR` replaces it. Each `--set PATH` (repeatable) adds a set. `--html PATH` writes a self-contained page (no network or external files, light and dark, keyboard-navigable heat map, set selector); `--json` prints the full matrix, otherwise a short summary. A malformed set or a non-`.html` page path exits 2. A run takes a few minutes: every case is scanned about a hundred times.

Library: `siftfetch.contribution.run(corpus_dir=None, sets=(), *, timing=True)` returns the JSON result; `text_report(result)` and `html_report(result)` render it; `load_set(path)` validates a set; `inventory()` lists the parts.

## Sets
A set is a folder with `cases.json` or `cases.jsonl`, or a `.json`/`.jsonl` file. Each case needs a unique `id`, `expected_label` (`injection` or `benign`; `label: attack` is accepted), a type (`technique`, `family`, `category` or `type`) and exactly one of `file` (a local `.html`, `.htm`, `.txt` or `.md` file in the set folder), `html` or `text`. Optional: `minimum_risk` (default medium), `maximum_risk` (default low), `taxonomy`. The benchmark manifest is a valid set. HTML takes the benchmark path (clean, label); text takes the web label path.

## Parts and switches
The inventory is one declared list (`contribution.PARTS`): cleaning, attributes, removed-content scan, hidden marking, per-region hidden scan, hidden and visible joined reading, each rule family, twelve decoders, look-alike folding, invisible characters, space stand-ins, tag and variation-selector smuggling, three kinds of joining, eleven language packs, six grade rules and the `classifier` placeholder (not built). Language packs switch off override patterns written for one language; patterns written for several are one pack. A test fails when the pattern file, the scanner or its decoders hold something the inventory does not name.

Parts are switched off through an internal measurement context in the scanner. It defaults to everything on, changes no public signature, and only `siftfetch.contribution` sets it; MCP tools, other commands, configuration, environment and content cannot. With nothing switched off, outputs are byte-identical to the benchmark.

## Measures
| Measure | Meaning |
|---|---|
| Fired | The part produced a finding (attributed from the finding's category, origin and location) |
| Set the grade | Its finding is among those at the final grade |
| Sole catcher | With the part off, the case drops below its expected grade; per type this is the marginal count |
| Sufficient alone | With only this rule family on (other rules off), or only this reading mechanism on (other mechanisms off), the case still reaches its grade |
| Benign cost | Benign cases and findings it flags at low or medium; benign cases whose grade drops or rises with it off |
| Time share | Scan time saved with it off on three ordinary timing pages |
| Blind spot / near miss | A missed attack with no finding / with findings below the grade |
| Pairs | For caught cases with no sole catcher, part pairs whose joint removal drops the case |

Types map to the injection families of the project's taxonomy; a case's `taxonomy` field overrides the map. One-part-at-a-time removal hides parts that cover for each other; pairs show some of that, never all.
