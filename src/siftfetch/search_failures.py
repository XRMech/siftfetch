"""Local search failure records, kept beside the failed-site register.

Recording follows the ``failed_sites`` setting (default off). Rows hold fixed
outcome words, engine names, counts and timings; never result text or URLs.
The query text is stored only when ``case_study_sites`` is also on and the
query passes the same privacy screen as research excerpts.
"""
from __future__ import annotations

from contextlib import closing
from datetime import datetime, timezone
import json
import logging
import re
import sqlite3

from siftfetch import egress_policy, injection_scan, site_cases

# Oldest rows beyond this count are deleted on each write; the tally is one row per engine and outcome.
MAX_ROWS = 2000
_ROWS = """CREATE TABLE IF NOT EXISTS search_failures (
    id INTEGER PRIMARY KEY, observed_at TEXT NOT NULL, outcome TEXT NOT NULL, answered_by TEXT,
    results INTEGER NOT NULL, relevance REAL, elapsed_ms INTEGER NOT NULL, query_words INTEGER NOT NULL,
    query TEXT, attempts TEXT NOT NULL)"""
_TALLY = """CREATE TABLE IF NOT EXISTS search_engine_tally (
    engine TEXT NOT NULL, kind TEXT NOT NULL, count INTEGER NOT NULL,
    PRIMARY KEY (engine, kind)) WITHOUT ROWID"""
_warned = False


def record(query, attempts, results, elapsed_ms):
    """Best effort, one attempt: a recording failure never changes the search result."""
    global _warned
    try:
        config = egress_policy._config()
        if config.get("failed_sites") != "on" or not attempts:
            return False
        degraded = any(a.outcome != "answered" for a in attempts)
        answered = list(dict.fromkeys(e for row in results for e in row.get("engines", ())))
        if not results:
            outcome = "empty" if all(a.outcome == "empty" for a in attempts) else "exhausted"
        else:
            outcome = "off_topic" if any("notice" in row for row in results) else "answered"
        with site_cases._writer() as db:
            db.execute(_TALLY)
            for a in attempts:
                for kind in ("attempt", a.outcome):
                    db.execute("""INSERT INTO search_engine_tally VALUES (?, ?, 1)
                                  ON CONFLICT(engine, kind) DO UPDATE SET count=count+1""", (a.engine, kind))
            if not degraded:
                return True
            text = None
            if config.get("case_study_sites") == "on":
                clean = injection_scan.safe_metadata(query)
                text = clean if len(clean) <= site_cases.MAX_EXCERPT_CHARS and site_cases._safe(clean) else None
            rows = [{"engine": a.engine, "outcome": a.outcome, "status": a.status, "results": a.results,
                     "relevance": a.relevance, "elapsed_ms": a.elapsed_ms, "error_class": a.error_class}
                    for a in attempts]
            scores = [a.relevance for a in attempts if a.engine in answered and a.relevance is not None]
            db.execute(_ROWS)
            db.execute("""INSERT INTO search_failures (observed_at, outcome, answered_by, results, relevance,
                          elapsed_ms, query_words, query, attempts) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                       (datetime.now(timezone.utc).isoformat(timespec="seconds"), outcome,
                        ",".join(answered) or None, len(results), max(scores) if scores else None,
                        int(elapsed_ms), len(re.findall(r"\S+", query)), text, json.dumps(rows)))
            db.execute("DELETE FROM search_failures WHERE id <= (SELECT max(id) FROM search_failures) - ?",
                       (MAX_ROWS,))
        return True
    except Exception:
        if not _warned:
            _warned = True
            logging.getLogger(__name__).warning("Could not write search failure record (further warnings suppressed)")
        return False


def tally():
    """Per-engine counts: ``{engine: {"attempt": n, "answered": n, "<outcome>": n, ...}}``."""
    return _read("search_engine_tally", "SELECT engine, kind, count FROM search_engine_tally ORDER BY engine, kind",
                 _group)


def recent(limit=20):
    """Newest failed or degraded searches, newest first, with per-engine attempts decoded."""
    rows = _read("search_failures", "SELECT * FROM search_failures ORDER BY id DESC LIMIT ?",
                 lambda rows: [dict(row) for row in rows], (max(1, min(int(limit), MAX_ROWS)),))
    for row in rows:
        row["attempts"] = json.loads(row["attempts"])
    return rows


def summary():
    """Per engine: ``{"attempts": n, "failures": {outcome: n}, "last_failure": UTC time or None}``.

    Counts come from the tally; ``failures`` holds every outcome but ``answered``.
    ``last_failure`` is the newest kept row in which the engine did not answer.
    Reads no query text and nothing from results.
    """
    out = {engine: {"attempts": kinds.get("attempt", 0),
                    "failures": {k: n for k, n in sorted(kinds.items()) if k not in ("attempt", "answered")},
                    "last_failure": None}
           for engine, kinds in tally().items()}
    pending = set(out)
    for observed_at, attempts in _read("search_failures", "SELECT observed_at, attempts FROM search_failures "
                                       "ORDER BY id DESC", lambda rows: [tuple(row) for row in rows]):
        for attempt in json.loads(attempts):
            engine = attempt.get("engine")
            if engine in pending and attempt.get("outcome") != "answered":
                out[engine]["last_failure"] = observed_at
                pending.discard(engine)
        if not pending:
            break
    return out


def _group(rows):
    out = {}
    for row in rows:
        out.setdefault(row["engine"], {})[row["kind"]] = row["count"]
    return out


def _read(table, sql, shape, params=()):
    path = site_cases._db_path()
    if not path.exists():
        return shape([])
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA trusted_schema=OFF")
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone():
            return shape([])
        return shape(db.execute(sql, params).fetchall())
