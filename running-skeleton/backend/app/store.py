"""Run Store (SDD 4.10): the only module that touches the SQLite file and the work areas.

No table holds a secret value (FR-DAT-004). Values exist only in the raw tool output inside
data/runs/<id>/, which is not in Git and never logged. The fingerprint stays in the database:
it is never sent to the UI.
"""
import json
import os
import shutil
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from . import extraction

DATA_DIR = Path(os.environ.get("FWSEC_DATA_DIR", Path(__file__).resolve().parents[1] / "data"))
DB_PATH = DATA_DIR / "runs.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS run (
    id               INTEGER PRIMARY KEY,
    name             TEXT NOT NULL,
    state            TEXT NOT NULL,     -- in_progress, finished
    outcome          TEXT,              -- completed, completed_with_partial_results, failed, timed_out
    outcome_reason   TEXT,
    firmware_name    TEXT NOT NULL,
    firmware_sha256  TEXT NOT NULL,
    sbom_sha256      TEXT NOT NULL,
    started_at       TEXT NOT NULL,
    finished_at      TEXT,
    rule_set_version TEXT,
    cve_snapshot     TEXT,
    tool_versions    TEXT,              -- JSON: {"gitleaks": "8.21.2", ...}
    step_settings    TEXT,              -- JSON: {"min_string_length": 6, "run_time_limit_s": 600}
    sbom_check_status TEXT,             -- verified | mismatch | unverified (app/sbom_check.py); NULL: older run
    sbom_check_basis  TEXT,             -- hash | identity | none
    sbom_check_reason TEXT
);
CREATE TABLE IF NOT EXISTS deleted_run (
    id         INTEGER PRIMARY KEY,
    deleted_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS step (
    id            INTEGER PRIMARY KEY,
    run_id        INTEGER NOT NULL REFERENCES run(id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    status        TEXT NOT NULL,        -- pending, running, succeeded, failed, timed_out, not_run
    error_reason  TEXT,
    finding_count INTEGER,              -- set only when the step succeeded; can be 0
    tool_version  TEXT,
    ignored_count INTEGER               -- detectors: hits the noise filter dropped; NULL: other steps, older runs
);
CREATE TABLE IF NOT EXISTS secret_finding (
    id              INTEGER PRIMARY KEY,
    run_id          INTEGER NOT NULL REFERENCES run(id) ON DELETE CASCADE,
    category        TEXT NOT NULL,      -- api_key | password | private_key | other
    value_status    TEXT NOT NULL,      -- isolated | not_isolated
    location_status TEXT NOT NULL,      -- established | not_established
    fingerprint     TEXT                -- HMAC; never sent to the UI or an export
);
CREATE TABLE IF NOT EXISTS detector_hit (
    id              INTEGER PRIMARY KEY,
    finding_id      INTEGER NOT NULL REFERENCES secret_finding(id) ON DELETE CASCADE,
    step_id         INTEGER NOT NULL REFERENCES step(id) ON DELETE CASCADE,
    rule_id         TEXT,
    native_category TEXT,
    byte_start      INTEGER,
    byte_end        INTEGER
);
CREATE TABLE IF NOT EXISTS sbom_component (
    id           INTEGER PRIMARY KEY,
    run_id       INTEGER NOT NULL REFERENCES run(id) ON DELETE CASCADE,
    name         TEXT,
    version      TEXT,
    bom_ref      TEXT,
    check_status TEXT NOT NULL,         -- matched | no_known_cve | not_evaluated
    reason       TEXT,
    update_to    TEXT,                  -- lowest version with every fix the CVE data names
    comes_with   TEXT                   -- e.g. "ESP-IDF 5.5.6": updated with it, so update_to is NULL
);
CREATE TABLE IF NOT EXISTS cve_finding (
    id              INTEGER PRIMARY KEY,
    run_id          INTEGER NOT NULL REFERENCES run(id) ON DELETE CASCADE,
    component_id    INTEGER NOT NULL REFERENCES sbom_component(id) ON DELETE CASCADE,
    cve_id          TEXT NOT NULL,
    matching_tool   TEXT NOT NULL,      -- "grype"
    location_status TEXT NOT NULL,      -- where in the image the component is: not established in the MVP
    severity        TEXT,               -- critical | high | medium | low | negligible | unknown; NULL: older run
    epss            REAL,               -- probability of exploitation in the next 30 days; NULL: no data
    known_exploited INTEGER,            -- 1: in CISA's known exploited catalogue; NULL: older run
    fixed_version   TEXT                -- NULL: the CVE data names no newer version with the fix
);
"""
# columns added after the skeleton: added to an existing runs.db on start, so it need not be deleted
_COLUMNS_ADDED = {
    "run": {name: "TEXT" for name in ("rule_set_version", "cve_snapshot", "tool_versions", "step_settings",
                                      "sbom_check_status", "sbom_check_basis", "sbom_check_reason")},
    "step": {"ignored_count": "INTEGER"},
    "sbom_component": {"update_to": "TEXT", "comes_with": "TEXT"},
    "cve_finding": {"severity": "TEXT", "epss": "REAL", "known_exploited": "INTEGER", "fixed_version": "TEXT"},
}


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def connect() -> sqlite3.Connection:
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    return con


@contextmanager
def db():
    """One connection per operation: commit on success, roll back on error, always close."""
    con = connect()
    try:
        with con:
            yield con
    finally:
        con.close()


def init(close_interrupted: bool = True) -> None:
    """Create the tables, and close runs left in progress by a crash as failed (NFR-AVL-001).

    The command line passes close_interrupted=False: the server may be running a run right now.
    """
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    with db() as con:
        con.executescript(SCHEMA)
        for table, columns in _COLUMNS_ADDED.items():
            have = {r["name"] for r in con.execute(f"PRAGMA table_info({table})")}
            for col, kind in columns.items():
                if col not in have:
                    con.execute(f"ALTER TABLE {table} ADD COLUMN {col} {kind}")
        if close_interrupted:
            for run_id in runs_in_progress(con):
                mark_interrupted(run_id, con)


def runs_in_progress(con: sqlite3.Connection | None = None) -> list[int]:
    if con is None:
        with db() as c:
            return runs_in_progress(c)
    return [r["id"] for r in con.execute("SELECT id FROM run WHERE state = 'in_progress' ORDER BY id")]


def mark_interrupted(run_id: int, con: sqlite3.Connection | None = None) -> None:
    """Close a run that stopped mid-way: the running step failed, steps not started did not run."""
    if con is None:
        with db() as c:
            return mark_interrupted(run_id, c)
    con.execute("UPDATE step SET status = 'failed', error_reason = 'interrupted' "
                "WHERE run_id = ? AND status = 'running'", (run_id,))
    con.execute("UPDATE step SET status = 'not_run' WHERE run_id = ? AND status = 'pending'", (run_id,))
    con.execute("UPDATE run SET state = 'finished', outcome = 'failed', outcome_reason = 'interrupted', "
                "finished_at = ? WHERE id = ?", (now(), run_id))


def work_area(run_id: int) -> Path:
    path = DATA_DIR / "runs" / str(run_id)
    path.mkdir(parents=True, exist_ok=True)
    return path


def read_extracted_text(run_id: int) -> tuple[list[str], list[tuple[int, int]]] | None:
    """text.txt and its source map from the run's work area; None if they are not there.
    The text holds secret values: only text_view may pass it on, masked."""
    work = DATA_DIR / "runs" / str(run_id)
    try:
        lines = (work / "text.txt").read_text(encoding="ascii").split("\n")
        source_map = extraction.read_source_map(work)
    except FileNotFoundError:
        return None
    return lines, source_map


class RunNotFound(Exception):
    pass


class RunInProgress(Exception):
    pass


class RunFolderRedirected(Exception):
    pass


def delete_run(run_id: int) -> None:
    """Remove retained files before deleting the finished run and its related rows."""
    with db() as con:
        # Serialize deletes and keep new run IDs stable while files are being removed.
        con.execute("BEGIN IMMEDIATE")
        row = con.execute("SELECT state FROM run WHERE id = ?", (run_id,)).fetchone()
        if row is None:
            raise RunNotFound()
        if row["state"] != "finished":
            raise RunInProgress()

        runs_dir = DATA_DIR.resolve() / "runs"
        work = runs_dir / str(run_id)
        # Reject redirected work areas, even if they point at a different run under runs/.
        if runs_dir.resolve() != runs_dir or work.resolve() != work:
            raise RunFolderRedirected()
        if work.exists():
            shutil.rmtree(work)

        con.execute("INSERT INTO deleted_run (id, deleted_at) VALUES (?, ?)", (run_id, now()))
        con.execute("DELETE FROM run WHERE id = ?", (run_id,))


def create_run(name: str, firmware_name: str, firmware_sha256: str, sbom_sha256: str, steps: list[str],
               step_settings: dict, sbom_check=None) -> int:
    """sbom_check: an app.sbom_check.SbomCheck, or None (not checked)."""
    check = (sbom_check.status, sbom_check.basis, sbom_check.reason) if sbom_check else (None, None, None)
    with db() as con:
        cur = con.execute(
            "INSERT INTO run (id, name, state, firmware_name, firmware_sha256, sbom_sha256, started_at, step_settings, "
            "sbom_check_status, sbom_check_basis, sbom_check_reason) "
            "VALUES (MAX(COALESCE((SELECT MAX(id) FROM run), 0), "
            "COALESCE((SELECT MAX(id) FROM deleted_run), 0)) + 1, ?, 'in_progress', ?, ?, ?, ?, ?, ?, ?, ?)",
            (name, firmware_name, firmware_sha256, sbom_sha256, now(), json.dumps(step_settings), *check))
        run_id = cur.lastrowid
        con.executemany("INSERT INTO step (run_id, name, status) VALUES (?, ?, 'pending')",
                        [(run_id, s) for s in steps])
    return run_id


def set_run_provenance(run_id: int, **fields) -> None:
    allowed = {"rule_set_version", "cve_snapshot", "tool_versions"}
    cols = {k: (json.dumps(v) if isinstance(v, dict) else v) for k, v in fields.items() if k in allowed}
    if cols:
        with db() as con:
            con.execute(f"UPDATE run SET {', '.join(f'{k} = ?' for k in cols)} WHERE id = ?", (*cols.values(), run_id))


def set_step(run_id: int, name: str, status: str, *, error_reason: str | None = None,
             finding_count: int | None = None, tool_version: str | None = None,
             ignored_count: int | None = None) -> None:
    with db() as con:
        con.execute(
            "UPDATE step SET status = ?, error_reason = ?, finding_count = ?, tool_version = ?, "
            "ignored_count = ? WHERE run_id = ? AND name = ?",
            (status, error_reason, finding_count, tool_version, ignored_count, run_id, name))


def finish_run(run_id: int, outcome: str, reason: str | None = None) -> None:
    with db() as con:
        con.execute("UPDATE run SET state = 'finished', outcome = ?, outcome_reason = ?, finished_at = ? "
                    "WHERE id = ?", (outcome, reason, now(), run_id))


def save_findings(run_id: int, findings) -> None:
    """findings: assembly.Finding list. Writes no value: only category, statuses, fingerprint, byte ranges."""
    with db() as con:
        step_ids = {r["name"]: r["id"] for r in con.execute("SELECT id, name FROM step WHERE run_id = ?", (run_id,))}
        for f in findings:
            fid = con.execute(
                "INSERT INTO secret_finding (run_id, category, value_status, location_status, fingerprint) "
                "VALUES (?, ?, ?, ?, ?)", (run_id, f.category, f.value_status, f.location_status, f.fingerprint)).lastrowid
            con.executemany(
                "INSERT INTO detector_hit (finding_id, step_id, rule_id, native_category, byte_start, byte_end) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                [(fid, step_ids[h.detector], h.rule_id, h.native_category, h.byte_start, h.byte_end) for h in f.hits])


def save_components(run_id: int, components) -> None:
    """components: cve.Component list."""
    with db() as con:
        for c in components:
            cid = con.execute(
                "INSERT INTO sbom_component (run_id, name, version, bom_ref, check_status, reason, update_to, "
                "comes_with) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (run_id, c.name, c.version, c.bom_ref, c.check_status, c.reason, c.update_to, c.comes_with)).lastrowid
            con.executemany(
                "INSERT INTO cve_finding (run_id, component_id, cve_id, matching_tool, location_status, severity, epss, "
                "known_exploited, fixed_version) VALUES (?, ?, ?, 'grype', 'not_established', ?, ?, ?, ?)",
                [(run_id, cid, v.cve_id, v.severity, v.epss, v.known_exploited, v.fixed_version) for v in c.cves])


# --- reading: the JSON of docs/api-contract.md -------------------------------------------------

def get_steps(run_id: int, con: sqlite3.Connection | None = None) -> list[dict]:
    if con is None:
        with db() as c:
            return get_steps(run_id, c)
    rows = con.execute("SELECT name, status, error_reason, finding_count, tool_version, ignored_count FROM step "
                       "WHERE run_id = ? ORDER BY id", (run_id,)).fetchall()
    return [dict(r) for r in rows]


def _summary(row: sqlite3.Row, con) -> dict:
    run_id = row["id"]
    return {
        "id": run_id, "name": row["name"], "firmware_name": row["firmware_name"],
        "state": row["state"], "outcome": row["outcome"], "outcome_reason": row["outcome_reason"],
        "started_at": row["started_at"], "finished_at": row["finished_at"],
        "steps": [{k: s[k] for k in ("name", "status", "finding_count", "ignored_count", "error_reason")}
                  for s in get_steps(run_id, con)],
        "sbom_check": _sbom_check(row),
        "secret_count": con.execute("SELECT COUNT(*) FROM secret_finding WHERE run_id = ?", (run_id,)).fetchone()[0],
        "cve_count": con.execute("SELECT COUNT(*) FROM cve_finding WHERE run_id = ?", (run_id,)).fetchone()[0],
    }


def _sbom_check(row: sqlite3.Row) -> dict | None:
    """The firmware-SBOM check of the run; None for a run made before the check existed."""
    if row["sbom_check_status"] is None:
        return None
    return {"status": row["sbom_check_status"], "basis": row["sbom_check_basis"], "reason": row["sbom_check_reason"]}


def get_sbom_check(run_id: int) -> dict | None:
    with db() as con:
        row = con.execute("SELECT sbom_check_status, sbom_check_basis, sbom_check_reason FROM run WHERE id = ?",
                          (run_id,)).fetchone()
    return _sbom_check(row) if row else None


def list_runs() -> list[dict]:
    """The short list for the Start screen: no findings, newest first."""
    with db() as con:
        return [_summary(r, con) for r in con.execute("SELECT * FROM run ORDER BY id DESC").fetchall()]


def get_run(run_id: int) -> dict | None:
    with db() as con:
        row = con.execute("SELECT * FROM run WHERE id = ?", (run_id,)).fetchone()
        if row is None:
            return None
        run = _summary(row, con)
        del run["secret_count"], run["cve_count"]
        run.update({
            "firmware_sha256": row["firmware_sha256"], "sbom_sha256": row["sbom_sha256"],
            "provenance": {
                "tool_versions": json.loads(row["tool_versions"] or "{}"),
                "rule_set_version": row["rule_set_version"],
                "cve_snapshot": row["cve_snapshot"],
                "step_settings": json.loads(row["step_settings"] or "{}"),
            },
            "secrets": _secrets(run_id, con),
            "components": [dict(r) for r in con.execute(
                "SELECT id, name, version, check_status, reason, update_to, comes_with FROM sbom_component "
                "WHERE run_id = ? ORDER BY id", (run_id,))],
            "cves": [_cve(r) for r in con.execute(
                "SELECT f.id, f.component_id, c.name AS component, c.version, f.cve_id, f.matching_tool, "
                "f.location_status, f.severity, f.epss, f.known_exploited, f.fixed_version "
                "FROM cve_finding f JOIN sbom_component c ON c.id = f.component_id "
                "WHERE f.run_id = ? ORDER BY c.id, f.id", (run_id,))],
        })
    return run


def _cve(row: sqlite3.Row) -> dict:
    exploited = row["known_exploited"]
    return {**dict(row), "known_exploited": None if exploited is None else bool(exploited)}


def _secrets(run_id: int, con) -> list[dict]:
    out = []
    for f in con.execute("SELECT id, category, value_status, location_status FROM secret_finding "
                         "WHERE run_id = ? ORDER BY id", (run_id,)).fetchall():
        hits = con.execute(
            "SELECT s.name AS detector, h.rule_id, h.native_category, h.byte_start, h.byte_end FROM detector_hit h "
            "JOIN step s ON s.id = h.step_id WHERE h.finding_id = ? ORDER BY h.step_id, h.id", (f["id"],)).fetchall()
        out.append({**dict(f), "hits": [dict(h) for h in hits]})
    return out
