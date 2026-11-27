"""Run Store (SDD 4.10): the only module that touches the SQLite file and the work areas.

The skeleton keeps two of the thirteen tables of SDD Section 6: run and step.
"""
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

DATA_DIR = Path(os.environ.get("FWSEC_DATA_DIR", Path(__file__).resolve().parents[1] / "data"))
DB_PATH = DATA_DIR / "runs.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS run (
    id              INTEGER PRIMARY KEY,
    name            TEXT NOT NULL,
    state           TEXT NOT NULL,      -- in_progress, finished
    outcome         TEXT,               -- completed, completed_with_partial_results, failed, timed_out
    outcome_reason  TEXT,
    firmware_name   TEXT NOT NULL,
    firmware_sha256 TEXT NOT NULL,
    sbom_sha256     TEXT NOT NULL,
    started_at      TEXT NOT NULL,
    finished_at     TEXT
);
CREATE TABLE IF NOT EXISTS step (
    id            INTEGER PRIMARY KEY,
    run_id        INTEGER NOT NULL REFERENCES run(id) ON DELETE CASCADE,
    name          TEXT NOT NULL,        -- extraction, gitleaks, custom_scanner
    status        TEXT NOT NULL,        -- pending, running, succeeded, failed, timed_out, not_run
    error_reason  TEXT,
    finding_count INTEGER,              -- set only when the step succeeded; can be 0
    tool_version  TEXT
);
"""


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


def init() -> None:
    """Create the tables, and mark runs left in progress by a crash as failed (NFR-AVL-001)."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    with db() as con:
        con.executescript(SCHEMA)
        con.execute(
            "UPDATE run SET state = 'finished', outcome = 'failed', outcome_reason = 'interrupted', "
            "finished_at = ? WHERE state = 'in_progress'", (now(),))


def work_area(run_id: int) -> Path:
    path = DATA_DIR / "runs" / str(run_id)
    path.mkdir(parents=True, exist_ok=True)
    return path


def create_run(name: str, firmware_name: str, firmware_sha256: str, sbom_sha256: str, steps: list[str]) -> int:
    with db() as con:
        cur = con.execute(
            "INSERT INTO run (name, state, firmware_name, firmware_sha256, sbom_sha256, started_at) "
            "VALUES (?, 'in_progress', ?, ?, ?, ?)", (name, firmware_name, firmware_sha256, sbom_sha256, now()))
        run_id = cur.lastrowid
        con.executemany("INSERT INTO step (run_id, name, status) VALUES (?, ?, 'pending')",
                        [(run_id, s) for s in steps])
    return run_id


def set_step(run_id: int, name: str, status: str, *, error_reason: str | None = None,
             finding_count: int | None = None, tool_version: str | None = None) -> None:
    with db() as con:
        con.execute(
            "UPDATE step SET status = ?, error_reason = ?, finding_count = ?, tool_version = ? "
            "WHERE run_id = ? AND name = ?", (status, error_reason, finding_count, tool_version, run_id, name))


def finish_run(run_id: int, outcome: str, reason: str | None = None) -> None:
    with db() as con:
        con.execute("UPDATE run SET state = 'finished', outcome = ?, outcome_reason = ?, finished_at = ? "
                    "WHERE id = ?", (outcome, reason, now(), run_id))


def get_steps(run_id: int) -> list[dict]:
    with db() as con:
        rows = con.execute("SELECT name, status, error_reason, finding_count, tool_version FROM step "
                           "WHERE run_id = ? ORDER BY id", (run_id,)).fetchall()
    return [dict(r) for r in rows]


def get_run(run_id: int) -> dict | None:
    with db() as con:
        row = con.execute("SELECT * FROM run WHERE id = ?", (run_id,)).fetchone()
    if row is None:
        return None
    return {**dict(row), "steps": get_steps(run_id)}


def list_runs() -> list[dict]:
    with db() as con:
        ids = [r["id"] for r in con.execute("SELECT id FROM run ORDER BY id DESC")]
    return [get_run(i) for i in ids]
