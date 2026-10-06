"""Append-only local audit store.

- POST /records : validate against contracts/audit-record.schema.json, append.
- GET  /health
There is deliberately NO read/update/delete endpoint. Evaluation scripts read
the SQLite file from the volume directly (see tools/verify_audit.py).

Each row stores sha256(prev_hash + canonical_json), so editing or deleting a
row offline breaks the chain and verify_audit.py reports it.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import sqlite3
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

log = logging.getLogger("audit")

SCHEMA = json.loads(Path(os.environ.get("AUDIT_SCHEMA", "/contracts/audit-record.schema.json")).read_text())
VALIDATOR = Draft202012Validator(SCHEMA, format_checker=FormatChecker())
DB_PATH = os.environ.get("AUDIT_DB", "/data/audit.db")
GENESIS = "0" * 64

_lock = threading.Lock()
_db: sqlite3.Connection


def init_db() -> sqlite3.Connection:
    Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(DB_PATH, check_same_thread=False, isolation_level=None)
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS records (
            seq         INTEGER PRIMARY KEY AUTOINCREMENT,
            recorded_at TEXT NOT NULL,
            body        TEXT NOT NULL,
            prev_hash   TEXT NOT NULL,
            hash        TEXT NOT NULL
        );
        CREATE TRIGGER IF NOT EXISTS no_update BEFORE UPDATE ON records
            BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
        CREATE TRIGGER IF NOT EXISTS no_delete BEFORE DELETE ON records
            BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
        """
    )
    return db


def chain_hash(prev_hash: str, recorded_at: str, body: str) -> str:
    return hashlib.sha256(f"{prev_hash}|{recorded_at}|{body}".encode()).hexdigest()


def append(record: dict) -> int:
    body = json.dumps(record, sort_keys=True, separators=(",", ":"))
    recorded_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    with _lock:
        row = _db.execute("SELECT hash FROM records ORDER BY seq DESC LIMIT 1").fetchone()
        prev = row[0] if row else GENESIS
        h = chain_hash(prev, recorded_at, body)
        cur = _db.execute(
            "INSERT INTO records (recorded_at, body, prev_hash, hash) VALUES (?, ?, ?, ?)",
            (recorded_at, body, prev, h),
        )
        return cur.lastrowid


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path == "/health":
            return self._json(200, {"ok": True})
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:
        if self.path != "/records":
            return self._json(404, {"error": "not_found"})
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0 or length > 8192:
            return self._json(413, {"error": "bad_size"})
        try:
            record = json.loads(self.rfile.read(length))
        except json.JSONDecodeError:
            return self._json(400, {"error": "bad_json"})
        errors = sorted(VALIDATOR.iter_errors(record), key=lambda e: e.path)
        if errors:
            # Report the schema path, not the offending value: it may be sensitive.
            return self._json(422, {"error": "schema_violation", "at": list(errors[0].absolute_schema_path)})
        seq = append(record)
        self._json(201, {"seq": seq})

    def _json(self, status: int, body: dict) -> None:
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args) -> None:
        pass


def main() -> None:
    global _db
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    _db = init_db()
    port = int(os.environ.get("PORT", "7100"))
    log.info("audit listening on :%d, db=%s", port, DB_PATH)
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
