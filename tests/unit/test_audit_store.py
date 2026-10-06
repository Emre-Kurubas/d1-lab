"""Append-only + hash-chain behaviour of the audit store (Person B)."""

import importlib
import os
import sqlite3
import subprocess
import sys

import pytest

from tests.conftest import CONTRACTS, REPO

RECORD = {
    "source_label": "collector",
    "action": "event_accepted",
    "outcome": "valid",
    "versions": {"schema_version": "1.0.0", "redaction_version": "1.0.0", "policy_version": "1.0.0"},
    "correlation": {"event_id": "6f1c1b7e-3f5a-4c1e-9a43-0c7e2b9d1a10"},
}


@pytest.fixture
def store(tmp_path, monkeypatch):
    monkeypatch.setenv("AUDIT_SCHEMA", str(CONTRACTS / "audit-record.schema.json"))
    monkeypatch.setenv("AUDIT_DB", str(tmp_path / "audit.db"))
    mod = importlib.reload(importlib.import_module("audit.__main__"))
    mod._db = mod.init_db()
    return mod, tmp_path / "audit.db"


def test_update_and_delete_are_blocked(store):
    mod, _ = store
    mod.append(RECORD)
    with pytest.raises(sqlite3.IntegrityError):
        mod._db.execute("UPDATE records SET body = '{}'")
    with pytest.raises(sqlite3.IntegrityError):
        mod._db.execute("DELETE FROM records")


def test_verify_detects_tampering(store):
    mod, db_path = store
    for _ in range(3):
        mod.append(RECORD)
    verify = [sys.executable, str(REPO / "tools" / "verify_audit.py"), str(db_path)]
    assert subprocess.run(verify, capture_output=True).returncode == 0

    # Tamper offline: drop the triggers the way an attacker with file access could.
    mod._db.execute("DROP TRIGGER no_update")
    mod._db.execute("UPDATE records SET body = replace(body, 'valid', 'invalid') WHERE seq = 2")
    result = subprocess.run(verify, capture_output=True, text=True)
    assert result.returncode == 1 and "seq=2" in result.stdout


def test_sample_records_match_schema(audit_validator):
    assert audit_validator.is_valid(RECORD)
    leaky = {**RECORD, "raw_payload": "ssid=CANARY"}
    assert not audit_validator.is_valid(leaky)
