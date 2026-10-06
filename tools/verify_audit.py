"""Verify the audit hash chain and print a trial summary.

Usage (with the stack running):
    docker compose cp audit:/data/audit.db ./audit.db
    python tools/verify_audit.py audit.db

Exit code 1 if the chain is broken.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import sys
from collections import Counter

GENESIS = "0" * 64


def main(path: str) -> int:
    db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    prev = GENESIS
    actions: Counter[str] = Counter()
    reasons: Counter[str] = Counter()
    n = 0
    for seq, recorded_at, body, prev_hash, h in db.execute(
        "SELECT seq, recorded_at, body, prev_hash, hash FROM records ORDER BY seq"
    ):
        expected = hashlib.sha256(f"{prev}|{recorded_at}|{body}".encode()).hexdigest()
        if prev_hash != prev or h != expected:
            print(f"CHAIN BROKEN at seq={seq}")
            return 1
        prev = h
        rec = json.loads(body)
        actions[rec["action"]] += 1
        if "reason_code" in rec:
            reasons[rec["reason_code"]] += 1
        n += 1

    print(f"chain OK ({n} records)")
    for action, count in actions.most_common():
        print(f"  {action:18} {count}")
    if reasons:
        print("reject/stop reasons:")
        for reason, count in reasons.most_common():
            print(f"  {reason:18} {count}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "audit.db"))
