from __future__ import annotations

import json
import os
import urllib.request

AUDIT_URL = os.environ.get("AUDIT_URL", "http://audit:7100/records")
POLICY_VERSION = os.environ.get("POLICY_VERSION", "1.0.0")


def write(record: dict) -> bool:
    """Append one record. Returns False on failure so callers can fail closed."""
    body = json.dumps(record).encode()
    req = urllib.request.Request(AUDIT_URL, data=body, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=2) as resp:
            return resp.status == 201
    except OSError:
        return False
