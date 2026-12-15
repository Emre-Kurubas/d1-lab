"""The secret fingerprint: a deliberate copy of normalise() and fingerprint() in app/detectors/common.py.

The evaluator imports nothing from the pipeline (FR-MEA-003), so it carries its own copy.
tests/test_evaluator.py checks that both copies give the same fingerprint: change both or neither.
"""
import hashlib
import hmac


def normalise(value: str) -> str:
    if "PRIVATE KEY" in value:
        return "".join(value.split())      # tools differ in line breaks inside a PEM block
    return value.strip().strip("\"'")


def fingerprint(value: str, key: bytes) -> str:
    return hmac.new(key, normalise(value).encode(), hashlib.sha256).hexdigest()
