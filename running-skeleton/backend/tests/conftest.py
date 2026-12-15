"""Shared test setup. Every test session gets its own empty data folder, before the app is imported."""
import os
import tempfile
from pathlib import Path

os.environ["FWSEC_DATA_DIR"] = tempfile.mkdtemp(prefix="fwsec-test-")

import pytest  # noqa: E402 - the data folder must be set before the app is imported

from app import tools  # noqa: E402

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def no_tools(monkeypatch):
    """As on a machine without Gitleaks, TruffleHog and Grype."""
    monkeypatch.setattr(tools, "find", lambda _name: None)

# key-shaped test values are built at run time, so no file in the repository looks like a secret
PEM_KIND = "RSA " + "PRIVATE KEY"
PASSWORD = "Lab-491-" + "TestPass"
TOKEN = "ghp" + "_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
PEM = "\n".join(["-----BEGIN " + PEM_KIND + "-----", "QUJD" * 16, "REVG" * 16, "-----END " + PEM_KIND + "-----"])
CERT = "\n".join(["-----BEGIN CERTIFICATE-----", "R0hJ" * 16, "-----END CERTIFICATE-----"])


def firmware(*strings: str) -> bytes:
    """A fake ESP32 image (first byte 0xE9) holding the given strings between non-text bytes."""
    out = bytearray([0xE9]) + bytes(64)
    for s in strings:
        out += b"\x00" + s.encode() + b"\x00" + bytes(range(0x80, 0xA0))
    return bytes(out)
