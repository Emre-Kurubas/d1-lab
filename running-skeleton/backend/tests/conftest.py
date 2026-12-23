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


def esp_image(project: str = "lab-fw", version: str = "1.0.0", idf: str = "v5.5.6", *strings: str) -> bytes:
    """A fake ESP32 image that starts like an ESP-IDF one: image header, segment header, then the app
    description (esp_app_desc_t) with the given project name, version and ESP-IDF version."""
    desc = bytearray(256)
    desc[0:4] = (0xABCD5432).to_bytes(4, "little")
    for offset, text in ((16, version), (48, project), (112, idf)):
        desc[offset:offset + len(text)] = text.encode()
    return bytes([0xE9]) + bytes(23) + bytes(8) + bytes(desc) + firmware(*strings)[1:]


def cyclonedx(*, image_sha256: str | list[str] | None = None, name: str | None = "project-lab-fw",
              bom_ref: str | None = "PROJECT-lab-fw", version: str | None = "1.0.0", idf: str | None = "5.5.6",
              components: list | None = None) -> dict:
    """A CycloneDX SBOM shaped like esp-idf-sbom's, optionally naming the image's SHA-256 (or several)."""
    main = {"type": "application"}
    if bom_ref:
        main["bom-ref"] = bom_ref
    if name:
        main["name"] = name
    if version:
        main["version"] = version
    if image_sha256 is not None:
        values = image_sha256 if isinstance(image_sha256, list) else [image_sha256]
        main["hashes"] = [{"alg": "SHA-256", "content": v} for v in values]
    comps = list(components or [])
    if idf:
        comps.insert(0, {"type": "framework", "bom-ref": "FRAMEWORK-esp-idf", "name": "esp-idf", "version": idf})
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {"component": main}, "components": comps}
