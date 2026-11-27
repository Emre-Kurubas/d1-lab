"""Input Validation (SDD 4.3 / 5.3): decide whether a run may be created. A rejection creates nothing."""
import json

MAX_FIRMWARE_BYTES = 16 * 1024 * 1024   # placeholder until OI-15 fixes the real limit
ESP32_IMAGE_MAGIC = 0xE9                 # first byte of an ESP32 application image


class Rejected(Exception):
    """The input was refused; the message is shown to the Analyst."""


def validate(firmware: bytes, sbom: bytes) -> None:
    if not firmware:
        raise Rejected("the firmware file is empty.")
    if len(firmware) > MAX_FIRMWARE_BYTES:
        raise Rejected("the firmware file is larger than the limit.")
    if firmware[0] != ESP32_IMAGE_MAGIC:
        raise Rejected("the file is not a supported ESP32 image.")
    try:
        doc = json.loads(sbom)
    except (ValueError, UnicodeDecodeError):
        raise Rejected("the SBOM is not valid JSON.")
    if not isinstance(doc, dict) or doc.get("bomFormat") != "CycloneDX":
        raise Rejected("the SBOM is not a CycloneDX document.")
