"""Firmware-SBOM consistency check: does this SBOM belong to this firmware image?

    verified    The SBOM names this image's SHA-256 (CycloneDX metadata.component.hashes, written by
                the build). That links the two files. It does not show that the SBOM's component
                list is complete or correct.
    mismatch    The SBOM names another image's SHA-256. Or, when it names no usable SHA-256: a project
                name, version or ESP-IDF version that both files give, and give in the same form,
                differs.
    unverified  Anything else: no usable SHA-256 and no difference found. Not a claim that the
                files differ.

A matching name and version never make a pair verified: two builds of one project share them.
The identity comparison knows the naming of esp-idf-sbom only. An SBOM from another tool that spells
the project name or version differently is reported as a mismatch.
On a mismatch the pipeline does not attribute the SBOM's CVEs to the image (cve_matching does not
run). The check never rejects a run: the secret analysis of the image is still worth having.
"""
import re
from dataclasses import dataclass

# ESP-IDF writes esp_app_desc_t at the start of the first segment: after the 24-byte image
# header and the 8-byte segment header.
APP_DESC_OFFSET = 24 + 8
APP_DESC_MAGIC = 0xABCD5432
_VERSION, _PROJECT, _IDF = (16, 32), (48, 32), (112, 32)   # (offset in the struct, size)

_SHA256 = re.compile(r"[0-9a-f]{64}")
_RELEASE = re.compile(r"v?(\d+\.\d+(?:\.\d+)?)")   # an ESP-IDF release, e.g. v5.5.6; not v5.5.6-dirty


@dataclass(frozen=True)
class SbomCheck:
    status: str   # verified | mismatch | unverified
    basis: str    # hash | identity | none
    reason: str


def app_description(firmware: bytes) -> dict | None:
    """Project name, version and ESP-IDF version from the image, or None if it has no app description.
    A field that is empty or not printable ASCII is None."""
    if len(firmware) < APP_DESC_OFFSET + _IDF[0] + _IDF[1]:
        return None
    if int.from_bytes(firmware[APP_DESC_OFFSET:APP_DESC_OFFSET + 4], "little") != APP_DESC_MAGIC:
        return None

    def field(where):
        start = APP_DESC_OFFSET + where[0]
        raw = firmware[start:start + where[1]].split(b"\0", 1)[0]
        text = raw.decode("ascii", errors="replace")
        return text if text.strip() and text.isprintable() and "\ufffd" not in text else None

    return {"project": field(_PROJECT), "version": field(_VERSION), "idf": field(_IDF)}


def _text(value) -> str | None:
    return value.strip() or None if isinstance(value, str) else None


def _main_component(sbom: dict) -> dict:
    metadata = sbom.get("metadata")
    component = metadata.get("component") if isinstance(metadata, dict) else None
    return component if isinstance(component, dict) else {}


def _declared_hashes(sbom: dict) -> tuple[set[str], int]:
    """The SHA-256 values the SBOM gives for the image it describes, and how many were not valid."""
    hashes = _main_component(sbom).get("hashes")
    valid, invalid = set(), 0
    for h in hashes if isinstance(hashes, list) else []:
        if not isinstance(h, dict) or str(h.get("alg", "")).upper() != "SHA-256":
            continue
        content = str(h.get("content", "")).strip().lower()
        if _SHA256.fullmatch(content):
            valid.add(content)
        else:
            invalid += 1
    return valid, invalid


def _sbom_identity(sbom: dict) -> dict:
    main = _main_component(sbom)
    project = _text(main.get("name"))
    # esp-idf-sbom names the project "project-<name>" with bom-ref "PROJECT-<name>"
    if project and str(main.get("bom-ref", "")).startswith("PROJECT-") and project.startswith("project-"):
        project = project[len("project-"):] or None
    idf = None
    components = sbom.get("components")
    for c in components if isinstance(components, list) else []:
        if isinstance(c, dict) and c.get("name") == "esp-idf":
            idf = _text(c.get("version"))
            break
    return {"project": project, "version": _text(main.get("version")), "idf": idf}


def _release(value: str | None) -> str | None:
    m = _RELEASE.fullmatch(value) if value else None
    return m.group(1) if m else None


def check(firmware: bytes, sbom: dict, firmware_sha256: str) -> SbomCheck:
    hashes, invalid = _declared_hashes(sbom)
    if len(hashes) == 1:
        declared = next(iter(hashes))
        if declared == firmware_sha256.lower():
            return SbomCheck("verified", "hash", "the SBOM names this image's SHA-256")
        return SbomCheck("mismatch", "hash", f"the SBOM was made for another image "
                                             f"(SBOM: {declared[:12]}…, this image: {firmware_sha256[:12]}…)")
    if len(hashes) > 1:
        no_hash = "the SBOM names several different SHA-256 values"
    elif invalid:
        no_hash = "the SBOM's SHA-256 for the image is not a valid hash"
    else:
        no_hash = "the SBOM names no SHA-256 for the image"

    image = app_description(firmware)
    if image is None:
        return SbomCheck("unverified", "none", f"{no_hash}; the image has no ESP-IDF app description to compare")
    theirs = _sbom_identity(sbom)
    # compare only what both files give, in the same form
    pairs = {"project name": (image["project"], theirs["project"]), "version": (image["version"], theirs["version"])}
    image_idf, sbom_idf = _release(image["idf"]), _release(theirs["idf"])
    if image_idf and sbom_idf:
        pairs["ESP-IDF version"] = (image_idf, sbom_idf)
    compared = {k: v for k, v in pairs.items() if v[0] and v[1]}
    # name the fields only: the reason goes to the API, the export and the command line, and the
    # values are free text from the two files
    differ = [f"{k} differs" for k, (a, b) in compared.items() if a != b]
    if differ:
        return SbomCheck("mismatch", "identity", f"{no_hash}; " + "; ".join(differ))
    if compared:
        names = list(compared)
        agree = names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]
        return SbomCheck("unverified", "identity", f"{no_hash}; the {agree} agree, which two builds can share")
    return SbomCheck("unverified", "none", f"{no_hash}; the files give nothing else to compare")
