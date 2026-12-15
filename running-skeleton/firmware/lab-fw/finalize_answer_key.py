"""After the build: check the planted items in the image and bind the answer key to it.

    python3 finalize_answer_key.py --bin build/lab-fw.bin --sbom build/lab-fw.cdx.json

1. The image is an ESP32 application image (first byte 0xE9).
2. Every planted secret is visible to the tool: its lines appear, whole, in the text that the
   tool's extraction (printable runs of 6 or more, like `strings -n 6`) gets from the image.
3. The negative control N1 is found too; its byte range goes into the key.
4. The SBOM is CycloneDX and holds every component of expected_cves.json, with a CPE or purl.
5. The key gets the SHA-256 of image and SBOM and the expected CVEs. Image and SBOM are copied to
   dist/ with a SHA256SUMS file: the pair to publish and to measure with.
Nothing here prints a secret value.
"""
import argparse
import hashlib
import json
import re
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
KEY_PATH = HERE.parents[1] / "backend" / "evaluator" / "keys" / "answer_key.v1.json"
EXPECTED_CVES = HERE / "expected_cves.json"
DIST = HERE / "dist"
# the same rule as backend/app/extraction.py
PRINTABLE = re.compile(rb"[\x20-\x7e\t]{6,}")


def fail(msg: str) -> None:
    sys.exit(f"finalize: {msg}")


def locate(value: str, runs: list[tuple[int, int, str]]) -> tuple[int, int] | None:
    """Byte range of `value` as the tool sees it: inside one text line, or as whole lines in a row."""
    lines = value.strip().split("\n")
    texts = [t for _, _, t in runs]
    if len(lines) == 1:
        for start, _, text in runs:
            i = text.find(lines[0])
            if i != -1:
                return start + i, start + i + len(lines[0])
        return None
    for i in range(len(texts) - len(lines) + 1):
        if texts[i:i + len(lines)] == lines:
            return runs[i][0], runs[i + len(lines) - 1][1]
    return None


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--bin", type=Path, required=True)
    ap.add_argument("--sbom", type=Path, required=True)
    args = ap.parse_args()

    key = json.loads(KEY_PATH.read_text(encoding="utf-8"))
    image, sbom_raw = args.bin.read_bytes(), args.sbom.read_bytes()
    if not image or image[0] != 0xE9:
        fail(f"{args.bin} is not an ESP32 application image (first byte is not 0xE9)")
    runs = [(m.start(), m.end(), m.group().decode("ascii")) for m in PRINTABLE.finditer(image)]

    report = []
    for s in key["secrets"]:
        where = locate(s["value"], runs)
        if where is None:
            fail(f"{s['key_id']} ({s['category']}) is not visible in the image's text: check gen_secrets.py and main.c")
        report.append(f"  {s['key_id']} {s['category']:<12} bytes {where[0]}–{where[1]}")
    cert = (HERE / "main" / "ca_cert.pem").read_text(encoding="ascii")
    for nc in key["negative_controls"]:
        where = locate(cert, runs)
        if where is None:
            fail(f"{nc['key_id']} is not visible in the image's text")
        nc["byte_start"], nc["byte_end"] = where
        report.append(f"  {nc['key_id']} {nc['kind']:<12} bytes {where[0]}–{where[1]} (negative control)")

    sbom = json.loads(sbom_raw)
    if sbom.get("bomFormat") != "CycloneDX":
        fail(f"{args.sbom} is not a CycloneDX document")
    components = {}

    def walk(items):
        for c in items or []:
            components[((c.get("name") or "").lower(), c.get("version"))] = c
            walk(c.get("components"))

    walk(sbom.get("components"))
    expected = json.loads(EXPECTED_CVES.read_text(encoding="utf-8"))["cves"]
    for c in expected:
        comp = components.get((c["component"].lower(), c["version"]))
        if comp is None:
            fail(f"the SBOM has no component {c['component']} {c['version']} (expected_cves.json)")
        if not (comp.get("cpe") or comp.get("purl")):
            fail(f"SBOM component {c['component']} {c['version']} has no CPE or purl: Grype cannot match it")

    key["firmware_sha256"] = hashlib.sha256(image).hexdigest()
    key["sbom_sha256"] = hashlib.sha256(sbom_raw).hexdigest()
    key["cves"] = [{k: c[k] for k in ("component", "version", "cve_id")} for c in expected]
    KEY_PATH.write_text(json.dumps(key, indent=2) + "\n", encoding="utf-8", newline="\n")

    DIST.mkdir(exist_ok=True)
    for src, name in ((args.bin, "lab-fw.bin"), (args.sbom, "lab-fw.cdx.json")):
        if src.resolve() != (DIST / name).resolve():    # finalizing dist/ itself again is fine
            shutil.copyfile(src, DIST / name)
    (DIST / "SHA256SUMS").write_text(f"{key['firmware_sha256']}  lab-fw.bin\n{key['sbom_sha256']}  lab-fw.cdx.json\n",
                                     encoding="ascii", newline="\n")
    print("planted items, as the tool will see them:")
    print("\n".join(report))
    print(f"SBOM: {len(components)} components; the {len(expected)} expected CVEs' components are in it")
    print(f"lab-fw.bin       {key['firmware_sha256']}  ({len(image)} bytes)")
    print(f"lab-fw.cdx.json  {key['sbom_sha256']}")
    print(f"wrote dist/ and {KEY_PATH.relative_to(HERE.parents[1])}")


if __name__ == "__main__":
    main()
