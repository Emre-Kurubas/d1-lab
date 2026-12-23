"""After the build: check the planted items in the image and bind the answer key to it.

    python3 finalize_answer_key.py --bin build/lab-fw.bin --sbom build/lab-fw.cdx.json [--variant clean]

1. The image is an ESP32 application image (first byte 0xE9).
2. Every planted secret is visible to the tool: its lines appear, whole, in the text that the
   tool's extraction (printable runs of 6 or more, like `strings -n 6`) gets from the image.
   In the clean variant it is the reverse: none of them may be anywhere in the image.
3. The negative control N1 is found too; its byte range goes into the key.
4. The SBOM is CycloneDX and holds every component of expected_cves.json, with a CPE or purl.
5. The SBOM gets the image's SHA-256 in metadata.component.hashes, so the tool can check that the
   two files belong together (backend/app/sbom_check.py). An SBOM that already names another
   image is refused: writing over it would turn a mismatched pair into a matching one.
6. The key gets the SHA-256 of image and SBOM, taken from the final files, and the expected CVEs.
   Image and stamped SBOM go to dist/ with a SHA256SUMS file: the pair to publish and to measure with.
   The clean variant's pair is lab-fw-clean.*, next to the other one.
Nothing here prints a secret value.
"""
import argparse
import hashlib
import json
import re
import shutil
import sys
from pathlib import Path

from gen_secrets import KEY_PATHS, generate

HERE = Path(__file__).resolve().parent
EXPECTED_CVES = HERE / "expected_cves.json"
DIST = HERE / "dist"
NAMES = {"planted": "lab-fw", "clean": "lab-fw-clean"}     # file names in dist/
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


def stamp(sbom: dict, image_sha256: str) -> None:
    """Name the image in the SBOM. Stamping the same image again changes nothing, hashes of other
    algorithms are kept, and an SBOM that names another image is refused."""
    component = sbom.setdefault("metadata", {}).setdefault("component", {})
    hashes = component.get("hashes") or []
    named = [str(h.get("content", "")).strip().lower() for h in hashes if str(h.get("alg", "")).upper() == "SHA-256"]
    if any(sha != image_sha256 for sha in named):
        fail("the SBOM already names a SHA-256 that is not this image's: use the SBOM of this build")
    if not named:
        component["hashes"] = [*hashes, {"alg": "SHA-256", "content": image_sha256}]


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--bin", type=Path, required=True)
    ap.add_argument("--sbom", type=Path, required=True)
    ap.add_argument("--variant", choices=KEY_PATHS, default="planted")
    args = ap.parse_args()

    key_path, name = KEY_PATHS[args.variant], NAMES[args.variant]
    key = json.loads(key_path.read_text(encoding="utf-8"))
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
    if args.variant == "clean":
        planted = generate()
        for item in ("wifi_pass", "device_key", "api_token"):
            lines = [x for x in planted[item].strip().split("\n") if not x.startswith("-----")]
            if any(x.encode("ascii") in image for x in lines):
                fail(f"the clean image holds the planted {item}: build it again from an empty BUILD_DIR")
        report.append("  no planted secret is in the image")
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

    # the SBOM names the image it describes; its own SHA-256 is taken after this, from the final file
    key["firmware_sha256"] = hashlib.sha256(image).hexdigest()
    stamp(sbom, key["firmware_sha256"])
    sbom_raw = (json.dumps(sbom, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    key["sbom_sha256"] = hashlib.sha256(sbom_raw).hexdigest()
    key["cves"] = [{k: c[k] for k in ("component", "version", "cve_id")} for c in expected]
    key_path.write_text(json.dumps(key, indent=2) + "\n", encoding="utf-8", newline="\n")

    DIST.mkdir(exist_ok=True)
    if args.bin.resolve() != (DIST / f"{name}.bin").resolve():    # finalizing dist/ itself again is fine
        shutil.copyfile(args.bin, DIST / f"{name}.bin")
    (DIST / f"{name}.cdx.json").write_bytes(sbom_raw)
    built = [DIST / f"{n}{ext}" for n in NAMES.values() for ext in (".bin", ".cdx.json")]
    (DIST / "SHA256SUMS").write_text("".join(f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.name}\n"
                                             for f in built if f.is_file()), encoding="ascii", newline="\n")
    print("planted items, as the tool will see them:")
    print("\n".join(report))
    print(f"SBOM: {len(components)} components; the {len(expected)} expected CVEs' components are in it")
    print(f"{name + '.bin':<22}{key['firmware_sha256']}  ({len(image)} bytes)")
    print(f"{name + '.cdx.json':<22}{key['sbom_sha256']}  (names the image's SHA-256)")
    print(f"wrote dist/ and {key_path.relative_to(HERE.parents[1])}")


if __name__ == "__main__":
    main()
