"""Run the tool on published firmware and compare the secrets with a reviewed list.

    python ../firmware/real/check.py            (from backend/, in its virtual environment)
    python ../firmware/real/check.py --only wled openmqttgateway

The images are downloaded once into cache/ (not in Git) and checked against the SHA-256 in
manifest.json. Every analysis runs through the command line, in a temporary data folder: the runs
of the app are not touched. The projects publish no SBOM, so only the secret steps are checked: the
SBOM given here names another image, and the tool then skips CVE matching.
Exit code: 0 = as reviewed, 1 = something differs, 2 = an image could not be downloaded or verified.
"""
import argparse
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
BACKEND = HERE.parents[1] / "backend"
CACHE = HERE / "cache"
OTHER_SBOM = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": [],
              "metadata": {"component": {"type": "firmware", "name": "not-this-image",
                                         "hashes": [{"alg": "SHA-256", "content": "0" * 64}]}}}


def fetch(entry: dict) -> Path:
    path = CACHE / f"{entry['id']}.bin"
    if not path.exists():
        CACHE.mkdir(exist_ok=True)
        with urllib.request.urlopen(entry["url"], timeout=60) as answer:
            data = answer.read()
        path.with_suffix(".part").write_bytes(data)
        path.with_suffix(".part").replace(path)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if digest != entry["sha256"]:
        raise ValueError(f"SHA-256 is {digest}, the manifest says {entry['sha256']}")
    return path


def analyse(image: Path, data_dir: Path) -> dict:
    data_dir.mkdir()
    sbom = data_dir / "other.cdx.json"
    sbom.write_text(json.dumps(OTHER_SBOM), encoding="utf-8")
    proc = subprocess.run([sys.executable, "-m", "app.cli", "analyze", str(image), "--sbom", str(sbom)], cwd=BACKEND,
                          env={**os.environ, "FWSEC_DATA_DIR": str(data_dir)}, capture_output=True, text=True,
                          encoding="utf-8", errors="replace")
    if proc.returncode == 2:
        raise RuntimeError(proc.stderr.strip())
    con = sqlite3.connect(data_dir / "runs.db")
    try:
        steps = {name: (status, ignored) for name, status, ignored in
                 con.execute("SELECT name, status, ignored_count FROM step")}
        ranges = con.execute("SELECT f.id, f.category, MIN(h.byte_start), MAX(h.byte_end) FROM secret_finding f "
                             "JOIN detector_hit h ON h.finding_id = f.id GROUP BY f.id ORDER BY 3").fetchall()
    finally:
        con.close()
    return {"steps": steps, "findings": ranges}


def compare(entry: dict, result: dict, image: bytes) -> list[str]:
    """What differs from the reviewed list. Findings are compared by category and place in the image."""
    problems = [f"step {n} is {result['steps'][n][0]}" for n in ("extraction", "custom_scanner", "gitleaks",
                                                                 "trufflehog", "assembly")
                if result["steps"][n][0] != "succeeded"]
    expected = Counter((f["category"], f["byte_start"]) for f in entry["findings"])
    found = Counter((category, start) for _, category, start, _ in result["findings"])
    problems += [f"new finding: {c} at byte {s} - review it" for c, s in (found - expected).elements()]
    problems += [f"no longer found: {c} at byte {s}" for c, s in (expected - found).elements()]
    for miss in entry["known_misses"]:
        at = image.find(miss["text"].encode())
        if at == -1:
            problems.append(f"known miss '{miss['text']}' is not in the image: check the manifest")
        elif any(start is not None and start < at + len(miss["text"]) and at < end
                 for _, _, start, end in result["findings"]):
            problems.append(f"known miss '{miss['text']}' is found now: move it to findings")
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--only", nargs="+", metavar="ID", help="check only these images")
    args = parser.parse_args()
    entries = json.loads((HERE / "manifest.json").read_text(encoding="utf-8"))["images"]
    if args.only:
        unknown = set(args.only) - {e["id"] for e in entries}
        if unknown:
            parser.error("not in the manifest: " + ", ".join(sorted(unknown)))
        entries = [e for e in entries if e["id"] in args.only]

    with tempfile.TemporaryDirectory(prefix="fwsec-real-", ignore_cleanup_errors=True) as tmp:
        def one(entry):
            try:
                image = fetch(entry)
            except (OSError, ValueError) as exc:
                return 2, f"{entry['id']}: not checked: {exc}"
            try:
                result = analyse(image, Path(tmp) / entry["id"])
            except RuntimeError as exc:
                return 1, f"{entry['id']}: DIFFERS\n    {exc}"
            problems = compare(entry, result, image.read_bytes())
            ignored = sum(i or 0 for _, i in result["steps"].values())
            line = (f"{entry['id']}: {'DIFFERS' if problems else 'as reviewed'} | findings {len(result['findings'])}, "
                    f"ignored hits {ignored}, known misses {len(entry['known_misses'])}")
            return int(bool(problems)), "\n    ".join([line, *problems])

        with ThreadPoolExecutor(4) as pool:
            answers = list(pool.map(one, entries))
    print("\n".join(text for _, text in answers))
    return max(code for code, _ in answers)


if __name__ == "__main__":
    sys.exit(main())
