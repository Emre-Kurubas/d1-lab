"""Command line (doc M2): analyse one firmware image without the UI, with the same code as the API.

    python -m app.cli analyze lab-fw.bin --sbom lab-fw.cdx.json

The run is stored like one started from the UI, so the Results screen and the evaluator see it.
Exit code: 0 = completed, 1 = finished with any other outcome, 2 = rejected (invalid input, or
another analysis is running). A rejected request creates no run.
"""
import argparse
import sys
import time
from pathlib import Path

from . import pipeline, runner, store
from .outcome import DETECTORS
from .validation import Rejected, validate

_UNIT = {"extraction": "lines", "custom_scanner": "hits", "gitleaks": "hits", "trufflehog": "hits",
         "assembly": "findings", "cve_matching": "CVE matches"}


def analyze(firmware: Path, sbom: Path) -> int:
    store.init(close_interrupted=False)    # the server may be running a run right now: leave it alone
    try:
        fw, sb = firmware.read_bytes(), sbom.read_bytes()
    except OSError as exc:
        print(f"Rejected: cannot read {exc.filename}. No run was created.", file=sys.stderr)
        return 2
    try:
        validate(fw, sb)
    except Rejected as exc:
        print(f"Rejected: {exc} No run was created.", file=sys.stderr)
        return 2
    busy = store.runs_in_progress()
    if busy:
        print(f"An analysis is already running (run {busy[0]}). No run was created.", file=sys.stderr)
        return 2

    run_id, work = runner.prepare(firmware.name, fw, sb)
    print(f"run {run_id}: analysing {firmware.name} ...", flush=True)
    try:
        pipeline.run_analysis(run_id, work, time.monotonic() + runner.RUN_TIME_LIMIT_S)
    except BaseException:   # Ctrl+C or a bug: never leave the run in progress
        store.mark_interrupted(run_id)
        raise
    run = store.get_run(run_id)
    print(summary(run))
    return 0 if run["outcome"] == "completed" else 1


def summary(run: dict) -> str:
    lines = [f"run {run['id']}: {run['outcome']}" + (f" ({run['outcome_reason']})" if run["outcome_reason"] else "")]
    check = run.get("sbom_check")
    lines.append(f"  sbom check       {check['status']:<11} {check['basis']}: {check['reason']}" if check
                 else "  sbom check       not checked (older run)")
    not_evaluated = sum(c["check_status"] == "not_evaluated" for c in run["components"])
    for s in run["steps"]:
        if s["status"] == "succeeded":
            detail = f"{s['finding_count']} {_UNIT.get(s['name'], '')}".rstrip()
            if s.get("ignored_count"):
                detail += f", {s['ignored_count']} ignored (no secret in them)"
            if s["name"] == "cve_matching" and not_evaluated:
                detail += f", {not_evaluated} component{'s' if not_evaluated != 1 else ''} not evaluated"
        else:
            detail = s["error_reason"] or ""
        lines.append(f"  {s['name']:<16} {s['status']:<11} {detail}".rstrip())
    # a step that did not succeed is "not checked", never zero (as on the Results screen)
    status = {s["name"]: s["status"] for s in run["steps"]}
    if status.get("assembly") == "succeeded":
        categories = ", ".join(s["category"] for s in run["secrets"]) or "none"
        secrets = f"{len(run['secrets'])} ({categories})"
    else:
        secrets = "unavailable" if any(status.get(d) == "succeeded" for d in DETECTORS) else "not checked"
    if status.get("cve_matching") == "succeeded":
        cves = str(len(run["cves"]))
    else:
        cves = "not checked (SBOM mismatch)" if check and check["status"] == "mismatch" else "not checked"
    lines.append(f"secrets: {secrets} | CVEs: {cves}")
    lines += _updates(run)
    lines.append(f"open it at http://127.0.0.1:8000 or GET /api/runs/{run['id']}")
    return "\n".join(lines)


def _updates(run: dict) -> list[str]:
    """Which component to update to which version, the most CVEs fixed first."""
    rows = []
    for c in run["components"]:
        if c["update_to"]:
            cves = [v for v in run["cves"] if v["component_id"] == c["id"]]
            rows.append((sum(v["fixed_version"] is not None for v in cves), len(cves), c))
    rows.sort(key=lambda r: -r[0])
    lines = [f"  update {c['name']} {c['version']} to {c['update_to']}: fixes {fixed} of its {total} CVEs"
             for fixed, total, c in rows]
    for c in run["components"]:
        if c["comes_with"] and c["check_status"] == "matched":
            total = sum(v["component_id"] == c["id"] for v in run["cves"])
            lines.append(f"  {c['name']} {c['version']} comes with {c['comes_with']}: update ESP-IDF, not {c['name']} "
                         f"alone ({total} CVE{'s' if total != 1 else ''})")
    return lines


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.cli", description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("analyze", help="analyse a firmware image and its SBOM, store the run")
    p.add_argument("firmware", type=Path, help="ESP32 application image (.bin)")
    p.add_argument("--sbom", type=Path, required=True, help="CycloneDX JSON SBOM of the image")
    args = parser.parse_args(argv)
    return analyze(args.firmware, args.sbom)


if __name__ == "__main__":
    sys.exit(main())
