"""Gitleaks adapter: one Hit per record of its JSON report.

Exit code 0 = no leaks, 2 = leaks found (we pass --exit-code 2), anything else = the step failed.
"""
import json
from pathlib import Path

from .. import tools
from ..tools import StepFailed
from .common import Hit, make_hit

VERSION_ARGS = ["version"]


def scan(text_path: Path, work: Path, timeout: float) -> list[Hit]:
    exe = tools.require("gitleaks")
    report = work / "gitleaks.json"
    proc = tools.run([exe, "dir", str(text_path), "--report-format", "json", "--report-path", str(report),
                      "--exit-code", "2", "--no-banner", "--no-color"], timeout)
    # raw tool output can contain secret values: it stays in the run's work area, never in a log
    (work / "gitleaks.output.txt").write_text(proc.stdout + proc.stderr, encoding="utf-8")
    if proc.returncode not in (0, 2):
        raise StepFailed(f"gitleaks exited with code {proc.returncode}")
    try:
        records = json.loads(report.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise StepFailed("gitleaks report could not be read")
    if not isinstance(records, list):
        raise StepFailed("gitleaks report has an unexpected format")
    return [to_hit(r, n) for n, r in enumerate(records, 1)]


def to_hit(record: dict, n: int = 1) -> Hit:
    """A record that cannot be turned into a Hit fails the whole step (FR-RUN-008..010)."""
    try:
        return make_hit("gitleaks", str(record["RuleID"]), record.get("Secret"),
                        int(record["StartLine"]), int(record["EndLine"]))
    except (KeyError, TypeError, ValueError):
        raise StepFailed(f"gitleaks report record {n} could not be read")
