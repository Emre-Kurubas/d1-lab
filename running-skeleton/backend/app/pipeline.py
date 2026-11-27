"""Run Orchestrator (SDD 4.4 / 5.4) with three steps: text extraction, Gitleaks and the custom scanner.

Secret values are never stored: each detector step records only how many findings it had.
"""
import json
import re
import shutil
import subprocess
from pathlib import Path

from . import store

STEPS = ["extraction", "gitleaks", "custom_scanner"]
DETECTORS = ["gitleaks", "custom_scanner"]

# printable ASCII runs of 6+ characters, like `strings -n 6`
_PRINTABLE = re.compile(rb"[\x20-\x7e\t]{6,}")
# custom scanner rule CS-PEM-01: the first line of a PEM private key (not a certificate)
_CS_PEM_01 = re.compile(r"^-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----$")


class StepFailed(Exception):
    """A step did not succeed. Its results are missing, never zero."""


def extract_text(image: bytes, work: Path) -> tuple[Path, int]:
    """Write the text artefact and its source map (line n -> byte range of line n)."""
    text_lines, map_lines = [], []
    for m in _PRINTABLE.finditer(image):
        text_lines.append(m.group().decode("ascii"))
        map_lines.append(f"{m.start()} {m.end()}")
    text_path = work / "text.txt"
    text_path.write_text("\n".join(text_lines) + "\n", encoding="ascii")
    (work / "source_map.txt").write_text("\n".join(map_lines) + "\n", encoding="ascii")
    return text_path, len(text_lines)


def run_gitleaks(text_path: Path, work: Path) -> tuple[int, str]:
    """Gitleaks adapter: exit code 0 = no leaks, 2 = leaks found, anything else = failure."""
    exe = shutil.which("gitleaks")
    if exe is None:
        raise StepFailed("gitleaks is not installed")
    version = subprocess.run([exe, "version"], capture_output=True, text=True, timeout=30).stdout.strip()
    report = work / "gitleaks.json"
    proc = subprocess.run(
        [exe, "dir", str(text_path), "--report-format", "json", "--report-path", str(report),
         "--exit-code", "2", "--no-banner"],
        capture_output=True, text=True, timeout=300)
    # raw tool output can contain secret values: it stays in the work area, never in the log
    (work / "gitleaks.output.txt").write_text(proc.stdout + proc.stderr, encoding="utf-8")
    if proc.returncode not in (0, 2):
        raise StepFailed(f"gitleaks exited with code {proc.returncode}")
    try:
        findings = json.loads(report.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise StepFailed("gitleaks report could not be read")
    if not isinstance(findings, list):
        raise StepFailed("gitleaks report has an unexpected format")
    return len(findings), version


def run_custom_scanner(text_path: Path) -> int:
    lines = text_path.read_text(encoding="ascii").splitlines()
    return sum(1 for line in lines if _CS_PEM_01.match(line.strip()))


def decide_outcome(steps: list[dict]) -> tuple[str, str | None]:
    """SDD Table 15, without the time limit (the skeleton has none)."""
    status = {s["name"]: s["status"] for s in steps}
    not_ok = [n for n in STEPS if status[n] != "succeeded"]
    if all(status[d] != "succeeded" for d in DETECTORS):
        return "failed", "no detector step succeeded"
    if not_ok:
        return "completed_with_partial_results", "did not succeed: " + ", ".join(not_ok)
    return "completed", None


def run_analysis(run_id: int, work: Path) -> None:
    image = (work / "firmware.bin").read_bytes()

    store.set_step(run_id, "extraction", "running")
    try:
        text_path, n_lines = extract_text(image, work)
        store.set_step(run_id, "extraction", "succeeded", finding_count=n_lines)
    except Exception as exc:  # noqa: BLE001 - any failure here means "failed", never "empty"
        store.set_step(run_id, "extraction", "failed", error_reason=str(exc)[:200])
        for d in DETECTORS:
            store.set_step(run_id, d, "not_run")
        text_path = None

    if text_path is not None:
        store.set_step(run_id, "gitleaks", "running")
        try:
            count, version = run_gitleaks(text_path, work)
            store.set_step(run_id, "gitleaks", "succeeded", finding_count=count, tool_version=version)
        except Exception as exc:  # noqa: BLE001 - e.g. the tool cannot be started: "failed", never "empty"
            store.set_step(run_id, "gitleaks", "failed", error_reason=str(exc)[:200])

        store.set_step(run_id, "custom_scanner", "running")
        try:
            store.set_step(run_id, "custom_scanner", "succeeded",
                           finding_count=run_custom_scanner(text_path), tool_version="rule set 0.1")
        except Exception as exc:  # noqa: BLE001
            store.set_step(run_id, "custom_scanner", "failed", error_reason=str(exc)[:200])

    outcome, reason = decide_outcome(store.get_steps(run_id))
    store.finish_run(run_id, outcome, reason)
