"""Background runs (SDD Module 2): POST answers 202 at once, the analysis runs in a thread.

Only one run at a time: a second request while one is running gets 409 and creates nothing.
The lock lives in this process, so uvicorn must run with a single worker (its default). A run
started from the command line (app.cli) is seen through the database: it is in progress there.
"""
import hashlib
import json
import os
import threading
import time
from pathlib import Path

from . import pipeline, sbom_check, store
from .extraction import MIN_STRING_LENGTH
from .outcome import STEPS

RUN_TIME_LIMIT_S = int(os.environ.get("FWSEC_RUN_TIME_LIMIT_S", "600"))
_active = threading.Lock()


class Busy(Exception):
    """Another analysis is running."""


def reserve() -> None:
    """Take the single run slot before anything is created, or raise Busy."""
    if not _active.acquire(blocking=False):
        raise Busy()
    if store.runs_in_progress():   # e.g. one started with `python -m app.cli analyze`
        _active.release()
        raise Busy()


def release() -> None:
    _active.release()


def prepare(firmware_name: str | None, fw: bytes, sb: bytes) -> tuple[int, Path]:
    """Create the run record (in progress, all steps pending, the firmware-SBOM check done) and its
    work area holding the two input files. Call only after validation passed."""
    firmware_name = Path(firmware_name or "firmware.bin").name
    firmware_sha256 = hashlib.sha256(fw).hexdigest()
    run_id = store.create_run(
        name=Path(firmware_name).stem[:80],
        firmware_name=firmware_name[:255],
        firmware_sha256=firmware_sha256,
        sbom_sha256=hashlib.sha256(sb).hexdigest(),
        steps=STEPS,
        step_settings={"min_string_length": MIN_STRING_LENGTH, "run_time_limit_s": RUN_TIME_LIMIT_S},
        sbom_check=sbom_check.check(fw, json.loads(sb), firmware_sha256),
    )
    work = store.work_area(run_id)
    (work / "firmware.bin").write_bytes(fw)
    (work / "sbom.json").write_bytes(sb)
    return run_id, work


def start(run_id: int, work: Path) -> None:
    """Run the analysis in a background thread; the slot (taken with reserve) is freed when it ends."""
    deadline = time.monotonic() + RUN_TIME_LIMIT_S

    def job():
        try:
            pipeline.run_analysis(run_id, work, deadline)
        except Exception:  # noqa: BLE001 - never leave a run in progress
            store.finish_run(run_id, "failed", "internal error")
        finally:
            release()

    threading.Thread(target=job, name=f"run-{run_id}", daemon=True).start()
