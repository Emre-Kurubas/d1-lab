"""Background runs (SDD Module 2): POST answers 202 at once, the analysis runs in a thread.

Only one run at a time: a second request while one is running gets 409 and creates nothing.
The lock lives in this process, so uvicorn must run with a single worker (its default).
"""
import os
import threading
import time
from pathlib import Path

from . import pipeline, store

RUN_TIME_LIMIT_S = int(os.environ.get("FWSEC_RUN_TIME_LIMIT_S", "600"))
_active = threading.Lock()


class Busy(Exception):
    """Another analysis is running."""


def reserve() -> None:
    """Take the single run slot before anything is created, or raise Busy."""
    if not _active.acquire(blocking=False):
        raise Busy()


def release() -> None:
    _active.release()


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
