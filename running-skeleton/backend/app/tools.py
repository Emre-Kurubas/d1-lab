"""Where the external analysis tools are, and how to call them with the run's time limit."""
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

# scripts/install_tools.* put the pinned tools here, so no PATH change is needed
TOOLS_DIR = Path(os.environ.get("FWSEC_TOOLS_DIR", Path(__file__).resolve().parents[2] / "tools" / "bin"))


class StepFailed(Exception):
    """A step did not succeed. Its results are missing, never zero."""


class StepTimedOut(Exception):
    """The run's time limit ran out during this step."""


def find(name: str) -> str | None:
    exe = TOOLS_DIR / (name + (".exe" if sys.platform == "win32" else ""))
    if exe.is_file():
        return str(exe)
    return shutil.which(name)


def require(name: str) -> str:
    exe = find(name)
    if exe is None:
        raise StepFailed(f"{name} is not installed")
    return exe


def run(args: list[str], timeout: float, env: dict | None = None) -> subprocess.CompletedProcess:
    """Run a tool; a tool that cannot start is a failed step, running out of time a timed-out one."""
    if timeout <= 0:
        raise StepTimedOut()
    try:
        return subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace",
                              timeout=timeout, env={**os.environ, **(env or {})})
    except subprocess.TimeoutExpired:
        raise StepTimedOut()
    except OSError as exc:
        raise StepFailed(f"{Path(args[0]).stem} could not be started ({exc.__class__.__name__})")


_SEMVER = re.compile(r"\d+\.\d+\.\d+")


def version(name: str, args: list[str]) -> str | None:
    """The tool's version number, e.g. '8.21.2', or None when it is not installed."""
    exe = find(name)
    if exe is None:
        return None
    try:
        proc = subprocess.run([exe, *args], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    m = _SEMVER.search(proc.stdout + proc.stderr)
    return m.group() if m else None
