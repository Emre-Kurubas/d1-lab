"""TruffleHog adapter: its output is JSON Lines (one JSON object per line), not one JSON array.

--no-verification is required: with verification on, TruffleHog tries every key it finds against
the real service, which is a login attempt on someone else's account.
With --fail: exit code 0 = no results, 183 = results found, anything else = the step failed.
"""
import json
from pathlib import Path

from .. import tools
from ..tools import StepFailed
from .common import Hit, make_hit

VERSION_ARGS = ["--version"]


def scan(text_path: Path, work: Path, timeout: float) -> list[Hit]:
    exe = tools.require("trufflehog")
    proc = tools.run([exe, "filesystem", str(text_path), "--json", "--no-verification", "--no-update", "--fail"],
                     timeout)
    # raw tool output can contain secret values: it stays in the run's work area, never in a log
    (work / "trufflehog.jsonl").write_text(proc.stdout, encoding="utf-8")
    (work / "trufflehog.log").write_text(proc.stderr, encoding="utf-8")
    if proc.returncode not in (0, 183):
        raise StepFailed(f"trufflehog exited with code {proc.returncode}")
    return parse(proc.stdout)


def parse(jsonl: str) -> list[Hit]:
    hits = []
    for n, line in enumerate(jsonl.splitlines(), 1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
            first = int(record["SourceMetadata"]["Data"]["Filesystem"]["line"])
            hits.append(make_hit("trufflehog", str(record["DetectorName"]), record.get("Raw"), first))
        except (KeyError, TypeError, ValueError):
            raise StepFailed(f"trufflehog output line {n} could not be read")
    return hits
