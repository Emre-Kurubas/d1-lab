"""firmware/real/check.py: the comparison with the reviewed list (the images themselves are not in Git)."""
import importlib.util
import json
import re
from pathlib import Path

REAL = Path(__file__).resolve().parents[2] / "firmware" / "real"
_spec = importlib.util.spec_from_file_location("real_check", REAL / "check.py")
check = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check)

STEPS = {n: ("succeeded", 0) for n in ("extraction", "custom_scanner", "gitleaks", "trufflehog", "assembly")}
IMAGE = b"\xe9" + bytes(9) + b"weak-default" + bytes(10)     # the text is at bytes 10 to 22


def entry(findings=(), misses=()):
    return {"findings": list(findings), "known_misses": list(misses)}


def test_same_findings_as_reviewed_is_no_problem():
    e = entry([{"category": "password", "byte_start": 10}])
    assert check.compare(e, {"steps": STEPS, "findings": [(1, "password", 10, 22)]}, IMAGE) == []


def test_new_and_lost_findings_are_reported():
    e = entry([{"category": "password", "byte_start": 10}])
    problems = check.compare(e, {"steps": STEPS, "findings": [(1, "api_key", 25, 30)]}, IMAGE)
    assert problems == ["new finding: api_key at byte 25 - review it", "no longer found: password at byte 10"]


def test_a_detector_that_did_not_run_is_a_problem_not_a_clean_result():
    steps = {**STEPS, "gitleaks": ("failed", None)}
    assert check.compare(entry(), {"steps": steps, "findings": []}, IMAGE) == ["step gitleaks is failed"]


def test_a_known_miss_that_is_found_now_must_be_moved():
    e = entry(misses=[{"text": "weak-default", "why": "test"}])
    assert check.compare(e, {"steps": STEPS, "findings": []}, IMAGE) == []
    [_, moved] = check.compare(e, {"steps": STEPS, "findings": [(1, "password", 10, 22)]}, IMAGE)
    assert "is found now" in moved


def test_manifest_pins_every_image():
    images = json.loads((REAL / "manifest.json").read_text(encoding="utf-8"))["images"]
    assert len({i["id"] for i in images}) == len(images) > 0
    for i in images:
        assert i["url"].startswith("https://") and re.fullmatch(r"[0-9a-f]{64}", i["sha256"]), i["id"]
