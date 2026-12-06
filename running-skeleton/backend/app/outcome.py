"""The run outcome from its step statuses (SDD 5.2, Table 15). A failed step is never "0 findings"."""

STEPS = ["extraction", "custom_scanner", "gitleaks", "trufflehog", "assembly", "cve_matching"]
DETECTORS = ["custom_scanner", "gitleaks", "trufflehog"]


def decide_outcome(steps: list[dict]) -> tuple[str, str | None]:
    status = {s["name"]: s["status"] for s in steps}
    timed_out = [n for n in STEPS if status.get(n) == "timed_out"]
    if timed_out:
        return "timed_out", "time limit reached during: " + timed_out[0]
    if all(status.get(d) != "succeeded" for d in DETECTORS):
        return "failed", "no detector step succeeded"
    if status.get("assembly") != "succeeded":
        return "failed", "assembly did not succeed"
    not_ok = [n for n in STEPS if status.get(n) != "succeeded"]
    if not_ok:
        return "completed_with_partial_results", "did not succeed: " + ", ".join(not_ok)
    return "completed", None
