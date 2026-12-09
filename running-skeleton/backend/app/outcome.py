"""The run outcome from its step statuses (SDD 5.2, Table 15). A failed step is never "0 findings"."""

STEPS = ["extraction", "custom_scanner", "gitleaks", "trufflehog", "assembly", "cve_matching"]
DETECTORS = ["custom_scanner", "gitleaks", "trufflehog"]


def decide_outcome(steps: list[dict], unlocated: int = 0) -> tuple[str, str | None]:
    status = {s["name"]: s["status"] for s in steps}
    timed_out = [n for n in STEPS if status.get(n) == "timed_out"]
    if timed_out:
        return "timed_out", "time limit reached during: " + timed_out[0]
    detector_succeeded = any(status.get(d) == "succeeded" for d in DETECTORS)
    if not detector_succeeded and status.get("cve_matching") != "succeeded":
        return "failed", "no analysis step succeeded"
    assembly_status = status.get("assembly")
    if assembly_status == "failed" or (detector_succeeded and assembly_status != "succeeded"):
        return "failed", "assembly did not succeed"

    reasons = []
    not_ok = [n for n in STEPS if status.get(n) != "succeeded"]
    if not_ok:
        reasons.append("steps did not succeed: " + ", ".join(not_ok))
    # CVE matches are linked to their SBOM components. Locating those components
    # inside the firmware image is outside the Stage 1 outcome rules.
    if unlocated:
        reasons.append(f"secret findings without an established location: {unlocated}")
    if reasons:
        return "completed_with_partial_results", "; ".join(reasons)
    return "completed", None
