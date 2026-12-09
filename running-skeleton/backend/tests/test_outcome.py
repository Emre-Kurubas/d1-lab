"""Run outcome from step statuses (SDD Table 15)."""
from app.outcome import STEPS, decide_outcome


def steps(**status):
    return [{"name": n, "status": status.get(n, "succeeded")} for n in STEPS]


def test_all_succeeded_is_completed():
    assert decide_outcome(steps()) == ("completed", None)


def test_one_detector_down_is_partial_not_failed():
    assert decide_outcome(steps(trufflehog="failed")) == ("completed_with_partial_results", "did not succeed: trufflehog")


def test_cve_matching_down_is_partial():
    assert decide_outcome(steps(cve_matching="failed"))[0] == "completed_with_partial_results"


def test_no_detector_succeeded_is_failed():
    s = steps(extraction="failed", custom_scanner="not_run", gitleaks="not_run", trufflehog="not_run", assembly="not_run")
    assert decide_outcome(s) == ("failed", "no detector step succeeded")


def test_assembly_failed_is_failed():
    assert decide_outcome(steps(assembly="failed")) == ("failed", "assembly did not succeed")


def test_time_limit_wins():
    s = steps(trufflehog="timed_out", assembly="timed_out", cve_matching="timed_out")
    assert decide_outcome(s) == ("timed_out", "time limit reached during: trufflehog")
