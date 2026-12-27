"""Evaluator (doc M4): TP / FP / FN per detector and combined, negative control, CVE recall, repeats."""
import json
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from app import store
from app.assembly import assemble
from app.cve import Component, Cve
from app.detectors.common import fingerprint as pipeline_fingerprint
from app.detectors.common import make_hit
from app.outcome import STEPS
from conftest import CERT, PASSWORD, PEM, TOKEN
from evaluator import evaluate as ev
from evaluator.fingerprint import fingerprint as evaluator_fingerprint

BACKEND = Path(__file__).resolve().parents[1]
FW_SHA, SBOM_SHA = "a" * 64, "b" * 64
N1 = (5000, 5600)                 # where the negative control (a certificate) sits in the image


@pytest.fixture(autouse=True)
def tables():
    store.init()


def write_key(tmp_path, **changes) -> Path:
    key = {
        "version": "1.0", "firmware_sha256": FW_SHA, "sbom_sha256": SBOM_SHA, "text_fully_reviewed": False,
        "secrets": [{"key_id": "S1", "category": "password", "value": PASSWORD},
                    {"key_id": "S2", "category": "private_key", "value": PEM},
                    {"key_id": "S3", "category": "api_key", "value": TOKEN}],
        "negative_controls": [{"key_id": "N1", "kind": "certificate", "byte_start": N1[0], "byte_end": N1[1]}],
        "cves": [{"component": "zlib", "version": "1.2.12", "cve_id": "CVE-2022-37434"},
                 {"component": "cJSON", "version": "1.7.10", "cve_id": "CVE-2019-11834"}],
        "adjudications": [],
    }
    key.update(changes)
    path = tmp_path / "answer_key.json"
    path.write_text(json.dumps(key), encoding="utf-8")
    return path


def hit(detector: str, rule: str, value: str | None, start: int, end: int):
    h = make_hit(detector, rule, value, 1)
    h.byte_start, h.byte_end = start, end
    return h


def found_hits() -> list:
    """S1 and S2 by our rules, S2 and S3 by both tools, one unknown string, one hit inside N1."""
    return [
        hit("custom_scanner", "CS-PWD-01", PASSWORD, 100, 116),
        hit("custom_scanner", "CS-PEM-01", PEM, 200, 400),
        hit("gitleaks", "private-key", PEM, 200, 400),
        hit("trufflehog", "PrivateKey", PEM.replace("\n", "\n\n") + "\n", 200, 400),   # other line breaks
        hit("gitleaks", "github-pat", TOKEN, 500, 540),
        hit("trufflehog", "Github", TOKEN, 500, 540),
        hit("gitleaks", "generic-api-key", "build-7f3a9c2e1d", 900, 916),
        hit("gitleaks", "generic-api-key", CERT.split("\n")[1], N1[0] + 28, N1[0] + 92),
    ]


def make_run(*, outcome="completed", not_succeeded=(), fw=FW_SHA, tool_versions=None) -> int:
    run_id = store.create_run("lab-fw", "lab-fw.bin", fw, SBOM_SHA, STEPS,
                              {"min_string_length": 6, "run_time_limit_s": 600})
    store.set_run_provenance(run_id, tool_versions=tool_versions or {"gitleaks": "8.21.2"},
                             rule_set_version="0.2", cve_snapshot="schema v6.1.10, built 2026-12-06")
    for name in STEPS:
        if name in not_succeeded:
            store.set_step(run_id, name, "failed", error_reason="test")
        else:
            store.set_step(run_id, name, "succeeded", finding_count=0)
    store.save_findings(run_id, assemble([h for h in found_hits() if h.detector not in not_succeeded]))
    store.save_components(run_id, [Component("zlib", "1.2.12", "zlib", "matched", None, [Cve("CVE-2022-37434")]),
                                   Component("cJSON", "1.7.10", "cjson", "no_known_cve")])
    store.finish_run(run_id, outcome)
    return run_id


def evaluate(tmp_path, run_ids, adjudications=None, **key_changes) -> dict:
    return ev.evaluate(store.DATA_DIR, write_key(tmp_path, **key_changes), run_ids, adjudications)


def test_combined_and_per_detector_scores_negative_control_and_cve_recall(tmp_path):
    run_id = make_run()
    r = evaluate(tmp_path, [run_id])["results"][0]

    s = r["secrets"]
    assert (s["tp"], s["fp"], s["fn"], s["not_evaluated"]) == (3, 1, 0, 1)
    # one finding is not in the key and has no verdict: precision is a range, not a number
    assert (s["precision_min"], s["precision_max"], s["recall"]) == (0.6, 0.75, 1.0)
    d = r["detectors"]
    assert (d["custom_scanner"]["found"], d["custom_scanner"]["missed"], d["custom_scanner"]["fp"]) == (["S1", "S2"], ["S3"], 0)
    assert (d["gitleaks"]["found"], d["gitleaks"]["fp"], d["gitleaks"]["not_evaluated"]) == (["S2", "S3"], 1, 1)
    assert (d["trufflehog"]["found"], d["trufflehog"]["fp"], d["trufflehog"]["recall"]) == (["S2", "S3"], 0, 0.6667)
    assert r["negative_controls"]["N1"]["reported"] == [{"category": "api_key", "detectors": ["gitleaks"]}]
    assert r["cves"]["found"] == ["zlib 1.2.12 CVE-2022-37434"]
    assert (r["cves"]["missed"], r["cves"]["recall"]) == (["cJSON 1.7.10 CVE-2019-11834"], 0.5)
    assert [f["hits"][0]["byte_start"] for f in r["not_evaluated_findings"]] == [900]


def test_a_verdict_in_the_adjudications_file_turns_not_evaluated_into_a_false_alarm(tmp_path):
    run_id = make_run()
    adjudications = tmp_path / "adjudications.json"
    adjudications.write_text(json.dumps({"firmware_sha256": FW_SHA, "adjudications": [
        {"byte_start": 900, "byte_end": 916, "verdict": "not_secret", "by": "test", "note": "build id"}]}))
    result = evaluate(tmp_path, [run_id], adjudications)
    s = result["results"][0]["secrets"]
    assert (s["fp"], s["not_evaluated"], s["precision_min"], s["precision_max"]) == (2, 0, 0.6, 0.6)
    assert result["adjudications"]["count"] == 1 and len(result["adjudications"]["sha256"]) == 64

    adjudications.write_text(json.dumps({"firmware_sha256": "c" * 64, "adjudications": []}))
    with pytest.raises(ev.EvaluationError, match="another firmware image"):
        evaluate(tmp_path, [run_id], adjudications)


def test_when_the_whole_text_was_reviewed_every_unmatched_finding_is_a_false_alarm(tmp_path):
    s = evaluate(tmp_path, [make_run()], text_fully_reviewed=True)["results"][0]["secrets"]
    assert (s["fp"], s["not_evaluated"]) == (2, 0)


def test_a_key_without_secrets_counts_false_alarms_and_leaves_recall_not_evaluated(tmp_path):
    result = evaluate(tmp_path, [make_run()], secrets=[], text_fully_reviewed=True)
    s = result["results"][0]["secrets"]
    assert (s["tp"], s["fn"], s["recall"], s["missed"]) == (0, 0, None, [])
    assert s["fp"] == 5 and s["precision_max"] == 0            # every stored finding is a false alarm here
    text = ev.render(result)
    assert "FP 5" in text and "recall not evaluated: no secret in the answer key" in text


def test_a_detector_that_did_not_succeed_is_not_evaluated_never_zero(tmp_path):
    run_id = make_run(outcome="completed_with_partial_results", not_succeeded=("trufflehog", "cve_matching"))
    result = evaluate(tmp_path, [run_id])
    r = result["results"][0]
    assert r["detectors"]["trufflehog"] == {"status": "not_evaluated", "reason": "trufflehog step failed"}
    assert r["secrets"]["detectors_that_did_not_succeed"] == ["trufflehog"]
    assert r["cves"] == {"status": "not_evaluated", "reason": "cve_matching step failed"}
    assert result["runs"] == [{"id": run_id, "outcome": "completed_with_partial_results", "counted": False}]
    assert f"{'trufflehog':<21}not evaluated: trufflehog step failed" in ev.render(result)


def test_repeats_are_compared_and_identical_results_are_printed_once(tmp_path):
    a, b = make_run(), make_run()
    result = evaluate(tmp_path, [a, b])
    assert result["repeat_conditions"] == {"identical": True, "differences": {}}
    assert f"Run {a} (the same result in runs {b})" in ev.render(result)

    c = make_run(tool_versions={"gitleaks": "8.30.0"})
    rc = evaluate(tmp_path, [a, c])["repeat_conditions"]
    assert rc == {"identical": False, "differences": {"tool_versions": {a: '{"gitleaks": "8.21.2"}',
                                                                        c: '{"gitleaks": "8.30.0"}'}}}


def test_other_firmware_deleted_missing_and_unfinished_runs(tmp_path):
    other = make_run(fw="c" * 64)
    result = evaluate(tmp_path, [other])
    assert result["results"] == [] and result["runs"][0]["excluded"].startswith("firmware or SBOM differs")

    gone = make_run()
    store.delete_run(gone)
    assert evaluate(tmp_path, [gone])["deleted_run_ids"] == [gone]

    with pytest.raises(ev.EvaluationError, match="does not exist"):
        evaluate(tmp_path, [999999])
    running = store.create_run("lab-fw", "lab-fw.bin", FW_SHA, SBOM_SHA, STEPS, {})
    try:
        with pytest.raises(ev.EvaluationError, match="still running"):
            evaluate(tmp_path, [running])
    finally:
        store.finish_run(running, "failed", "test cleanup")


def test_command_line_prints_and_stores_the_result_without_any_value(tmp_path, capsys):
    run_id = make_run()
    key = write_key(tmp_path)
    assert ev.main(["--key", str(key), "--runs", str(run_id), "--data-dir", str(store.DATA_DIR)]) == 0
    out = capsys.readouterr().out
    assert "Secrets (combined)   TP 3  FP 1  FN 0" in out and "precision 0.60-0.75" in out
    assert "Negative control N1  reported as api_key by gitleaks: 1 FP" in out
    con = sqlite3.connect(store.DATA_DIR / "runs.db")
    try:
        row = con.execute("SELECT * FROM evaluation_result ORDER BY id DESC LIMIT 1").fetchone()
        dump = "\n".join(con.iterdump())
    finally:
        con.close()
    assert json.loads(row[7])["runs"][0]["id"] == run_id
    for value in (PASSWORD, TOKEN, "PRIVATE KEY"):
        assert value not in out and value not in dump


def test_bad_inputs_are_refused_with_a_reason(tmp_path, capsys):
    key = write_key(tmp_path, firmware_sha256=None)
    assert ev.main(["--key", str(key), "--runs", "1", "--data-dir", str(store.DATA_DIR)]) == 2
    assert "finalize_answer_key.py" in capsys.readouterr().err
    empty = tmp_path / "data"
    empty.mkdir()
    (empty / "runs.db").write_bytes(b"")
    with pytest.raises(ev.EvaluationError, match="fingerprint.key"):
        ev.evaluate(empty, write_key(tmp_path), [1])


@pytest.mark.parametrize("value", [PASSWORD, f'"{PASSWORD}"', PEM, PEM.replace("\n", "\r\n") + "\n", TOKEN])
def test_the_evaluator_fingerprint_equals_the_pipeline_fingerprint(value):
    expected = pipeline_fingerprint(value)          # also makes data/fingerprint.key on first use
    assert evaluator_fingerprint(value, (store.DATA_DIR / "fingerprint.key").read_bytes()) == expected


def test_the_evaluator_imports_nothing_from_the_pipeline():
    code = "import sys, evaluator.evaluate; print(sorted(m for m in sys.modules if m == 'app' or m.startswith('app.')))"
    out = subprocess.run([sys.executable, "-c", code], cwd=BACKEND, capture_output=True, text=True, check=True)
    assert out.stdout.strip() == "[]"
