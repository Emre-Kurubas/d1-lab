"""API tests: background runs, 202 / 409 / 422 / 404, no secret value anywhere, and the contract."""
import hashlib
import json
import sqlite3
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import cli, cve, extraction, pipeline, runner, store, tools
from app.cve import Component, Cve
from app.outcome import STEPS
from app.detectors.common import make_hit
from app.main import app
from conftest import CERT, PASSWORD, PEM, TOKEN, cyclonedx, esp_image, firmware

ROOT = Path(__file__).resolve().parents[2]
MOCK = ROOT / "frontend" / "src" / "mocks" / "run-finished.json"
EXPORT_MOCK = MOCK.with_name("run-export.json")
TEXT_MOCK = MOCK.with_name("run-text.json")
SBOM = json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [
    {"bom-ref": "zlib", "name": "zlib", "version": "1.2.12", "cpe": "cpe:2.3:a:zlib:zlib:1.2.12:*:*:*:*:*:*:*"},
    {"bom-ref": "lwip", "name": "lwip", "purl": "pkg:generic/lwip"}]}).encode()
FIRMWARE = firmware('{"wifi_ssid":"LabNet","wifi_pass":"' + PASSWORD + '"}', PEM,
                    "Authorization: Bearer " + TOKEN, CERT)


def client() -> TestClient:
    return TestClient(app, base_url="http://127.0.0.1")


def post(c, fw=FIRMWARE, sbom=SBOM, **kw):
    return c.post("/api/runs", files={"firmware": ("lab-fw.bin", fw), "sbom": ("lab-fw.cdx.json", sbom)}, **kw)


def wait_finished(c, run_id: int, timeout: float = 60) -> dict:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        run = c.get(f"/api/runs/{run_id}").json()
        if run["state"] == "finished":
            return run
        time.sleep(0.1)
    raise AssertionError("run did not finish")


def test_rejected_input_creates_no_run():
    with client() as c:
        before = len(c.get("/api/runs").json())
        r = post(c, fw=b"hello")
        assert r.status_code == 422
        assert "not a supported ESP32 image" in r.json()["detail"]
        assert len(c.get("/api/runs").json()) == before


def test_unknown_run_is_404():
    with client() as c:
        assert c.get("/api/runs/999999").status_code == 404
        assert c.get("/api/runs/999999/export").status_code == 404


def test_only_finished_runs_can_be_exported():
    with client() as c:
        run_id = store.create_run("x", "x.bin", "a", "b", ["extraction"], {})
        try:
            res = c.get(f"/api/runs/{run_id}/export")
            assert res.status_code == 409
            assert res.json()["detail"] == "The analysis is still running."
            assert "Content-Disposition" not in res.headers
        finally:
            store.finish_run(run_id, "failed", "interrupted")


def test_only_finished_runs_can_be_deleted():
    with client() as c:
        assert c.delete("/api/runs/999999").status_code == 404
        run_id = store.create_run("running", "x.bin", "a", "b", ["extraction"], {})
        try:
            assert c.delete(f"/api/runs/{run_id}").status_code == 409
            assert c.get(f"/api/runs/{run_id}").json()["state"] == "in_progress"
        finally:
            store.finish_run(run_id, "failed", "interrupted")


def test_delete_removes_selected_results_and_never_reuses_its_id(no_tools):
    with client() as c:
        other = store.create_run("other", "other.bin", "c", "d", ["extraction"], {})
        store.finish_run(other, "completed")   # a run in progress would make the POST below 409
        other_file = store.work_area(other) / "other.bin"
        other_file.write_bytes(b"keep")
        run_id = post(c).json()["run_id"]
        wait_finished(c, run_id)
        store.save_components(run_id, [Component("sample", "1.0", "sample", "matched", None, [Cve("CVE-2022-37434")])])
        run = c.get(f"/api/runs/{run_id}").json()
        hit_parent = run["secrets"][0]["id"]
        assert run["cves"] and run["secrets"][0]["hits"]
        work = store.DATA_DIR / "runs" / str(run_id)
        assert (work / "firmware.bin").exists()

        res = c.delete(f"/api/runs/{run_id}")
        assert res.status_code == 204 and not res.content
        assert c.get(f"/api/runs/{run_id}").status_code == 404
        assert c.get(f"/api/runs/{run_id}/export").status_code == 404
        assert not work.exists()
        assert c.get(f"/api/runs/{other}").status_code == 200
        assert other_file.read_bytes() == b"keep"
        with store.db() as con:
            for table in ("step", "secret_finding", "sbom_component", "cve_finding"):
                assert con.execute(f"SELECT 1 FROM {table} WHERE run_id = ?", (run_id,)).fetchone() is None
            assert con.execute("SELECT 1 FROM detector_hit WHERE finding_id = ?", (hit_parent,)).fetchone() is None
            assert con.execute("SELECT 1 FROM deleted_run WHERE id = ?", (run_id,)).fetchone() is not None
        following = store.create_run("following", "next.bin", "a", "b", ["extraction"], {})
        assert following > run_id
        store.finish_run(following, "failed", "interrupted")


def test_file_error_keeps_record_and_deletion_can_be_retried(monkeypatch):
    with client() as c:
        run_id = store.create_run("target", "x.bin", "a", "b", ["extraction"], {})
        work = store.work_area(run_id)
        first = work / "firmware.bin"
        first.write_bytes(b"test")
        second = work / "results.txt"
        second.write_text("synthetic", encoding="utf-8")
        store.finish_run(run_id, "completed")

        def partially_remove(path):
            assert path == work
            first.unlink()
            raise PermissionError("busy file")

        with monkeypatch.context() as patch:
            patch.setattr(store.shutil, "rmtree", partially_remove)
            res = c.delete(f"/api/runs/{run_id}")
            assert res.status_code == 500
            assert "The run was kept" in res.json()["detail"]
        assert run_id in [run["id"] for run in c.get("/api/runs").json()]
        assert not first.exists() and second.exists()
        assert c.delete(f"/api/runs/{run_id}").status_code == 204
        assert not work.exists()


def test_delete_refuses_a_work_folder_pointing_to_another_run():
    with client() as c:
        other = store.create_run("other", "other.bin", "c", "d", ["extraction"], {})
        other_work = store.work_area(other)
        other_file = other_work / "firmware.bin"
        other_file.write_bytes(b"keep")
        store.finish_run(other, "completed")
        target = store.create_run("target", "x.bin", "a", "b", ["extraction"], {})
        store.finish_run(target, "completed")
        target_work = other_work.with_name(str(target))
        try:
            if sys.platform == "win32":
                from _winapi import CreateJunction

                CreateJunction(str(other_work), str(target_work))
            else:
                target_work.symlink_to(other_work, target_is_directory=True)
        except (ImportError, OSError) as exc:
            pytest.skip(f"directory links are unavailable: {exc.__class__.__name__}")

        try:
            res = c.delete(f"/api/runs/{target}")
            assert res.status_code == 500
            assert res.json()["detail"] == "The run's folder points to another location. Nothing was deleted."
            assert c.get(f"/api/runs/{target}").status_code == 200
            assert c.get(f"/api/runs/{other}").status_code == 200
            assert other_file.read_bytes() == b"keep"
        finally:
            if sys.platform == "win32":
                try:
                    target_work.rmdir()
                except FileNotFoundError:
                    pass
            else:
                target_work.unlink(missing_ok=True)


def test_cross_origin_delete_is_refused():
    with client() as c:
        run_id = store.create_run("target", "x.bin", "a", "b", ["extraction"], {})
        store.finish_run(run_id, "completed")
        res = c.delete(f"/api/runs/{run_id}", headers={"Origin": "http://other.example"})
        assert res.status_code == 403
        assert c.get(f"/api/runs/{run_id}").status_code == 200


@pytest.mark.parametrize(("outcome", "reason"), [
    ("completed", None),
    ("completed_with_partial_results", "gitleaks is not installed"),
    ("failed", "interrupted"),
    ("timed_out", "run time limit reached"),
])
def test_export_preserves_finished_outcome(outcome, reason):
    with client() as c:
        run_id = store.create_run("x", "x.bin", "a", "b", ["extraction"], {})
        store.finish_run(run_id, outcome, reason)

        res = c.get(f"/api/runs/{run_id}/export")
        assert res.status_code == 200
        assert res.headers["Content-Type"] == "application/json"
        assert res.headers["Content-Disposition"] == f'attachment; filename="run-{run_id:04d}.json"'
        assert res.headers["Cache-Control"] == "no-store"
        assert '\n  "schema_version": 1,' in res.text
        export = res.json()
        assert export["schema_version"] == 1
        assert datetime.fromisoformat(export["exported_at"]).tzinfo == timezone.utc
        assert export["run"] == c.get(f"/api/runs/{run_id}").json()
        assert (export["run"]["outcome"], export["run"]["outcome_reason"]) == (outcome, reason)


def test_post_answers_202_at_once_and_the_run_finishes_in_the_background(no_tools):
    with client() as c:
        r = post(c)
        assert r.status_code == 202, r.text
        run_id = r.json()["run_id"]
        assert c.get(f"/api/runs/{run_id}").json()["state"] in ("in_progress", "finished")
        run = wait_finished(c, run_id)
        assert run["id"] in [x["id"] for x in c.get("/api/runs").json()]


def test_missing_tools_are_failed_steps_never_zero_findings(no_tools):
    with client() as c:
        run = wait_finished(c, post(c).json()["run_id"])
    steps = {s["name"]: s for s in run["steps"]}
    for name, tool in (("gitleaks", "gitleaks"), ("trufflehog", "trufflehog"), ("cve_matching", "grype")):
        assert steps[name]["status"] == "failed", name
        assert steps[name]["error_reason"] == f"{tool} is not installed"
        assert steps[name]["finding_count"] is None
    assert steps["custom_scanner"] == {**steps["custom_scanner"], "status": "succeeded", "finding_count": 2}
    assert steps["assembly"] == {**steps["assembly"], "status": "succeeded", "finding_count": 2}
    # hits the noise filter dropped: a number for a detector that ran, null for any other step
    assert steps["custom_scanner"]["ignored_count"] == 0
    assert all(steps[n]["ignored_count"] is None for n in ("extraction", "gitleaks", "assembly", "cve_matching"))
    assert run["outcome"] == "completed_with_partial_results"
    assert run["outcome_reason"] == "steps did not succeed: gitleaks, trufflehog, cve_matching"
    assert sorted(s["category"] for s in run["secrets"]) == ["password", "private_key"]
    assert run["components"] == [] and run["cves"] == []


def test_cve_results_are_kept_when_no_secret_detector_runs(no_tools, monkeypatch):
    def fail_extraction(*_args):
        raise tools.StepFailed("text extraction failed")

    monkeypatch.setattr(extraction, "extract_text", fail_extraction)
    monkeypatch.setattr(cve, "match", lambda *_: (
        [Component("sample", "1.0", "sample", "matched", None, [Cve("CVE-2022-37434")])], "synthetic snapshot"
    ))
    with client() as c:
        run = wait_finished(c, post(c).json()["run_id"])
    steps = {step["name"]: step for step in run["steps"]}
    assert run["outcome"] == "completed_with_partial_results"
    assert run["secrets"] == []
    assert run["cves"][0]["cve_id"] == "CVE-2022-37434"
    assert steps["assembly"]["status"] == "not_run"
    assert steps["assembly"]["finding_count"] is None
    assert steps["cve_matching"]["status"] == "succeeded"


def test_timeout_still_saves_findings_from_completed_detectors(no_tools, monkeypatch):
    def time_out(*_args):
        raise tools.StepTimedOut()

    def cve_after_timeout(*_args):
        pytest.fail("CVE matching must not start after timeout")

    monkeypatch.setitem(pipeline._DETECTOR_SCAN, "gitleaks", time_out)
    monkeypatch.setattr(cve, "match", cve_after_timeout)
    with client() as c:
        run = wait_finished(c, post(c).json()["run_id"])
        exported = c.get(f"/api/runs/{run['id']}/export").json()["run"]
    steps = {step["name"]: step for step in run["steps"]}
    assert run["outcome"] == "timed_out"
    assert run["outcome_reason"] == "time limit reached during: gitleaks"
    assert sorted(finding["category"] for finding in run["secrets"]) == ["password", "private_key"]
    assert exported["secrets"] == run["secrets"]
    assert steps["assembly"]["status"] == "succeeded"
    assert steps["cve_matching"]["status"] == "timed_out"


def test_unlocated_finding_is_kept_and_run_is_partial(no_tools, monkeypatch):
    monkeypatch.setitem(pipeline._DETECTOR_SCAN, "gitleaks", lambda *_: [])
    monkeypatch.setitem(pipeline._DETECTOR_SCAN, "trufflehog", lambda *_: [
        make_hit("trufflehog", "test-rule", None, 1)
    ])
    monkeypatch.setattr(cve, "match", lambda *_: ([], "synthetic snapshot"))
    with client() as c:
        run = wait_finished(c, post(c).json()["run_id"])
    assert all(step["status"] == "succeeded" for step in run["steps"])
    assert run["outcome"] == "completed_with_partial_results"
    assert run["outcome_reason"] == "secret findings without an established location: 1"
    unlocated = [finding for finding in run["secrets"] if finding["location_status"] == "not_established"]
    assert len(unlocated) == 1
    assert unlocated[0]["hits"][0]["byte_start"] is None


def test_saved_reports_match_each_successful_detector_count(no_tools, monkeypatch):
    monkeypatch.setitem(pipeline._DETECTOR_SCAN, "gitleaks", lambda *_: [
        make_hit("gitleaks", "CS-PWD-01", PASSWORD, 1),
        make_hit("gitleaks", "CS-PWD-01", PASSWORD, 1),
        make_hit("gitleaks", "test-rule", None, 1),
    ])
    monkeypatch.setitem(pipeline._DETECTOR_SCAN, "trufflehog", lambda *_: [])
    with client() as c:
        run = wait_finished(c, post(c).json()["run_id"])
    hits = [hit for secret in run["secrets"] for hit in secret["hits"]]
    counts = {step["name"]: step["finding_count"] for step in run["steps"] if step["status"] == "succeeded"}
    assert counts["gitleaks"] == 3 and counts["trufflehog"] == 0
    for detector in pipeline.DETECTORS:
        assert counts[detector] == sum(hit["detector"] == detector for hit in hits)


def test_second_run_while_one_is_running_is_409_and_creates_nothing():
    with client() as c:
        before = len(c.get("/api/runs").json())
        runner.reserve()   # as if an analysis were running
        try:
            r = post(c)
        finally:
            runner.release()
        assert r.status_code == 409
        assert "already running" in r.json()["detail"]
        assert len(c.get("/api/runs").json()) == before


def test_no_secret_value_in_the_api_or_the_database(no_tools):
    with client() as c:
        run_id = post(c).json()["run_id"]
        run = wait_finished(c, run_id)
        api_text = json.dumps(run) + json.dumps(c.get("/api/runs").json())
        export_response = c.get(f"/api/runs/{run_id}/export")
        assert export_response.status_code == 200
        export_text = export_response.text
    con = store.connect()
    try:
        db_text = "\n".join(con.iterdump())
        fingerprints = [
            row[0] for row in con.execute(
                "SELECT fingerprint FROM secret_finding WHERE run_id = ? AND fingerprint IS NOT NULL", (run_id,)
            )
        ]
    finally:
        con.close()
    pem_body = PEM.splitlines()[1]
    for value in (PASSWORD, TOKEN, pem_body):
        assert value not in api_text and value not in db_text
    assert "fingerprint" not in api_text
    assert fingerprints, "expected stored fingerprints for this run"
    for value in (PASSWORD, TOKEN, pem_body, "TestPass", TOKEN[4:16], pem_body[:8], *fingerprints):
        assert value not in export_text
    assert "fingerprint" not in export_text


def test_export_never_uses_raw_tool_stderr(monkeypatch):
    monkeypatch.setattr(tools, "find", lambda name: name if name == "gitleaks" else None)
    monkeypatch.setattr(tools, "version", lambda _name, _args: None)
    monkeypatch.setattr(tools, "run", lambda args, _timeout: subprocess.CompletedProcess(args, 1, "", TOKEN))

    with client() as c:
        run_id = post(c).json()["run_id"]
        wait_finished(c, run_id)
        res = c.get(f"/api/runs/{run_id}/export")
        assert res.status_code == 200
        assert TOKEN not in res.text
        gitleaks = next(step for step in res.json()["run"]["steps"] if step["name"] == "gitleaks")
        assert gitleaks["error_reason"] == "gitleaks exited with code 1"


def test_run_left_in_progress_by_a_crash_is_failed_interrupted_on_start():
    run_id = store.create_run("x", "x.bin", "a", "b", ["extraction", "custom_scanner"], {})
    store.set_step(run_id, "extraction", "running")
    store.init()
    run = store.get_run(run_id)
    assert (run["state"], run["outcome"], run["outcome_reason"]) == ("finished", "failed", "interrupted")
    assert [(s["name"], s["status"]) for s in run["steps"]] == [("extraction", "failed"), ("custom_scanner", "not_run")]


def test_other_host_is_refused():
    with TestClient(app, base_url="http://other.example") as c:
        assert c.get("/api/runs").status_code == 403


def test_post_from_another_site_is_refused_and_creates_no_run():
    with client() as c:
        before = len(c.get("/api/runs").json())
        r = post(c, headers={"Origin": "http://evil.example"})
        assert r.status_code == 403
        assert len(c.get("/api/runs").json()) == before


def test_run_started_from_the_command_line_makes_post_409_and_creates_nothing():
    with client() as c:                     # start-up closes runs left in progress: create it after
        cli_run = store.create_run("cli", "lab-fw.bin", "0" * 64, "0" * 64, ["extraction"], {})
        try:
            before = len(c.get("/api/runs").json())
            r = post(c)
            assert r.status_code == 409
            assert len(c.get("/api/runs").json()) == before
        finally:
            store.finish_run(cli_run, "failed", "test cleanup")
        assert post(c).status_code == 202   # the slot was given back
        wait_finished(c, max(r["id"] for r in c.get("/api/runs").json()))


# --- extracted text: sent only with every found secret masked ---------------------------------

def report_token(monkeypatch):
    """Gitleaks is not installed in these tests: let it report the token, so every planted value is found."""
    monkeypatch.setitem(pipeline._DETECTOR_SCAN, "gitleaks", lambda *_: [make_hit("gitleaks", "github-pat", TOKEN, 6)])


def shown(line: dict) -> str:
    return "".join("•" if seg["text"] is None else seg["text"] for seg in line["segments"])


def test_text_shows_the_extracted_lines_with_every_found_secret_masked(no_tools, monkeypatch):
    report_token(monkeypatch)
    with client() as c:
        run = wait_finished(c, post(c).json()["run_id"])
        res = c.get(f"/api/runs/{run['id']}/text")
    assert res.status_code == 200
    text = res.json()
    assert text["run_id"] == run["id"]
    assert text["line_count"] == len(text["lines"]) == 9
    for value in (PASSWORD, TOKEN, *PEM.splitlines(), "TestPass", TOKEN[4:16]):
        assert value not in res.text
    lines = [shown(line) for line in text["lines"]]
    assert lines[0] == '{"wifi_ssid":"LabNet","wifi_pass":"•"}'
    assert lines[1:5] == ["•"] * 4                       # the whole PEM block, headers included
    assert lines[5] == "Authorization: Bearer •"
    assert lines[6:] == CERT.splitlines()                 # a certificate is not a secret: shown as extracted
    masked = {seg["finding_id"] for line in text["lines"] for seg in line["segments"] if seg["text"] is None}
    assert masked == {secret["id"] for secret in run["secrets"]}
    assert [line["line"] for line in text["lines"]] == list(range(1, 10))
    for line in text["lines"]:                            # line n is bytes [start, end) of the image
        if all(seg["text"] is not None for seg in line["segments"]):
            assert FIRMWARE[line["byte_start"]:line["byte_end"]].decode() == shown(line)


def test_text_masks_a_found_value_wherever_it_appears(no_tools, monkeypatch):
    # the value also sits in a line no rule matches, and Gitleaks reports it quoted, as it is not in
    # the text: that hit has no location, but its finding has one, and the value is masked everywhere
    quoted = "'" + PASSWORD + "'"     # same fingerprint: quotes are stripped before hashing
    monkeypatch.setitem(pipeline._DETECTOR_SCAN, "gitleaks", lambda *_: [make_hit("gitleaks", "generic", quoted, 1)])
    fw = firmware("backup " + PASSWORD, '{"wifi_pass":"' + PASSWORD + '"}')
    with client() as c:
        run = wait_finished(c, post(c, fw=fw).json()["run_id"])
        res = c.get(f"/api/runs/{run['id']}/text")
    hits = run["secrets"][0]["hits"]
    assert sorted(h["byte_start"] is None for h in hits) == [False, True]
    assert res.status_code == 200
    assert PASSWORD not in res.text and "TestPass" not in res.text
    assert [shown(line) for line in res.json()["lines"]] == ["backup •", '{"wifi_pass":"•"}']


def test_text_is_not_sent_when_a_found_secret_has_no_location(no_tools, monkeypatch):
    monkeypatch.setitem(pipeline._DETECTOR_SCAN, "gitleaks", lambda *_: [make_hit("gitleaks", "test-rule", None, 1)])
    with client() as c:
        run = wait_finished(c, post(c).json()["run_id"])
        res = c.get(f"/api/runs/{run['id']}/text")
    assert res.status_code == 409
    assert res.json()["detail"] == ("The text is not shown: 1 secret finding has no location in the image, "
                                    "so its value could not be masked.")
    assert PASSWORD not in res.text


def test_text_is_not_sent_when_no_secret_check_finished(no_tools, monkeypatch):
    def fail(*_args):
        raise tools.StepFailed("custom scanner failed")

    monkeypatch.setitem(pipeline._DETECTOR_SCAN, "custom_scanner", fail)
    with client() as c:
        run = wait_finished(c, post(c).json()["run_id"])
        res = c.get(f"/api/runs/{run['id']}/text")
    assert {s["name"]: s["status"] for s in run["steps"]}["assembly"] == "not_run"
    assert res.status_code == 409
    assert res.json()["detail"] == ("The text is not shown: the secret check did not finish, "
                                    "so found values could not be masked.")
    assert PASSWORD not in res.text


def test_text_is_not_sent_without_extraction_or_while_running(no_tools, monkeypatch):
    def fail(*_args):
        raise tools.StepFailed("text extraction failed")

    monkeypatch.setattr(extraction, "extract_text", fail)
    with client() as c:
        assert c.get("/api/runs/999999/text").status_code == 404
        run = wait_finished(c, post(c).json()["run_id"])
        res = c.get(f"/api/runs/{run['id']}/text")
        assert res.status_code == 409
        assert res.json()["detail"] == "There is no extracted text: extraction did not succeed."
        run_id = store.create_run("running", "x.bin", "a", "b", ["extraction"], {})
        try:
            res = c.get(f"/api/runs/{run_id}/text")
            assert res.status_code == 409
            assert res.json()["detail"] == "The analysis is still running."
        finally:
            store.finish_run(run_id, "failed", "interrupted")


# --- contract: the UI's mock and the real answer have the same keys ---------------------------

def keys(value, path="$"):
    """Every key path of a JSON value; list items are described by their first element."""
    if isinstance(value, dict):
        out = set()
        for k, v in value.items():
            out |= {f"{path}.{k}"} | keys(v, f"{path}.{k}")
        return out
    if isinstance(value, list) and value:
        return keys(value[0], f"{path}[]")
    return set()


def test_run_answer_matches_the_ui_contract(no_tools):
    mock = json.loads(MOCK.read_text(encoding="utf-8"))
    with client() as c:
        run = wait_finished(c, post(c).json()["run_id"])
        # without tools there are no components or CVEs: compare those lists with a stored one
        store.save_components(run["id"], [Component("zlib", "1.2.12", "zlib", "matched", None, [Cve("CVE-2022-37434")])])
        run = c.get(f"/api/runs/{run['id']}").json()
        assert keys(run) == keys(mock)
        metadata = json.loads(EXPORT_MOCK.read_text(encoding="utf-8"))
        export = c.get(f"/api/runs/{run['id']}/export").json()
        assert keys(export) == keys({**metadata, "run": mock})


def test_text_answer_matches_the_ui_contract(no_tools, monkeypatch):
    report_token(monkeypatch)
    mock = json.loads(TEXT_MOCK.read_text(encoding="utf-8"))
    with client() as c:
        run = wait_finished(c, post(c).json()["run_id"])
        text = c.get(f"/api/runs/{run['id']}/text").json()
    assert keys(text) == keys(mock)
    segments = [seg for line in mock["lines"] for seg in line["segments"]]
    assert any(seg["text"] is None for seg in segments) and any(seg["text"] for seg in segments)


# --- firmware-SBOM check (app/sbom_check.py) ---------------------------------------------------

def fake_cve_match(monkeypatch) -> list:
    """cve.match without Grype; returns the list of calls, to see whether CVE matching ran."""
    calls = []

    def match(*args):
        calls.append(args)
        return [Component("zlib", "1.2.12", "zlib", "matched", None, [Cve("CVE-2022-37434")])], "synthetic snapshot"

    monkeypatch.setattr(cve, "match", match)
    return calls


def test_sbom_of_another_image_keeps_the_secrets_and_attributes_no_cve(no_tools, monkeypatch):
    calls = fake_cve_match(monkeypatch)
    other = hashlib.sha256(b"another image").hexdigest()
    sbom = json.dumps(cyclonedx(image_sha256=other)).encode()
    with client() as c:
        r = post(c, sbom=sbom)
        assert r.status_code == 202                       # a mismatch is not a rejection
        run = wait_finished(c, r.json()["run_id"])
        listed = next(item for item in c.get("/api/runs").json() if item["id"] == run["id"])
        export = c.get(f"/api/runs/{run['id']}/export").json()
    steps = {step["name"]: step for step in run["steps"]}
    assert (run["sbom_check"]["status"], run["sbom_check"]["basis"]) == ("mismatch", "hash")
    assert calls == []
    assert steps["cve_matching"]["status"] == "not_run"
    assert steps["cve_matching"]["finding_count"] is None          # not checked, never "0 CVEs"
    assert steps["cve_matching"]["error_reason"] == "SBOM mismatch: this SBOM does not match this firmware"
    assert run["sbom_check"]["reason"].startswith("the SBOM was made for another image")
    assert run["components"] == [] and run["cves"] == []
    assert sorted(s["category"] for s in run["secrets"]) == ["password", "private_key"]
    assert run["outcome"] == "completed_with_partial_results"
    assert listed["sbom_check"]["status"] == "mismatch" and listed["cve_count"] == 0
    assert export["run"]["sbom_check"] == run["sbom_check"]


def test_different_project_without_a_hash_also_stops_cve_matching(no_tools, monkeypatch):
    calls = fake_cve_match(monkeypatch)
    fw = esp_image("lab-fw", "1.0.0", "v5.5.6", '{"wifi_ssid":"LabNet","wifi_pass":"' + PASSWORD + '"}')
    sbom = json.dumps(cyclonedx(name="project-smart-plug", bom_ref="PROJECT-smart-plug")).encode()
    with client() as c:
        run = wait_finished(c, post(c, fw=fw, sbom=sbom).json()["run_id"])
    steps = {step["name"]: step for step in run["steps"]}
    assert (run["sbom_check"]["status"], run["sbom_check"]["basis"]) == ("mismatch", "identity")
    assert run["sbom_check"]["reason"].endswith("; project name differs")
    assert calls == [] and steps["cve_matching"]["status"] == "not_run" and run["cves"] == []
    assert [s["category"] for s in run["secrets"]] == ["password"]


def test_identity_values_of_the_two_files_are_not_exported(no_tools):  # R07
    fw = esp_image("image-name-marker", "image-version-marker", "v5.5.6")
    sbom = json.dumps(cyclonedx(name="sbom-name-marker", bom_ref=None, version="sbom-version-marker", idf="5.4.1")).encode()
    with client() as c:
        run = wait_finished(c, post(c, fw=fw, sbom=sbom).json()["run_id"])
        answers = [json.dumps(run), c.get("/api/runs").text, c.get(f"/api/runs/{run['id']}/export").text, cli.summary(run)]
    assert run["sbom_check"]["reason"].endswith("; project name differs; version differs; ESP-IDF version differs")
    assert not any("-marker" in answer for answer in answers)


@pytest.mark.parametrize("names_image, expected", [(True, "verified"), (False, "unverified")])
def test_verified_and_unverified_pairs_keep_their_cves(no_tools, monkeypatch, names_image, expected):
    fake_cve_match(monkeypatch)
    sbom = json.dumps(cyclonedx(image_sha256=hashlib.sha256(FIRMWARE).hexdigest() if names_image else None,
                                name=None, version=None, idf=None)).encode()
    with client() as c:
        run = wait_finished(c, post(c, sbom=sbom).json()["run_id"])
    steps = {step["name"]: step for step in run["steps"]}
    assert run["sbom_check"]["status"] == expected
    assert steps["cve_matching"]["status"] == "succeeded"
    assert [c["cve_id"] for c in run["cves"]] == ["CVE-2022-37434"]


def test_a_run_stored_before_the_check_existed_has_no_check(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "DATA_DIR", tmp_path)
    monkeypatch.setattr(store, "DB_PATH", tmp_path / "runs.db")
    old_schema = "\n".join(line for line in store.SCHEMA.splitlines() if "sbom_check_" not in line)
    old_schema = old_schema.replace("step_settings    TEXT,", "step_settings    TEXT")
    with sqlite3.connect(store.DB_PATH) as con:
        con.executescript(old_schema)
        con.execute("INSERT INTO run (id, name, state, outcome, firmware_name, firmware_sha256, sbom_sha256, started_at) "
                    "VALUES (1, 'old', 'finished', 'completed', 'old.bin', 'a', 'b', '2026-12-01T00:00:00Z')")
    con.close()
    store.init()
    assert store.get_run(1)["sbom_check"] is None
    assert store.list_runs()[0]["sbom_check"] is None


def test_the_demo_sbom_names_the_generated_demo_image():
    subprocess.run([sys.executable, str(ROOT / "samples" / "make_sample_firmware.py")], check=True, capture_output=True)
    fw = (ROOT / "samples" / "demo-firmware.bin").read_bytes()
    sbom = json.loads((ROOT / "samples" / "demo-sbom.cdx.json").read_text(encoding="utf-8"))
    from app.sbom_check import check
    assert check(fw, sbom, hashlib.sha256(fw).hexdigest()).status == "verified"


# --- end to end with the real tools (skipped where they are not installed) -------------------

needs_tools = pytest.mark.skipif(not all(tools.find(t) for t in ("gitleaks", "trufflehog", "grype")),
                                 reason="gitleaks, trufflehog and grype are not all installed")


@needs_tools
def test_end_to_end_with_real_tools_on_the_demo_sample():
    subprocess.run([sys.executable, str(ROOT / "samples" / "make_sample_firmware.py")], check=True, capture_output=True)
    fw = (ROOT / "samples" / "demo-firmware.bin").read_bytes()
    sbom = (ROOT / "samples" / "demo-sbom.cdx.json").read_bytes()
    with client() as c:
        run = wait_finished(c, post(c, fw=fw, sbom=sbom).json()["run_id"], timeout=180)
    assert run["outcome"] == "completed", run["outcome_reason"]
    assert run["sbom_check"]["status"] == "verified"
    found = sorted((s["category"], sorted(h["detector"] for h in s["hits"])) for s in run["secrets"])
    assert found == [
        ("api_key", ["gitleaks", "trufflehog"]),
        ("password", ["custom_scanner"]),
        ("private_key", ["custom_scanner", "gitleaks", "trufflehog"]),
    ]
    assert all(s["location_status"] == "established" for s in run["secrets"])
    cves = {(c["component"], c["cve_id"]) for c in run["cves"]}
    assert {("zlib", "CVE-2022-37434"), ("cJSON", "CVE-2019-11834"), ("libexpat", "CVE-2022-25235"),
            ("libexpat", "CVE-2022-23852"), ("mbedtls", "CVE-2023-43615")} <= cves
    lwip = next(c for c in run["components"] if c["name"] == "lwip")
    assert (lwip["check_status"], lwip["reason"]) == ("not_evaluated", "version missing")


def test_a_run_stored_before_cve_priority_keeps_its_cves_without_inventing_data(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "DATA_DIR", tmp_path)
    monkeypatch.setattr(store, "DB_PATH", tmp_path / "runs.db")
    store.init()
    run_id = store.create_run("old", "old.bin", "0" * 64, "1" * 64, STEPS, {})
    store.save_components(run_id, [Component("zlib", "1.2.12", "zlib", "matched", None, [Cve("CVE-2022-37434")])])
    with store.db() as con:       # the tables as they were before
        for table, columns in (("cve_finding", ("severity", "epss", "known_exploited", "fixed_version")),
                               ("sbom_component", ("update_to", "comes_with")), ("step", ("ignored_count",))):
            for column in columns:
                con.execute(f"ALTER TABLE {table} DROP COLUMN {column}")
    store.init(close_interrupted=False)
    run = store.get_run(run_id)
    [cve_row], [component] = run["cves"], run["components"]
    assert cve_row["cve_id"] == "CVE-2022-37434" and component["update_to"] is component["comes_with"] is None
    assert [cve_row[k] for k in ("severity", "epss", "known_exploited", "fixed_version")] == [None] * 4
