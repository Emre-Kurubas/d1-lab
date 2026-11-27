"""Smoke tests: UI-independent checks that API, pipeline and database are connected."""
import os
import shutil
import tempfile

os.environ["FWSEC_DATA_DIR"] = tempfile.mkdtemp(prefix="fwsec-test-")

from fastapi.testclient import TestClient  # noqa: E402

from app.main import app  # noqa: E402

SBOM = b'{"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []}'
PEM_HEADER = b"-----BEGIN " + b"RSA PRIVATE KEY-----"   # split so this file is not itself flagged
FIRMWARE = bytes([0xE9]) + bytes(64) + b"\x00" + PEM_HEADER + b"\x00" + b"hello world\x00"


def client() -> TestClient:
    return TestClient(app, base_url="http://127.0.0.1")


def test_rejected_input_creates_no_run():
    with client() as c:
        before = len(c.get("/api/runs").json())
        r = c.post("/api/runs", files={"firmware": ("notes.txt", b"hello"), "sbom": ("bom.json", SBOM)})
        assert r.status_code == 422
        assert "not a supported ESP32 image" in r.json()["detail"]
        assert len(c.get("/api/runs").json()) == before


def test_accepted_input_runs_all_steps_and_is_stored():
    with client() as c:
        r = c.post("/api/runs", files={"firmware": ("esp32-app.bin", FIRMWARE), "sbom": ("bom.json", SBOM)})
        assert r.status_code == 201, r.text
        run = r.json()
        steps = {s["name"]: s for s in run["steps"]}
        assert steps["extraction"]["status"] == "succeeded"
        assert steps["custom_scanner"] == {**steps["custom_scanner"], "status": "succeeded", "finding_count": 1}
        if shutil.which("gitleaks"):
            assert steps["gitleaks"]["status"] == "succeeded"
            assert run["outcome"] == "completed"
        else:  # a missing tool is a failed step, never "zero findings"
            assert steps["gitleaks"]["status"] == "failed"
            assert steps["gitleaks"]["finding_count"] is None
            assert run["outcome"] == "completed_with_partial_results"
        assert run["id"] in [x["id"] for x in c.get("/api/runs").json()]


def test_tool_that_cannot_start_is_a_failed_step(monkeypatch):
    from app import pipeline
    monkeypatch.setattr(pipeline.shutil, "which", lambda _name: os.path.join(tempfile.gettempdir(), "no-such-gitleaks"))
    with client() as c:
        r = c.post("/api/runs", files={"firmware": ("esp32-app.bin", FIRMWARE), "sbom": ("bom.json", SBOM)})
        assert r.status_code == 201, r.text
        run = r.json()
        steps = {s["name"]: s for s in run["steps"]}
        assert steps["gitleaks"]["status"] == "failed" and steps["gitleaks"]["finding_count"] is None
        assert run["state"] == "finished" and run["outcome"] == "completed_with_partial_results"


def test_other_host_is_refused():
    with TestClient(app, base_url="http://other.example") as c:
        assert c.get("/api/runs").status_code == 403


def test_post_from_another_site_is_refused_and_creates_no_run():
    with client() as c:
        before = len(c.get("/api/runs").json())
        r = c.post("/api/runs", headers={"Origin": "http://evil.example"},
                   files={"firmware": ("esp32-app.bin", FIRMWARE), "sbom": ("bom.json", SBOM)})
        assert r.status_code == 403
        assert len(c.get("/api/runs").json()) == before
