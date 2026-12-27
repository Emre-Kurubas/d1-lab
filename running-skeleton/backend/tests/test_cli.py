"""Command line (app.cli): the same analysis as the API, stored the same way; a rejection creates nothing."""
import json

import pytest

from app import cli, pipeline, store
from conftest import CERT, PASSWORD, PEM, cyclonedx, firmware

SBOM = b'{"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []}'


@pytest.fixture(autouse=True)
def tables():
    store.init()


def files(tmp_path, fw: bytes | None = None):
    f, s = tmp_path / "lab-fw.bin", tmp_path / "lab-fw.cdx.json"
    f.write_bytes(fw if fw is not None else firmware('{"wifi_ssid":"LabNet","wifi_pass":"' + PASSWORD + '"}', PEM, CERT))
    s.write_bytes(SBOM)
    return str(f), str(s)


def run_ids() -> set[int]:
    return {r["id"] for r in store.list_runs()}


def test_analyze_stores_a_run_and_prints_each_step(no_tools, tmp_path, capsys):
    before = run_ids()
    f, s = files(tmp_path)
    code = cli.main(["analyze", f, "--sbom", s])
    out = capsys.readouterr().out
    (new,) = run_ids() - before
    run = store.get_run(new)
    assert code == 1                      # the tools are missing: not "completed"
    assert run["outcome"] == "completed_with_partial_results"
    assert sorted(x["category"] for x in run["secrets"]) == ["password", "private_key"]
    assert f"{'custom_scanner':<16} {'succeeded':<11} 2 hits" in out
    assert f"{'gitleaks':<16} {'failed':<11} gitleaks is not installed" in out
    assert f"run {new}: completed_with_partial_results" in out
    assert PASSWORD not in out


def test_a_step_that_did_not_succeed_is_not_checked_never_zero(no_tools, tmp_path, capsys):
    f, s = files(tmp_path)
    cli.main(["analyze", f, "--sbom", s])
    out = capsys.readouterr().out
    assert "sbom check       unverified" in out
    assert "| CVEs: not checked" in out           # Grype is missing: not "CVEs: 0"


def test_sbom_mismatch_is_printed_and_no_cve_is_counted(no_tools, tmp_path, capsys):
    f, s = files(tmp_path)
    other = "ab" * 32
    (tmp_path / "lab-fw.cdx.json").write_text(json.dumps(cyclonedx(image_sha256=other)), encoding="utf-8")
    cli.main(["analyze", f, "--sbom", s])
    out = capsys.readouterr().out
    assert "sbom check       mismatch    hash: the SBOM was made for another image" in out
    assert f"{'cve_matching':<16} {'not_run':<11} SBOM mismatch:" in out
    assert "secrets: 2 (password, private_key) | CVEs: not checked (SBOM mismatch)" in out


def test_invalid_input_is_rejected_and_creates_no_run(tmp_path, capsys):
    before = run_ids()
    f, s = files(tmp_path, fw=b"MZ not firmware")
    assert cli.main(["analyze", f, "--sbom", s]) == 2
    assert "Rejected: the file is not a supported ESP32 image." in capsys.readouterr().err
    assert cli.main(["analyze", str(tmp_path / "missing.bin"), "--sbom", s]) == 2
    assert run_ids() == before


def test_refuses_while_another_run_is_in_progress_and_leaves_that_run_alone(tmp_path, capsys):
    other = store.create_run("server", "x.bin", "0" * 64, "0" * 64, ["extraction"], {})
    try:
        before = run_ids()
        f, s = files(tmp_path)
        assert cli.main(["analyze", f, "--sbom", s]) == 2
        assert f"already running (run {other})" in capsys.readouterr().err
        assert run_ids() == before
        assert store.get_run(other)["state"] == "in_progress"   # not closed as "interrupted"
    finally:
        store.finish_run(other, "failed", "test cleanup")


def test_ctrl_c_closes_the_run_as_interrupted(tmp_path, monkeypatch):
    def stop(*_args):
        raise KeyboardInterrupt

    monkeypatch.setattr(pipeline, "run_analysis", stop)
    f, s = files(tmp_path)
    with pytest.raises(KeyboardInterrupt):
        cli.main(["analyze", f, "--sbom", s])
    run = store.list_runs()[0]
    assert (run["state"], run["outcome"], run["outcome_reason"]) == ("finished", "failed", "interrupted")
    assert {step["status"] for step in run["steps"]} == {"not_run"}


def test_pem_parser_strings_give_no_finding_and_the_ignored_hits_are_printed(no_tools, tmp_path, capsys):
    """An image that links Mbed TLS: before, each string was a private key and the run was partial."""
    label = "EC " + "PRIVATE KEY-----"
    f, s = files(tmp_path, firmware("-----END " + label, "-----BEGIN " + label, "some other text"))
    cli.main(["analyze", f, "--sbom", s])
    out = capsys.readouterr().out
    assert "0 hits, 1 ignored (no secret in them)" in out and "secrets: 0 (none)" in out
    assert "without an established location" not in out
