"""Assembly: one finding per secret, however many detectors found it."""
from app.assembly import assemble
from app.detectors.common import fingerprint, make_hit
from conftest import PASSWORD, PEM, TOKEN


def test_same_secret_from_three_detectors_is_one_finding():
    pem_reflowed = PEM.replace("\n", "\r\n") + "\n"   # tools differ in line breaks inside a PEM block
    findings = assemble([
        make_hit("custom_scanner", "CS-PEM-01", PEM, 5, 8),
        make_hit("gitleaks", "private-key", PEM, 5, 8),
        make_hit("trufflehog", "PrivateKey", pem_reflowed, 5),
        make_hit("custom_scanner", "CS-PWD-01", PASSWORD, 4),
        make_hit("gitleaks", "github-pat", TOKEN, 9),
        make_hit("trufflehog", "Github", TOKEN, 9),
    ])
    summary = sorted((f.category, sorted(h.detector for h in f.hits)) for f in findings)
    assert summary == [
        ("api_key", ["gitleaks", "trufflehog"]),
        ("password", ["custom_scanner"]),
        ("private_key", ["custom_scanner", "gitleaks", "trufflehog"]),
    ]


def test_hit_without_isolated_value_is_never_merged():
    findings = assemble([make_hit("custom_scanner", "CS-PEM-01", None, 5),
                         make_hit("custom_scanner", "CS-PEM-01", None, 9)])
    assert len(findings) == 2
    assert all(f.value_status == "not_isolated" and f.fingerprint is None for f in findings)


def test_values_leave_memory_after_assembly():
    hits = [make_hit("gitleaks", "github-pat", TOKEN, 1)]
    [finding] = assemble(hits)
    assert hits[0].value is None
    assert finding.fingerprint == fingerprint(TOKEN) and TOKEN not in finding.fingerprint


def test_fingerprint_is_keyed_not_a_plain_hash():
    import hashlib
    assert fingerprint(PASSWORD) != hashlib.sha256(PASSWORD.encode()).hexdigest()
