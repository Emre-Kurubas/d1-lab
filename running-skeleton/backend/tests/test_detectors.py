"""Detectors: every one returns Hits; locating a hit maps text lines back to image bytes."""
import json

import pytest

from app.detectors import common, custom, gitleaks, trufflehog
from app.extraction import extract_text, read_source_map
from app.tools import StepFailed
from conftest import CERT, FIXTURES, PASSWORD, PEM, TOKEN, firmware


def extracted(tmp_path, *strings):
    text_path, _ = extract_text(firmware(*strings), tmp_path)
    return text_path, text_path.read_text(encoding="ascii").splitlines(), read_source_map(tmp_path)


def test_custom_rules_find_pem_block_and_passwords_but_not_a_certificate(tmp_path):
    text_path, *_ = extracted(tmp_path, '{"wifi_ssid":"LabNet","wifi_pass":"' + PASSWORD + '"}',
                              "mqtt password=" + PASSWORD + "2", PEM, CERT, "pass=short")
    hits = custom.scan(text_path)
    by_rule = {h.rule_id: h for h in hits}
    assert sorted(by_rule) == ["CS-PEM-01", "CS-PWD-01", "CS-PWD-02"]
    assert by_rule["CS-PWD-01"].value == PASSWORD and by_rule["CS-PWD-01"].category == "password"
    assert by_rule["CS-PWD-02"].value == PASSWORD + "2"
    pem = by_rule["CS-PEM-01"]
    assert pem.value == PEM and pem.category == "private_key" and pem.last_line == pem.first_line + 3


def test_pem_header_without_its_block_is_reported_but_not_isolated(tmp_path):
    text_path, *_ = extracted(tmp_path, "-----BEGIN " + "RSA PRIVATE KEY-----")
    [hit] = custom.scan(text_path)
    assert hit.value is None and hit.value_status == "not_isolated"


def test_gitleaks_report_records_become_hits():
    records = json.loads((FIXTURES / "gitleaks.json").read_text(encoding="utf-8"))
    hits = [gitleaks.to_hit(r) for r in records]
    assert {(h.rule_id, h.category) for h in hits} == {("github-pat", "api_key"), ("private-key", "private_key")}
    pem = next(h for h in hits if h.rule_id == "private-key")
    assert (pem.first_line, pem.last_line) == (5, 31)


def test_unreadable_gitleaks_record_fails_the_step():
    with pytest.raises(StepFailed):
        gitleaks.to_hit({"RuleID": "github-pat", "Secret": "x"})   # no StartLine


def test_trufflehog_json_lines_become_hits():
    hits = trufflehog.parse((FIXTURES / "trufflehog.jsonl").read_text(encoding="utf-8"))
    assert {(h.rule_id, h.category, h.first_line) for h in hits} == {("Github", "api_key", 33),
                                                                    ("PrivateKey", "private_key", 5)}


def test_unreadable_trufflehog_line_fails_the_step():
    with pytest.raises(StepFailed):
        trufflehog.parse('{"DetectorName": "Github"}\n')


def test_unknown_tool_name_is_category_other():
    assert common.category_of("some-new-rule") == "other"


def test_locate_single_line_value_gives_exact_bytes(tmp_path):
    header = "Authorization: Bearer "
    _, lines, smap = extracted(tmp_path, "hello world", header + TOKEN)
    image = firmware("hello world", header + TOKEN)
    hit = common.make_hit("gitleaks", "github-pat", TOKEN, 2)
    common.locate(hit, lines, smap)
    assert image[hit.byte_start:hit.byte_end].decode() == TOKEN
    assert hit.location_status == "established"


def test_locate_multi_line_pem_covers_the_whole_block(tmp_path):
    _, lines, smap = extracted(tmp_path, "hello world", PEM)
    image = firmware("hello world", PEM)
    hit = common.make_hit("trufflehog", "PrivateKey", PEM + "\n", 2)   # TruffleHog adds a newline
    common.locate(hit, lines, smap)
    assert image[hit.byte_start:hit.byte_end].decode() == PEM


def test_value_not_found_keeps_the_hit_without_location(tmp_path):
    _, lines, smap = extracted(tmp_path, "hello world")
    hit = common.make_hit("gitleaks", "github-pat", TOKEN, 1)
    common.locate(hit, lines, smap)
    assert hit.byte_start is None and hit.location_status == "not_established"
