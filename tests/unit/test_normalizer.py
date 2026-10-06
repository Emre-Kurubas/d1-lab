"""Redaction + allowlist rules for the collector (Person A).

These run without Docker. CI blocks a merge if any of them fail.
"""

import pytest
from collector.normalizer import Normalizer, Rejected

from tests.conftest import assert_no_canaries


def run_all(raw_events):
    n = Normalizer()
    accepted, rejected = [], []
    for raw in raw_events:
        try:
            accepted.append(n.normalize(raw, raw["device"]))
        except Rejected as exc:
            rejected.append(exc.reason_code)
    return accepted, rejected


def test_fixture_outcomes(raw_events):
    accepted, rejected = run_all(raw_events)
    assert len(accepted) == 9
    assert sorted(rejected) == ["bad_timestamp", "unknown_kind"]


def test_every_output_matches_event_schema(raw_events, event_validator):
    accepted, _ = run_all(raw_events)
    for event in accepted:
        errors = list(event_validator.iter_errors(event))
        assert not errors, errors[0].message


def test_no_canary_survives_normalization(raw_events, canaries):
    accepted, _ = run_all(raw_events)
    assert_no_canaries(accepted, canaries)


def test_output_is_built_not_copied():
    raw = {"kind": "boot", "reset_reason": "POWERON_RESET", "ts": "2026-10-06T09:00:00Z",
           "surprise_field": "should never appear", "ssid": "x"}
    event = Normalizer().normalize(raw, "k")
    assert "surprise_field" not in event and "ssid" not in event


def test_unknown_kind_is_rejected_not_passed_through():
    with pytest.raises(Rejected) as exc:
        Normalizer().normalize({"kind": "ble_scan_result", "ts": "2026-10-06T09:00:00Z"}, "k")
    assert exc.value.reason_code == "unknown_kind"


def test_naive_timestamp_is_rejected():
    with pytest.raises(Rejected):
        Normalizer().normalize({"kind": "boot", "ts": "2026-10-06T09:00:00"}, "k")


def test_lab_device_id_is_random_and_stable_per_source():
    n = Normalizer()
    a1 = n.lab_device_id("candidate-A")
    a2 = n.lab_device_id("candidate-A")
    b = n.lab_device_id("candidate-B")
    assert a1 == a2 and a1 != b
    assert "candidate" not in a1
    assert Normalizer().lab_device_id("candidate-A") != a1  # new run, new labels


def test_raw_error_text_never_reaches_category():
    raw = {"kind": "error", "subsystem": "wifi", "raw": "E (1) ssid=CANARY", "ts": "2026-10-06T09:00:00Z"}
    event = Normalizer().normalize(raw, "k")
    assert event["category"] == "wifi_error"
    assert "CANARY" not in str(event)
