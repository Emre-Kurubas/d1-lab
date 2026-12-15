"""CVE matching: component statuses and CVE findings from a Grype report."""
import json

from app.cve import apply_matches, read_components
from conftest import FIXTURES

SBOM = {
    "bomFormat": "CycloneDX",
    "components": [
        {"bom-ref": "zlib", "name": "zlib", "version": "1.2.12", "cpe": "cpe:2.3:a:zlib:zlib:1.2.12:*:*:*:*:*:*:*"},
        {"bom-ref": "cjson", "name": "cJSON", "version": "1.7.10", "purl": "pkg:github/DaveGamble/cJSON@1.7.10"},
        {"bom-ref": "libexpat", "name": "libexpat", "version": "2.4.3", "purl": "pkg:github/libexpat/libexpat@2.4.3"},
        {"bom-ref": "mbedtls", "name": "mbedtls", "version": "3.4.0", "purl": "pkg:github/Mbed-TLS/mbedtls@3.4.0"},
        {"bom-ref": "log", "name": "log", "version": "5.1.2", "purl": "pkg:generic/espressif/log@5.1.2"},
        {"bom-ref": "lwip", "name": "lwip", "purl": "pkg:generic/lwip"},
        {"bom-ref": "blob", "name": "blob", "version": "1.0"},
    ],
}


def components():
    comps = read_components(SBOM)
    apply_matches(comps, json.loads((FIXTURES / "grype.json").read_text(encoding="utf-8")))
    return {c.name: c for c in comps}


def test_component_that_cannot_be_checked_is_not_evaluated_with_its_reason():
    c = components()
    assert (c["lwip"].check_status, c["lwip"].reason) == ("not_evaluated", "version missing")
    assert (c["blob"].check_status, c["blob"].reason) == ("not_evaluated", "CPE or purl missing")


def test_matched_and_no_known_cve_components():
    c = components()
    assert c["zlib"].check_status == "matched" and "CVE-2022-37434" in c["zlib"].cves
    assert sorted(c["libexpat"].cves) == ["CVE-2022-23852", "CVE-2022-25235"]
    assert c["cJSON"].cves == ["CVE-2019-11834"] and c["mbedtls"].cves == ["CVE-2023-43615"]
    assert c["log"].check_status == "no_known_cve" and c["log"].cves == []


def test_ghsa_match_is_recorded_under_its_cve_id():
    assert "CVE-2099-0001" in components()["zlib"].cves


def test_grype_never_goes_online_and_accepts_an_older_database():
    from app.cve import OFFLINE
    # without GRYPE_DB_VALIDATE_AGE=false Grype refuses a database built more than 5 days ago,
    # and every analysis would fail 5 days after the last `grype db update`
    assert OFFLINE == {"GRYPE_DB_AUTO_UPDATE": "false", "GRYPE_CHECK_FOR_APP_UPDATE": "false",
                       "GRYPE_DB_VALIDATE_AGE": "false"}
