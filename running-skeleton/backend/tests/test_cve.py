"""CVE matching: component statuses and CVE findings from a Grype report."""
import json

import pytest

from app.cve import Cve, apply_matches, choose_fix, read_components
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


def ids(component) -> list[str]:
    return [c.cve_id for c in component.cves]


def test_component_that_cannot_be_checked_is_not_evaluated_with_its_reason():
    c = components()
    assert (c["lwip"].check_status, c["lwip"].reason) == ("not_evaluated", "version missing")
    assert (c["blob"].check_status, c["blob"].reason) == ("not_evaluated", "CPE or purl missing")


def test_matched_and_no_known_cve_components():
    c = components()
    assert c["zlib"].check_status == "matched" and "CVE-2022-37434" in ids(c["zlib"])
    assert sorted(ids(c["libexpat"])) == ["CVE-2022-23852", "CVE-2022-25235"]
    assert ids(c["cJSON"]) == ["CVE-2019-11834"] and ids(c["mbedtls"]) == ["CVE-2023-43615"]
    assert c["log"].check_status == "no_known_cve" and c["log"].cves == []


def test_ghsa_match_is_recorded_under_its_cve_id():
    assert "CVE-2099-0001" in ids(components()["zlib"])


def test_grype_never_goes_online_and_accepts_an_older_database():
    from app.cve import OFFLINE
    # without GRYPE_DB_VALIDATE_AGE=false Grype refuses a database built more than 5 days ago,
    # and every analysis would fail 5 days after the last `grype db update`
    assert OFFLINE == {"GRYPE_DB_AUTO_UPDATE": "false", "GRYPE_CHECK_FOR_APP_UPDATE": "false",
                       "GRYPE_DB_VALIDATE_AGE": "false"}


# --- priority: severity, exploitation data and the version to update to ---------------------------

def grype_match(cve_id, severity="High", epss=None, kev=False, fixed=(), component="libexpat", related=()):
    """One match, shaped like the JSON report of Grype 0.122.1."""
    vuln = {"id": cve_id, "severity": severity, "fix": {"versions": list(fixed), "state": "fixed" if fixed else ""}}
    if epss is not None:
        vuln["epss"] = [{"cve": cve_id, "epss": epss, "percentile": 0.9, "date": "2026-12-05"}]
    if kev:
        vuln["knownExploited"] = [{"cve": cve_id}]
    return {"vulnerability": vuln, "relatedVulnerabilities": [{"id": r} for r in related], "artifact": {"id": component}}


def matched(*matches, component="libexpat"):
    comps = read_components(SBOM)
    apply_matches(comps, {"matches": list(matches)})
    return next(c for c in comps if c.name == component)


def test_severity_epss_known_exploited_and_fix_are_kept():
    c = matched(grype_match("CVE-2099-1", "Critical", epss=0.35, kev=True, fixed=["2.4.5"]))
    assert c.cves == [Cve("CVE-2099-1", "critical", 0.35, True, "2.4.5")]


def test_missing_data_is_unknown_never_a_zero_or_a_no():
    c = matched({"vulnerability": {"id": "CVE-2099-1"}, "artifact": {"id": "libexpat"}})
    assert c.cves == [Cve("CVE-2099-1", "unknown", None, False, None)] and c.update_to is None


def test_the_most_urgent_cve_comes_first():
    c = matched(grype_match("CVE-2099-1", "Medium", epss=0.9), grype_match("CVE-2099-2", "Critical", epss=0.01),
                grype_match("CVE-2099-3", "Critical", epss=0.2), grype_match("CVE-2099-4", "Low", kev=True),
                grype_match("CVE-2099-5", "Critical"))
    # known exploited, then severity, then how likely exploitation is
    assert ids(c) == ["CVE-2099-4", "CVE-2099-3", "CVE-2099-2", "CVE-2099-5", "CVE-2099-1"]


def test_update_to_is_the_lowest_version_with_every_known_fix():
    c = matched(grype_match("CVE-2099-1", fixed=["2.4.9"]), grype_match("CVE-2099-2", fixed=["2.11.0"]),
                grype_match("CVE-2099-3"))                     # its fix is not in the data
    assert c.update_to == "2.11.0"                             # 2.11.0 is newer than 2.4.9
    assert [x.fixed_version for x in sorted(c.cves, key=lambda x: x.cve_id)] == ["2.4.9", "2.11.0", None]


@pytest.mark.parametrize("version, fixes, expected", [
    ("2.4.3", ["2.4.5"], "2.4.5"),
    ("10.5.1", ["9.0.1", "11.1.0", "10.6.2"], "10.6.2"),       # several branches: the nearest newer one
    ("1.1.1s", ["1.1.1t", "3.0.8"], "1.1.1t"),                 # letters, as OpenSSL uses them
    ("1.1.1t", ["1.1.1s"], None),                              # not newer than the version in use
    ("2.0.0-rc1", ["2.0.0"], "2.0.0"),
    ("v1.2.12", ["1.2.13"], "1.2.13"),
    ("1.0", [], None),
])
def test_choose_fix(version, fixes, expected):
    assert choose_fix(version, fixes) == expected


def test_the_same_cve_from_two_sources_is_one_with_the_data_of_both():
    c = matched(grype_match("GHSA-aaaa", "Unknown", fixed=["2.4.5"], related=["CVE-2099-1"]),
                grype_match("CVE-2099-1", "High", epss=0.1))
    assert c.cves == [Cve("CVE-2099-1", "high", 0.1, False, "2.4.5")]


# --- what is part of ESP-IDF is updated with ESP-IDF -----------------------------------------------

IDF = "pkg:github/espressif/esp-idf@880a203a"
IDF_SBOM = {                               # names and purls as esp-idf-sbom 1.5.0 writes them
    "components": [
        {"bom-ref": "FRAMEWORK-esp-idf", "name": "esp-idf", "version": "5.5.6", "purl": IDF},
        {"bom-ref": "COMPONENT-newlib", "name": "esp_libc", "version": "v5.5.6", "purl": f"{IDF}#components/newlib"},
        {"bom-ref": "VIRTPACKAGE-newlib", "name": "newlib", "version": "4.3.0", "cpe": "cpe:2.3:a:newlib_project:newlib:4.3.0"},
        {"bom-ref": "SUBPACKAGE-freertos", "name": "freertos", "version": "10.5.1", "purl": f"{IDF}#components/freertos"},
        {"bom-ref": "COMPONENT-zlib", "name": "zlib", "version": "1.2.12", "cpe": "cpe:2.3:a:zlib:zlib:1.2.12"},
    ],
    "dependencies": [
        {"ref": "COMPONENT-newlib", "dependsOn": ["VIRTPACKAGE-newlib", "COMPONENT-zlib"]},
    ],
}


def test_a_part_of_esp_idf_gets_no_version_of_its_own_to_update_to():
    comps = read_components(IDF_SBOM)
    # newlib has no purl: it counts because it is a package inside an ESP-IDF component. zlib is a
    # component of its own, although an ESP-IDF component uses it, and ESP-IDF itself can be updated.
    assert {c.name: c.comes_with for c in comps} == {
        "esp-idf": None, "esp_libc": "ESP-IDF 5.5.6", "newlib": "ESP-IDF 5.5.6", "freertos": "ESP-IDF 5.5.6", "zlib": None}
    apply_matches(comps, {"matches": [grype_match(f"CVE-2099-{i}", fixed=["11.0"], component=c.bom_ref)
                                      for i, c in enumerate(comps)]})
    assert {c.name: c.update_to for c in comps} == {
        "esp-idf": "11.0", "esp_libc": None, "newlib": None, "freertos": None, "zlib": "11.0"}
    assert all(c.cves[0].fixed_version == "11.0" for c in comps)      # the CVE data itself is kept


@pytest.mark.parametrize("dependencies", [None, [None], [{"ref": "COMPONENT-newlib"}],
                                          [{"ref": "COMPONENT-newlib", "dependsOn": [None]}]])
def test_an_sbom_without_usable_dependencies_is_still_read(dependencies):
    comps = {c.name: c for c in read_components({**IDF_SBOM, "dependencies": dependencies})}
    assert comps["freertos"].comes_with == "ESP-IDF 5.5.6" and comps["newlib"].comes_with is None
