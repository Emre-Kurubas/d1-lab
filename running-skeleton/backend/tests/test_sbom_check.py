"""Firmware-SBOM check (app/sbom_check.py): verified only by the image's SHA-256, a mismatch by a
different SHA-256 or by an identity both files give and that differs, unverified otherwise."""
import hashlib

from app.sbom_check import app_description, check
from conftest import cyclonedx, esp_image, firmware

IMAGE = esp_image()
SHA = hashlib.sha256(IMAGE).hexdigest()
OTHER = hashlib.sha256(b"another image").hexdigest()


def test_app_description_is_read_from_the_image():
    assert app_description(IMAGE) == {"project": "lab-fw", "version": "1.0.0", "idf": "v5.5.6"}
    assert app_description(firmware("no app description here")) is None


def test_the_image_sha256_in_the_sbom_verifies_the_pair():
    result = check(IMAGE, cyclonedx(image_sha256=SHA), SHA)
    assert (result.status, result.basis) == ("verified", "hash")


def test_hash_spelling_does_not_matter():
    sbom = cyclonedx()
    sbom["metadata"]["component"]["hashes"] = [{"alg": "sha-256", "content": SHA.upper()}]
    assert check(IMAGE, sbom, SHA).status == "verified"


def test_another_image_sha256_is_a_mismatch_even_when_name_and_version_agree():
    result = check(IMAGE, cyclonedx(image_sha256=OTHER), SHA)
    assert (result.status, result.basis) == ("mismatch", "hash")
    assert OTHER[:12] in result.reason and SHA[:12] in result.reason


def test_several_different_sha256_values_never_verify():  # R04
    result = check(IMAGE, cyclonedx(image_sha256=[SHA, OTHER]), SHA)
    assert result.status == "unverified"
    assert "several different SHA-256" in result.reason


def test_an_invalid_hash_counts_as_no_hash():
    result = check(IMAGE, cyclonedx(image_sha256="not-a-hash"), SHA)
    assert result.status == "unverified"
    assert "not a valid hash" in result.reason


def test_without_a_hash_matching_name_and_version_is_only_unverified():
    result = check(IMAGE, cyclonedx(), SHA)
    assert (result.status, result.basis) == ("unverified", "identity")
    assert "two builds can share" in result.reason


def test_without_a_hash_a_different_project_or_version_is_a_mismatch():  # R05
    for sbom, field in ((cyclonedx(name="project-smart-plug", bom_ref="PROJECT-smart-plug"), "project name"),
                        (cyclonedx(version="2.0.0"), "version"),
                        (cyclonedx(idf="5.4.1"), "ESP-IDF version")):
        result = check(IMAGE, sbom, SHA)
        assert (result.status, result.basis) == ("mismatch", "identity"), field
        assert result.reason == f"the SBOM names no SHA-256 for the image; {field} differs"


def test_a_non_esp_idf_project_name_is_compared_as_written():
    result = check(IMAGE, cyclonedx(name="esp32-app", bom_ref=None, version="0.3.1", idf=None), SHA)
    assert result.status == "mismatch"
    assert result.reason.endswith("; project name differs; version differs")


def test_fields_only_one_file_gives_or_gives_in_another_form_are_not_compared():
    dirty = esp_image(idf="v5.5.6-dirty")
    sha = hashlib.sha256(dirty).hexdigest()
    result = check(dirty, cyclonedx(idf="5.4.1"), sha)          # not a release tag: not compared
    assert (result.status, result.basis) == ("unverified", "identity")
    result = check(IMAGE, cyclonedx(name=None, version=None, idf=None), SHA)
    assert (result.status, result.basis) == ("unverified", "none")


def test_an_image_without_app_description_cannot_be_verified_by_identity():
    plain = firmware("text")
    result = check(plain, cyclonedx(name="anything", version="9"), hashlib.sha256(plain).hexdigest())
    assert (result.status, result.basis) == ("unverified", "none")
    assert "no ESP-IDF app description" in result.reason


def test_odd_sbom_shapes_do_not_break_the_check():
    for sbom in ({"bomFormat": "CycloneDX"}, {"bomFormat": "CycloneDX", "metadata": "x", "components": "y"},
                 {"bomFormat": "CycloneDX", "metadata": {"component": {"hashes": ["x", {"alg": 1}]}}}):
        assert check(IMAGE, sbom, SHA).status == "unverified"
