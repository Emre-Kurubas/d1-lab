"""Lab firmware: the build script may name the image in an SBOM, but never rename one (finalize_answer_key.py)."""
import copy
import sys
from pathlib import Path

import pytest

from conftest import cyclonedx

sys.path.append(str(Path(__file__).resolve().parents[2] / "firmware" / "lab-fw"))
from finalize_answer_key import stamp  # noqa: E402 - a script of the firmware folder, not a package

IMAGE, OTHER = "a" * 64, "b" * 64
SHA1 = {"alg": "SHA-1", "content": "c" * 40}


def hashes(sbom: dict) -> list:
    return sbom["metadata"]["component"]["hashes"]


def test_an_sbom_without_a_hash_gets_the_images():
    sbom = cyclonedx()
    stamp(sbom, IMAGE)
    assert hashes(sbom) == [{"alg": "SHA-256", "content": IMAGE}]


def test_stamping_the_same_image_again_changes_nothing():
    sbom = cyclonedx(image_sha256=IMAGE)
    before = copy.deepcopy(sbom)
    stamp(sbom, IMAGE)
    assert sbom == before


@pytest.mark.parametrize("named", [OTHER, [IMAGE, OTHER]])
def test_an_sbom_that_names_another_image_is_refused_and_left_as_it_is(named):
    sbom = cyclonedx(image_sha256=named)
    before = copy.deepcopy(sbom)
    with pytest.raises(SystemExit, match="not this image's"):
        stamp(sbom, IMAGE)
    assert sbom == before


def test_hashes_of_other_algorithms_are_kept():
    sbom = cyclonedx()
    sbom["metadata"]["component"]["hashes"] = [SHA1]
    stamp(sbom, IMAGE)
    assert hashes(sbom) == [SHA1, {"alg": "SHA-256", "content": IMAGE}]
