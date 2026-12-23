#!/usr/bin/env bash
# Build the lab firmware, its CycloneDX SBOM and the answer key, in an ESP-IDF v5.5.6 environment.
# From running-skeleton/:
#   docker run --rm -v "$PWD:/project" -w /project/firmware/lab-fw -e BUILD_DIR=/tmp/build \
#       espressif/idf:v5.5.6 bash build.sh
# BUILD_DIR outside the mounted folder makes the build much faster on Windows and macOS.
# Add -e VARIANT=clean for the same firmware without planted secrets (dist/lab-fw-clean.*).
set -euo pipefail
cd "$(dirname "$0")"
BUILD_DIR="${BUILD_DIR:-build}"
VARIANT="${VARIANT:-planted}"
ESP_IDF_SBOM_VERSION=1.5.0

python3 fetch_components.py
python3 gen_secrets.py --variant "$VARIANT"
idf.py -B "$BUILD_DIR" build
pip install --quiet --disable-pip-version-check "esp-idf-sbom==$ESP_IDF_SBOM_VERSION"
# --rem-unused: only what is linked into the image; --rem-config: no configuration-only components
python3 -m esp_idf_sbom create "$BUILD_DIR/project_description.json" --format cyclonedx-json \
    --rem-unused --rem-config --output-file "$BUILD_DIR/lab-fw.cdx.json"
python3 finalize_answer_key.py --bin "$BUILD_DIR/lab-fw.bin" --sbom "$BUILD_DIR/lab-fw.cdx.json" \
    --variant "$VARIANT"

# in a container the files belong to root: give them back to the owner of this folder
if [ "$(id -u)" = 0 ]; then
    owner="$(stat -c %u:%g .)"
    chown -R "$owner" dist main components ../../backend/evaluator/keys sdkconfig 2>/dev/null || true
    [ "$BUILD_DIR" = build ] && chown -R "$owner" build 2>/dev/null || true
fi
