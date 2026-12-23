# Lab firmware (M1)

An ESP32 application built with ESP-IDF, with made-up secrets planted in it the way real IoT
firmware carries them, and old library versions with known CVEs. The tool is measured against it:
the answer key says what it should find. The image is analysed as a file. It never needs a board.

| Planted | Where | Category |
|---|---|---|
| S1 | `"wifi_pass":"..."` inside the embedded `config_default.json` | password |
| S2 | the embedded `device_key.pem`, a well-formed RSA key | private_key |
| S3 | `"Authorization: Bearer ghp_..."`, a header string in `main.c` | api_key |
| N1 | the embedded `ca_cert.pem`, a valid public CA certificate: **not a secret** | negative control |

| Library | Version | Source | CVE in the answer key |
|---|---|---|---|
| zlib | 1.2.12 | `components/zlib` | CVE-2022-37434 |
| cJSON | 1.7.10 | `components/cjson` | CVE-2019-11834 |
| libexpat | 2.4.3 | `components/expat` | CVE-2022-25235, CVE-2022-23852 |
| freertos | 10.5.1 | ESP-IDF's own component | CVE-2024-28115 (an ARM MPU issue: a match is not an exploitable vulnerability on the ESP32) |

All values come from `gen_secrets.py` with a fixed seed (491): they are the same on every machine,
and none of them is real. They are not in Git: generated files, the fetched library sources,
`build/`, `dist/` and the answer key are ignored, so the repository holds no key-shaped text
(GitHub secret scanning and our own Gitleaks would flag it).

## Build

Needs Docker; nothing else is installed on the machine. From `running-skeleton/`:

```bash
# Linux / macOS / Git Bash
docker run --rm -v "$PWD:/project" -w /project/firmware/lab-fw -e BUILD_DIR=/tmp/build \
    espressif/idf:v5.5.6 bash build.sh
```

```powershell
# Windows PowerShell
docker run --rm -v "${PWD}:/project" -w /project/firmware/lab-fw -e BUILD_DIR=/tmp/build espressif/idf:v5.5.6 bash build.sh
```

The first run pulls the image (a few GB) and takes a few minutes. `build.sh` does, in order:

1. `fetch_components.py`: downloads zlib, cJSON and expat at pinned versions and checks their SHA-256.
2. `gen_secrets.py`: writes the planted files into `main/` and the first answer key to
   `backend/evaluator/keys/answer_key.v1.json`.
3. `idf.py build`: the image, `lab-fw.bin` (first byte `0xE9`).
4. `esp-idf-sbom` 1.5.0 (`--format cyclonedx-json --rem-unused --rem-config`): the CycloneDX 1.6
   SBOM of what is linked into the image.
5. `finalize_answer_key.py`: checks that every planted item is visible in the text the tool
   extracts (printable runs of 6+ characters), that the SBOM holds the components of
   `expected_cves.json`, then writes the image's SHA-256 into the SBOM, the image's and the final
   SBOM's SHA-256, the CVEs and N1's byte range into the answer key, and puts the pair in `dist/`
   with `SHA256SUMS`. It prints byte ranges, never a value.

Without Docker, run `bash build.sh` in an ESP-IDF v5.5.6 shell.

### The clean variant (scenario B)

Add `-e VARIANT=clean` to the command. The firmware is the same (code, libraries, project name and
version), but `gen_secrets.py` writes nothing secret into it: the config has no `wifi_pass`,
`device_key.pem` holds a sentence, the token is empty. N1 stays. The tool should report no
secret in it. `finalize_answer_key.py` checks that none of the planted values is in the image. The
pair is `dist/lab-fw-clean.bin` and `dist/lab-fw-clean.cdx.json`, the key
`answer_key.clean.v1.json`; the files of the other variant are kept.

`main/` holds the planted files of the last variant built; `build.sh` writes them again each time.

## The published pair

Measure with **`dist/lab-fw.bin` and `dist/lab-fw.cdx.json`**, and keep that pair: upload both
to a GitHub Release or the team drive (not to the repository) and compare with these sums.

```
da6a18544db5ecea882fbc55db3b4748a33a3a7747b284bcba5f962a2df648a6  lab-fw.bin
54bc892dae1a88e73715f798637680dcdbb308fbfd94aaabf4d2f79db7530a01  lab-fw.cdx.json   (built 23.12.2026)
36f63d5bf53a418cb60d2fc42e74cc7182098422bd4eea5095c7de515daefa1b  lab-fw-clean.bin
17fe80320831f3d5a5eb8dfce326c35cc5c7dc427934482504c0802647687b39  lab-fw-clean.cdx.json   (built 23.12.2026)
```

- **The SBOM names the image.** `finalize_answer_key.py` writes the image's SHA-256 into the
  SBOM (`metadata.component.hashes`) before it takes the SBOM's own SHA-256 for the answer key
  and `SHA256SUMS`. The tool then shows *SBOM matches firmware*. The script refuses an SBOM that
  already names another image. An SBOM built before this (e.g. `85a3d361…`) has no such hash: the
  tool shows *SBOM not verified*, since name and version alone cannot tell two builds apart.

- **The image is reproducible.** `CONFIG_APP_REPRODUCIBLE_BUILD` and a fixed `PROJECT_VER`: two
  builds from scratch gave the same `lab-fw.bin`, byte for byte.
- **The SBOM is not.** Every run of `esp-idf-sbom` writes a new `serialNumber` and `timestamp`,
  so the SBOM's SHA-256 changes with each build, and the answer key holds the SHA-256 of the SBOM
  it was finalized with. Rebuilding therefore needs a new evaluation baseline: measure with the
  published pair, or rebuild and use the new key.

## Measure

From `running-skeleton/backend`:

```bash
python -m app.cli analyze ../firmware/lab-fw/dist/lab-fw.bin --sbom ../firmware/lab-fw/dist/lab-fw.cdx.json   # 3 times
python -m evaluator.evaluate --key evaluator/keys/answer_key.v1.json --runs 2 3 4 \
    --adjudications ../firmware/lab-fw/adjudications.v1.json        # the run ids the analyses printed
```

Evaluate on the machine that made the runs: findings are matched by a keyed fingerprint (HMAC)
whose key, `backend/data/fingerprint.key`, exists only there.

Measured on 2026-12-14 (Gitleaks 8.21.2, TruffleHog 3.88.0, Grype 0.122.1, CVE data of 2026-12-06),
three completed runs with identical results:

| | TP | FP | FN | precision | recall | found |
|---|---|---|---|---|---|---|
| combined | 3 | 0 | 0 | 1.00 | 1.00 | S1, S2, S3 |
| custom_scanner | 2 | 0 | 1 | 1.00 | 0.67 | S1, S2 |
| gitleaks | 2 | 0 | 1 | 1.00 | 0.67 | S2, S3 |
| trufflehog | 2 | 0 | 1 | 1.00 | 0.67 | S2, S3 |

N1 was not reported (correct). CVE recall: 5 / 5, among 66 matches. No finding outside the key,
so `adjudications.v1.json` is empty and precision is a number, not a range.

The clean variant, measured on 2026-12-23 (CVE data of that day), three completed runs with identical
results: no finding from any detector, N1 not reported, CVE recall 5 / 5 among 70 matches. Recall for
secrets is *not evaluated*, because its key holds none. Use `--key evaluator/keys/answer_key.clean.v1.json`,
without `--adjudications`: that file is bound to `lab-fw.bin`.

`adjudications.v1.json` holds verdicts on findings that are not in the key, by byte range, never
by value. It is in Git and reviewed like code: a verdict is a person's decision, so it carries a
name. It is bound to the image by `firmware_sha256`.

## Files

| File | What |
|---|---|
| `main/main.c`, `main/net.c` | uses every planted item (an unused constant is removed by the compiler) and calls the libraries |
| `components/*/sbom.yml` | name, version and CPE per library; the CPE vendor decides whether Grype finds a CVE (cJSON is `davegamble`) |
| `components/expat/port/expat_config.h` | what expat's `./configure` would write |
| `expected_cves.json` | the CVEs the answer key expects, each checked against Grype's output |
| `adjudications.v1.json` | verdicts on findings outside the key |
