# IoT Firmware Security Analysis Tool – MVP vertical slice

SENG 491 – Group 03. The tool of our SDD (`SENG491_Group03_SDD_v1.2`), built along the plan of
the MVP architecture doc (now [`docs/mvp-architecture.md`](docs/mvp-architecture.md), v0.2). This
folder started as the running skeleton; it now runs the whole target flow of the MVP (doc section
0.2) end to end, from the UI or the command line, on a synthetic sample and on the real ESP-IDF
lab firmware, and measures the result against an answer key:

```
 Browser (React)                     Backend (FastAPI, 127.0.0.1:8000)
 ─────────────────                   ──────────────────────────────────────────────────────
 1 firmware.bin + sbom.cdx.json ──►  POST /api/runs ─► validate ─► run (in_progress)
   ◄── 202 {"run_id": 7}                                   │ background thread, one run at a time
 2 every 2 s GET /api/runs/7 ──►    extraction ─► custom_scanner ─► gitleaks ─► trufflehog
   ◄── step statuses                       └──────────────► assembly (one finding per secret)
 3 finished: secrets, CVEs,          cve_matching (SBOM ─► Grype, offline)
   details                           └─► SQLite: run, step, secret_finding, detector_hit,
                                                 sbom_component, cve_finding
```

```
 Command line (separate):  python -m app.cli analyze lab-fw.bin --sbom lab-fw.cdx.json      (M2)
                           python -m evaluator.evaluate --key answer_key.v1.json --runs 2 3 4
                           ─► TP / FP / FN, precision / recall ─► evaluation_result table  (M4)
 Lab firmware:             firmware/lab-fw, built with ESP-IDF v5.5.6 in Docker            (M1)
```

Not in it: *reveal* (showing a secret's value), the first item of the doc's cut list. The AI
assistant / agent features are SENG 492.

## What it does

1. On **Start analysis** you choose a firmware image and its build SBOM. The server checks them:
   a file that is not an ESP32 image (first byte `0xE9`) or an SBOM that is not CycloneDX JSON is
   **rejected with a reason (422), and no run is created**. If an analysis is already running
   the answer is **409**, and again nothing is created.
2. Otherwise the server answers **202** at once and runs six steps in the background. The
   Results screen shows each step's status, refreshed every 2 seconds:

   | Step | Does |
   |---|---|
   | Extraction | readable text of the image (like `strings -n 6`) plus a source map: line *n* → its byte range in the image |
   | Custom scanner | our rules, rule set 0.3: `CS-PEM-01` PEM private key, `CS-PWD-01` password in a JSON config, `CS-PWD-02` `password=…`, `CS-PWD-03` `password: …`, `CS-URL-01` password in a URL |
   | Gitleaks | `gitleaks dir` on the text |
   | TruffleHog | `trufflehog filesystem --no-verification` on the text (never tries a key against a real service) |
   | Assembly | hits with the same HMAC fingerprint become **one finding**, with every detector that found it |
   | CVE matching | Grype on the SBOM, offline: component statuses and CVEs, with severity, exploitation likelihood (EPSS) and the version to update to |

   Before the steps, when the run is created, the server checks that **the SBOM belongs to the
   firmware** (`backend/app/sbom_check.py`). The Results screen shows the answer under the run's
   name:

   | Check | When | Then |
   |---|---|---|
   | **SBOM matches firmware** | the SBOM names this image's SHA-256 (`metadata.component.hashes`; our builds write it) | all steps run. This links the two files; it does not show that the SBOM's component list is complete or correct. |
   | **SBOM mismatch** | it names another image's SHA-256, or, without one, a project name, version or ESP-IDF version that both files give differs | the secret steps run; **CVE matching does not** (*not run: SBOM mismatch*), so the CVEs of an SBOM that does not match are not attributed to this firmware |
   | **SBOM not verified** | no usable SHA-256 and no difference: "could not verify", not "they differ" | all steps run; the CVE list says its CVEs are the SBOM's |

   A matching name and version never count as verified: two builds of one project share them.
   The supported SBOM producer is **esp-idf-sbom**. Without a SHA-256, an SBOM from another tool
   that spells the project name or version differently can be reported as a mismatch although it
   belongs to the firmware.

3. A step that did not succeed is shown as **failed with its reason, never as "0 findings"**.
   The run gets one outcome: *Completed*, *Completed with partial results*, *Failed* or
   *Timed out* (time limit 600 s, `FWSEC_RUN_TIME_LIMIT_S`).
4. The Results screen lists the secrets (category, the detectors that found it, the byte range
   in the image), the CVEs per SBOM component with the version to update to and the most urgent CVE first, the components that could not be checked and why,
   and the details of a finding and of the run (hashes, tool versions, rule set, CVE data).
5. **Click a step** to see what it did in this run: the extracted text (searchable, every found
   secret masked by the server), each detector's rules or command and its hits in their line of
   text, how the hits were merged into findings, and the CVE result per SBOM component. The
   **i** on a step says in one sentence what the step does.
6. Once the run finishes, **Export JSON** downloads the stored result as a versioned file. You can
   export any finished outcome. The file excludes secret values, fingerprints and raw tool reports.

**No secret value is stored or shown.** The database holds categories, byte ranges and a keyed
fingerprint (HMAC, key in `backend/data/fingerprint.key`); the API sends none of the values or
fingerprints. The UI draws every value as `••••••••`. The raw tool reports, which do contain
values, stay in `backend/data/runs/<id>/` (not in Git).

## Requirements

| Tool | Version | Notes |
|---|---|---|
| Python | 3.11 or newer | `python --version` |
| Node.js | 20.19+ or 22.12+ (Vite) | `node --version` |
| Gitleaks, TruffleHog, Grype | pinned in [`tools/versions.lock`](tools/versions.lock) | installed by the script below |

Runs on Linux (Kali / Ubuntu, the SDD's analysis workstation), Windows and macOS. A missing
tool does not stop the app: its step is `failed: <tool> is not installed` and the outcome is
*Completed with partial results*.

## Install

```bash
git clone https://github.com/Emre-Kurubas/d1-lab.git
cd d1-lab/running-skeleton

# 1. analysis tools into tools/bin (no root, no PATH change), plus Grype's CVE database (~100 MB, once)
bash scripts/install_tools.sh                                   # Linux
powershell -ExecutionPolicy Bypass -File scripts\install_tools.ps1   # Windows

# 2. backend
cd backend
python3 -m venv .venv            # Ubuntu may first need: sudo apt install python3-venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
cd ..

# 3. frontend
cd frontend
npm ci
npm run build                    # writes frontend/dist, which the backend serves
cd ..
```

`scripts/check_tools.sh` (or `.ps1`) prints which tool versions the backend will use.
The CVE database is only updated by running `grype db update` yourself; an analysis never goes
online (FR-CVE-004).

## Run

```bash
cd backend
source .venv/bin/activate        # Windows: .venv\Scripts\activate
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open <http://127.0.0.1:8000>. Keep the default single worker: the "one run at a time" lock lives
in the process. The server answers only requests addressed to `127.0.0.1` / `localhost`.

**Development mode:** keep the backend running, then `cd frontend && npm run dev` and open
<http://127.0.0.1:5173>; Vite forwards `/api` to the backend.
**Without a backend:** `VITE_USE_MOCK=1 npm run dev` answers every call from
`frontend/src/mocks/` (the header then says *MOCK DATA*).

## Demo

```bash
python samples/make_sample_firmware.py   # writes samples/demo-firmware.bin (same file every time)
```

Choose `samples/demo-firmware.bin` and `samples/demo-sbom.cdx.json`, press *Start analysis*.
The sample hides the planted items of the architecture doc (Table 3), all made up:

| Planted | How it sits in the image | Found by (measured) |
|---|---|---|
| S1 password | `{"wifi_ssid":"LabNet","wifi_pass":"…"}` | Custom scanner only |
| S2 private key | embedded PEM RSA key | Custom scanner, Gitleaks, TruffleHog → **one finding** |
| S3 API key | `Authorization: Bearer ghp_…` | Gitleaks, TruffleHog → **one finding** |
| N1 certificate (not a secret) | embedded PEM certificate | nobody (correct) |

Expected with all tools: *SBOM matches firmware*, outcome *Completed*, **3 secrets**; CVE matching finds all five
candidate CVEs of the doc (zlib CVE-2022-37434, cJSON CVE-2019-11834, libexpat CVE-2022-25235 and
CVE-2022-23852, mbedtls CVE-2023-43615) among ~68, and lists `lwip` as *not evaluated: version
missing*.

Things to show:

- **Partial results:** rename `tools/bin/trufflehog(.exe)` and run again: TruffleHog is
  `failed: trufflehog is not installed`, the outcome is *Completed with partial results*, the
  three secrets are still there.
- **SBOM mismatch:** choose `demo-firmware.bin` with the lab firmware's `lab-fw.cdx.json` (or
  `lab-fw.bin` with `demo-sbom.cdx.json`): *SBOM mismatch*, the secrets are found, CVE matching
  is *not run*, and the CVE column says *Not checked (SBOM mismatch)*, never 0. Before this check
  the second pair gave *Completed* with 76 CVEs, 12 of them for mbedtls, which `lab-fw.bin` does
  not contain. In mock mode, run #0008 shows a mismatch.
- **409:** start a second analysis while one runs (or with `curl`, below).
- **422:** choose any non-firmware file (e.g. this README) as the firmware image.
- **F5** on the Results screen keeps the run: it comes from the database.
- In **Hardcoded secrets**, choose a detector under **View** to see its individual reports and rule names. **Combined** brings back the merged list. In mock mode, #0007 has repeated reports and a failed detector, #0006 shows zero after a successful scan, and #0005 shows **Not checked** for secrets.
- **Export JSON** on the Results screen saves `run-0001.json` for run #0001.
- **Delete run** asks for confirmation and removes the finished run and its local work files.

The same without the UI:

```bash
curl -F firmware=@samples/demo-firmware.bin -F sbom=@samples/demo-sbom.cdx.json http://127.0.0.1:8000/api/runs
curl http://127.0.0.1:8000/api/runs/1
```

The interactive API description is at <http://127.0.0.1:8000/docs>; the contract between UI and
backend is [`docs/api-contract.md`](docs/api-contract.md).

## Measure: lab firmware, command line, evaluator

The measurement of the MVP (doc M1, M2, M4), on an ESP32 image we build ourselves with planted,
made-up secrets and old libraries. Building it needs Docker only; see
[`firmware/lab-fw/README.md`](firmware/lab-fw/README.md).

```bash
# 1. build the image, its SBOM and the answer key (from running-skeleton/)
docker run --rm -v "$PWD:/project" -w /project/firmware/lab-fw -e BUILD_DIR=/tmp/build \
    espressif/idf:v5.5.6 bash build.sh

# 2. analyse it three times, without the UI (the runs also show up in the UI)
cd backend
python -m app.cli analyze ../firmware/lab-fw/dist/lab-fw.bin --sbom ../firmware/lab-fw/dist/lab-fw.cdx.json

# 3. measure the runs against the answer key, with the run ids step 2 printed
python -m evaluator.evaluate --key evaluator/keys/answer_key.v1.json --runs 2 3 4 \
    --adjudications ../firmware/lab-fw/adjudications.v1.json
```

`app.cli` exits with 0 for *Completed*, 1 for any other outcome, 2 for a rejection (invalid input,
or an analysis already running; nothing is created). It and the server see each other's run
through the database, so there is still only one analysis at a time.

The evaluator imports nothing from `app/` and the answer key never reaches the pipeline
(FR-MEA-003). It matches secrets by fingerprint, so it runs on the machine that made the runs
(`data/fingerprint.key`). It prints, and stores in `evaluation_result`, per run: TP / FP / FN,
precision and recall combined and per detector, the negative control, CVE recall, and whether the
completed runs are true repeats (same image, SBOM, tool versions, rule set, settings, CVE data).
A finding that is not in the key and has no verdict in the adjudications file is *not evaluated*:
precision is then shown as a range, never as a number that hides it. A detector whose step did
not succeed is *not evaluated*, never 0.

Measured result (three completed runs, identical): all 3 secrets found, 0 false alarms, the
certificate (N1) not reported, CVE recall 5 / 5; each detector alone found 2 of the 3.

### Scenarios

`-e VARIANT=clean` in step 1 builds the same firmware without the planted secrets
(`dist/lab-fw-clean.*`, answer key `answer_key.clean.v1.json`). With it, the two questions "does the
tool raise false alarms?" and "does it notice an SBOM of another build?" can be measured:

| | Firmware | SBOM | SBOM check | Secrets | CVE matches |
|---|---|---|---|---|---|
| A | `lab-fw.bin` | `lab-fw.cdx.json` | matches | 3 of 3, 0 false alarms | 70 |
| B | `lab-fw-clean.bin` | `lab-fw-clean.cdx.json` | matches | 0, 0 false alarms | 70 |
| E1 | `lab-fw.bin` | `demo-sbom.cdx.json` | mismatch | 3 | not checked (before the check: 76 matches attributed using the wrong SBOM) |
| E2 | `lab-fw.bin` | `lab-fw-clean.cdx.json` | mismatch | 3 | not checked |

Measured on 2026-12-23 (Gitleaks 8.21.2, TruffleHog 3.88.0, Grype 0.122.1, CVE data of 2026-12-23).
A and B have the same libraries, so the same CVEs. In E2 both files say `lab-fw 1.0.0`: only the
image's SHA-256 tells the builds apart. The check does not compare libraries, so it also refuses an
SBOM of another build that happens to list the same ones.

### Published firmware

The lab firmware shows whether planted secrets are found. False alarms are checked on images that
open-source ESP32 projects publish (WLED, ESPHome, OpenMQTTGateway, Tasmota):

```bash
python ../firmware/real/check.py     # from backend/
```

It compares the findings with a reviewed list. What it found and what the tool still misses:
[`firmware/real/README.md`](firmware/real/README.md).

## Tests

The stored outcomes of older runs are kept. The current outcome rules apply to new analyses.

```bash
cd backend
python -m pytest -q
```

The tests use recorded tool outputs (`tests/fixtures/`, values replaced by placeholders), so they
pass on a machine without the tools. They check the detector adapters, locating a hit in the
image, merging, CVE statuses, the outcome rules, `202` / `409` / `422` / `404`, that a missing
tool is a failed step and not zero findings, that no secret value reaches the API or the
database, that a run interrupted by a crash is closed as `failed: interrupted`, and that the API
answer has the same keys as the UI's mock. They check the firmware-SBOM check (each rule, more
than one SHA-256 never verifies, a mismatch by SHA-256 and one by project name keep the secrets
and store no CVE, older runs have no check) and that the demo SBOM names the generated demo image. They also check the command line (stores a run,
rejections create nothing, a server run is left alone, Ctrl+C closes the run as interrupted), the
evaluator (scores, the negative control, verdicts, not-evaluated detectors, repeat check, no value
in its output or table), that its fingerprint copy equals the pipeline's, that it imports nothing
from `app/`, and that Grype is told to stay offline and accept an older database. Where the three
tools are installed, one more test runs them end to end on the demo sample.

## Where things are

| Path | SDD module |
|---|---|
| `frontend/src/pages/`, `components/` | Module 1 Web UI: Start and Results screens, detail panels |
| `frontend/src/api.js`, `hooks/useRunPolling.js`, `mocks/` | the UI side of the API contract |
| `backend/app/main.py` | Module 2 API: start, list, open, export and delete runs, the masked text |
| `backend/app/text_view.py` | the extracted text for the step details, every found secret masked; fails closed |
| `frontend/src/components/steps/` | the step details panel: extraction, detectors, assembly, CVE matching |
| `backend/app/runner.py`, `pipeline.py`, `outcome.py` | Module 2: background run, one at a time, time limit, step order, outcome |
| `backend/app/validation.py`, `extraction.py` | Module 3: input validation, text + source map |
| `backend/app/sbom_check.py` | Module 3: does the SBOM belong to the firmware (SHA-256, then ESP-IDF app description) |
| `backend/app/detectors/` | Module 4: `Hit`, categories, fingerprint, locate; custom rules, Gitleaks, TruffleHog, the noise filter |
| `backend/app/assembly.py` | Module 4: one finding per secret |
| `backend/app/cve.py` | Module 5: SBOM → Grype → component statuses and CVEs |
| `backend/app/store.py` | Run Store: SQLite tables of doc section 4.4; adds missing columns to an old `runs.db` |
| `backend/app/tools.py` | finds the tools (`tools/bin`, then `PATH`) and runs them within the time limit |
| `backend/app/cli.py` | Module 2: `python -m app.cli analyze`, the same analysis without the UI |
| `backend/evaluator/` | Module 6: answer key vs. stored runs → `evaluation_result`; imports nothing from `app/` |
| `firmware/real/` | published firmware as a test set for false alarms |
| `firmware/lab-fw/` | the ESP-IDF lab firmware, its planted items, expected CVEs and verdicts (M1) |
| `samples/` | generator of the fake ESP32 image, demo SBOM |
| `tools/versions.lock`, `scripts/` | pinned tool versions, install and check scripts |
| `docs/mvp-architecture.md` | the MVP architecture doc, v0.2 |

## Notes for the team (measured while building this)

- **TruffleHog drops private keys it cannot parse.** Random base64 between PEM headers is found
  by Gitleaks and our rule, not by TruffleHog. The planted S2 must be a well-formed key; the lab
  firmware's `gen_secrets.py` builds one in pure Python from a seed (OpenSSL cannot be seeded).
- **CPEs decide whether Grype finds a CVE.** NVD lists cJSON as `cpe:2.3:a:davegamble:cjson`
  (not `cjson_project`) and Mbed TLS 3.x as `cpe:2.3:a:trustedfirmware:mbed_tls` (not `arm`).
  With other vendor names CVE-2019-11834 and CVE-2023-43615 are not matched.
- **Grype refuses a CVE database older than 5 days** unless told otherwise. The tool never updates
  it during a run, so every analysis failed at CVE matching 5 days after the last
  `grype db update`. Fixed with `GRYPE_DB_VALIDATE_AGE=false`; the run's `cve_snapshot` shows how
  old the data is. Update it with `grype db update` before a measurement anyway.
- **An SBOM lists only what is linked.** The lab firmware does not use Mbed TLS, so
  `esp-idf-sbom --rem-unused` leaves it out, and the doc's v0.1 mbedtls CVE was replaced.
- Both Gitleaks and TruffleHog count text lines from 1, like our source map.

## Screenshots

The [Group 03 Part B submission](docs/submission/SENG491_Group03_Skeleton.pdf) shows the earlier
running skeleton with [the sample files selected](docs/submission/start.png) and [the stored run
after a page reload](docs/submission/results.png). That run recorded 31 extracted lines and one
finding each from Gitleaks 8.30.1 and the custom scanner. The screenshots below show the current
MVP flow.

Start analysis:

![Start analysis screen](docs/screenshots/01-start-analysis-screen.png)

Results, all tools installed:

![Results screen](docs/screenshots/03-results-screen.png)

While the analysis runs:

![Results while running](docs/screenshots/04-results-while-running.png)

TruffleHog missing: a failed step, partial results, not zero:

![Partial results](docs/screenshots/05-partial-results.png)
