# IoT Firmware Security Analysis Tool – MVP vertical slice

SENG 491 – Group 03. The tool of our SDD (`SENG491_Group03_SDD_v1.2`), built along the plan of
`MVP_Uygulama_Mimarisi_v0.1`. This folder started as the running skeleton; it now runs the
whole target flow of the MVP (doc section 0.2) end to end, on a synthetic sample:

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

Not in it yet (later milestones of the plan): the real ESP-IDF test firmware and answer key (M1),
the evaluator with precision / recall (M4) and reveal.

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
   | Custom scanner | our rules, rule set 0.2: `CS-PEM-01` PEM private key, `CS-PWD-01` password in a JSON config, `CS-PWD-02` `password=…` |
   | Gitleaks | `gitleaks dir` on the text |
   | TruffleHog | `trufflehog filesystem --no-verification` on the text (never tries a key against a real service) |
   | Assembly | hits with the same HMAC fingerprint become **one finding**, with every detector that found it |
   | CVE matching | Grype on the SBOM, offline: component statuses and CVEs |

3. A step that did not succeed is shown as **failed with its reason, never as "0 findings"**.
   The run gets one outcome: *Completed*, *Completed with partial results*, *Failed* or
   *Timed out* (time limit 600 s, `FWSEC_RUN_TIME_LIMIT_S`).
4. The Results screen lists the secrets (category, the detectors that found it, the byte range
   in the image), the CVEs per SBOM component, the components that could not be checked and why,
   and the details of a finding and of the run (hashes, tool versions, rule set, CVE data).
5. Once the run finishes, **Export JSON** downloads the stored result as a versioned file. You can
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

Expected with all tools: outcome *Completed*, **3 secrets**; CVE matching finds all five
candidate CVEs of the doc (zlib CVE-2022-37434, cJSON CVE-2019-11834, libexpat CVE-2022-25235 and
CVE-2022-23852, mbedtls CVE-2023-43615) among ~68, and lists `lwip` as *not evaluated: version
missing*.

Things to show:

- **Partial results:** rename `tools/bin/trufflehog(.exe)` and run again: TruffleHog is
  `failed: trufflehog is not installed`, the outcome is *Completed with partial results*, the
  three secrets are still there.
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
answer has the same keys as the UI's mock. Where the three tools are installed, one more test
runs them end to end on the demo sample.

## Where things are

| Path | SDD module |
|---|---|
| `frontend/src/pages/`, `components/` | Module 1 Web UI: Start and Results screens, detail panels |
| `frontend/src/api.js`, `hooks/useRunPolling.js`, `mocks/` | the UI side of the API contract |
| `backend/app/main.py` | Module 2 API: start, list, open, export and delete runs |
| `backend/app/runner.py`, `pipeline.py`, `outcome.py` | Module 2: background run, one at a time, time limit, step order, outcome |
| `backend/app/validation.py`, `extraction.py` | Module 3: input validation, text + source map |
| `backend/app/detectors/` | Module 4: `Hit`, categories, fingerprint, locate; custom rules, Gitleaks, TruffleHog |
| `backend/app/assembly.py` | Module 4: one finding per secret |
| `backend/app/cve.py` | Module 5: SBOM → Grype → component statuses and CVEs |
| `backend/app/store.py` | Run Store: SQLite tables of doc section 4.4; adds missing columns to an old `runs.db` |
| `backend/app/tools.py` | finds the tools (`tools/bin`, then `PATH`) and runs them within the time limit |
| `samples/` | generator of the fake ESP32 image, demo SBOM |
| `tools/versions.lock`, `scripts/` | pinned tool versions, install and check scripts |

## Notes for the team (measured while building this)

- **TruffleHog drops private keys it cannot parse.** Random base64 between PEM headers is found
  by Gitleaks and our rule, not by TruffleHog. The planted S2 must be a well-formed key (the
  generator makes one in pure Python; for M1, `openssl genrsa` in `gen_secrets.py` will do).
- **CPEs decide whether Grype finds a CVE.** NVD lists cJSON as `cpe:2.3:a:davegamble:cjson`
  (not `cjson_project`) and Mbed TLS 3.x as `cpe:2.3:a:trustedfirmware:mbed_tls` (not `arm`).
  With other vendor names CVE-2019-11834 and CVE-2023-43615 are not matched. The `sbom.yml`
  files of M1 should use the names of the demo SBOM.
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
