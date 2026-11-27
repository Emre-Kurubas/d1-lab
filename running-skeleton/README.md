# IoT Firmware Security Analysis Tool – Running Skeleton

SENG 491 – Group 03. This is the running skeleton of the tool described in the Group 03 Software Design Description.
It has almost no features. Its job is to show that the main parts
of the system work together:

```
 Web UI (React)  ──HTTP──►  API (FastAPI)  ──►  Input Validation
 one screen                 POST /api/runs        │
                            GET  /api/runs        ▼
                                  │          Run Orchestrator ──► text extraction
                                  │                │          ──► Gitleaks (external tool)
                                  ▼                ▼          ──► custom scanner (1 rule)
                              Run Store  ◄─────────┘
                          SQLite + one work area per run
```

One screen calls one API endpoint, which writes a run to the SQLite database; the same screen
reads the stored runs back through a second endpoint. On the way, the run calls one real
external tool (Gitleaks), because whether our tools work together is the biggest early risk.

## What it does

1. You pick a firmware image and an SBOM on the **Start analysis** screen and press *Start analysis*.
2. The server checks the files. A file that is not an ESP32 image (first byte `0xE9`) or an SBOM
   that is not CycloneDX JSON is **rejected with a reason, and no run is created**.
3. Otherwise it creates a run in the database and runs three steps:
   - **Extraction** – pulls the readable text out of the binary image (like `strings`) and writes
     a text file plus a *source map* (which bytes of the image each line came from).
   - **Gitleaks** – runs `gitleaks dir <text file> --report-format json --exit-code 2` and counts
     the findings in its JSON report.
   - **Custom scanner** – one rule, `CS-PEM-01`, which finds PEM private keys.
4. Each step gets its own status. A step that could not run is shown as **failed with a reason,
   never as "0 findings"**. The run then gets one outcome: *Completed*, *Completed with partial
   results* or *Failed*.
5. The list of previous analyses shows every run with its outcome and step statuses.

No secret value is stored or shown: the database holds only the number of findings per step.

## Requirements

Developed for the analysis workstation of the SDD (Kali Linux or Ubuntu). It also runs on
Windows and macOS for development.

| Tool | Version | Check with |
|---|---|---|
| Python | 3.11 or newer | `python3 --version` |
| Node.js | 20.19+ or 22.12+ (needed by Vite) | `node --version` |
| Gitleaks | 8.19 or newer (has the `gitleaks dir` command) | `gitleaks version` |

Gitleaks is optional for starting the app: without it, the Gitleaks step is reported as
`failed: gitleaks is not installed` and the run ends as *Completed with partial results*.

Installing Gitleaks: on Kali, `sudo apt install gitleaks`. On Ubuntu the packaged version can be
older than 8.19, so download `gitleaks_<version>_linux_x64.tar.gz` from
<https://github.com/gitleaks/gitleaks/releases>, extract it and move `gitleaks` into a folder on
your `PATH` (for example `/usr/local/bin`).

## Install

```bash
git clone https://github.com/Emre-Kurubas/d1-lab.git
cd d1-lab
cd running-skeleton

# backend
cd backend
python3 -m venv .venv            # on Ubuntu you may first need: sudo apt install python3-venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cd ..

# frontend
cd frontend
npm install
npm run build                    # writes frontend/dist, which the backend serves
cd ..
```

## Run

```bash
cd backend
source .venv/bin/activate
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open <http://127.0.0.1:8000>. The server listens on the loopback interface only and answers only
requests addressed to `127.0.0.1` or `localhost`. Any other request, and a request that changes
something from a page of another site, gets `403` (SDD 5.2).

**Development mode** (UI reloads on every change): keep the backend running as above, then in a
second terminal run `cd frontend && npm run dev` and open <http://127.0.0.1:5173>. Vite forwards
`/api` to the backend.

## Try it

```bash
python3 samples/make_sample_firmware.py     # writes samples/demo-firmware.bin
```

On the Start analysis screen choose `samples/demo-firmware.bin` and `samples/demo-sbom.cdx.json`,
then press *Start analysis*. Expected result:

| Step | With Gitleaks installed | Without Gitleaks |
|---|---|---|
| Extraction | succeeded · 31 lines | succeeded · 31 lines |
| Gitleaks | succeeded · 1 found | failed: gitleaks is not installed |
| Custom scanner | succeeded · 1 found | succeeded · 1 found |
| Outcome | Completed | Completed with partial results |

To see a rejection, choose any non-firmware file (for example this README) as the firmware image.
The message *"Rejected: the file is not a supported ESP32 image. No run was created."* appears and
the list does not change.

The same without the UI:

```bash
curl -F firmware=@samples/demo-firmware.bin -F sbom=@samples/demo-sbom.cdx.json http://127.0.0.1:8000/api/runs
curl http://127.0.0.1:8000/api/runs
```

The interactive API description is at <http://127.0.0.1:8000/docs>.

## Tests

```bash
cd backend
pip install -r requirements-dev.txt
python -m pytest -q
```

The tests check that a rejected file creates no run, that an accepted file runs all three steps
and is stored, that a tool that cannot be started is a failed step (never "0 findings"), and that
a request for another host name or from another site is refused with `403`.

## Where things are

| Path | SDD module |
|---|---|
| `frontend/src/App.jsx` | 4.1 Web UI – the Start analysis screen |
| `backend/app/main.py` | 4.2 API Layer – `POST /api/runs`, `GET /api/runs` |
| `backend/app/validation.py` | 4.3 Input Validation |
| `backend/app/pipeline.py` | 4.4 Run Orchestrator, 4.5 Text Extractor, 4.6 Secret Detection |
| `backend/app/store.py` | 4.10 Run Store – tables `run` and `step` of SDD Section 6 |
| `backend/data/` | created on first start: `runs.db` and one work area per run (not in Git) |
| `samples/` | a generator for a fake ESP32 image and a small CycloneDX SBOM |

## Not in the skeleton yet

TruffleHog, CVE matching, the Results screen and Details panel, combined findings, reveal and
export, pinned tool versions (`versions.lock`) and the run time limit. Each is designed in the SDD
and will be added on top of this structure.

## Screenshots

The [Group 03 Part B submission](docs/submission/SENG491_Group03_Skeleton.pdf) shows the [sample files selected before analysis](docs/submission/start.png) and the [stored run after reloading the page](docs/submission/results.png). Run #0001 completed with 31 extracted lines. Gitleaks 8.30.1 and the custom scanner each reported one finding.

Start analysis screen with two stored runs (taken on a machine without Gitleaks, so its step is
shown as failed and the outcome is partial):

![Start analysis screen](docs/screenshots/01-start-analysis-screen.png)

The two API endpoints:

![API endpoints](docs/screenshots/02-api-endpoints.png)
