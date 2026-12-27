# API contract: web UI ↔ backend

The UI and the backend agree on these requests and this JSON. That lets both sides work in
parallel: the UI runs on `frontend/src/mocks/*.json` (`VITE_USE_MOCK=1`), and
`backend/tests/test_api.py::test_run_answer_matches_the_ui_contract` fails if the backend's
answer and `mocks/run-finished.json` stop having the same keys. **Change both together.**

The server listens on `127.0.0.1:8000` only. A request for another host name, or a request that
changes something from a page of another site, gets `403`.

## Requests

| Request | Does | Answers |
|---|---|---|
| `GET /api/runs` | Stored runs, newest first | `200` short list (below), no findings |
| `POST /api/runs` (multipart: `firmware`, `sbom`) | Validates the files, starts the run in the background | `202 {"run_id": 7}` · `422` a file was rejected · `409` another analysis is running |
| `GET /api/runs/{id}` | Everything about one run | `200` run (below) · `404` |
| `GET /api/runs/{id}/text` | The extracted text of a finished run, every found secret masked | `200` text (below) · `404` no such run · `409` not sent, `detail` says why |
| `GET /api/runs/{id}/export` | Download a stored, finished run as JSON | `200` file · `404` no such run · `409` still running |
| `DELETE /api/runs/{id}` | Remove a finished run, its findings and its retained work files | `204` deleted · `404` no such run · `409` still running · `500` file cleanup failed |

`422` and `409` create no run. Their body is `{"detail": "<message for the Analyst>"}`.

Only one analysis runs at a time. The UI polls `GET /api/runs/{id}` every 2 s until
`state` is `"finished"`.

## `GET /api/runs/{id}`

While the run is in progress the shape is the same: `state` is `"in_progress"`, `outcome` is
`null`, steps are `pending` / `running`, and `secrets`, `components`, `cves` are empty.
See `frontend/src/mocks/run-running.json` and `run-finished.json` for full examples.

```jsonc
{
  "id": 7,
  "name": "lab-fw",
  "firmware_name": "lab-fw.bin",
  "state": "finished",                       // in_progress | finished
  "outcome": "completed_with_partial_results", // completed | completed_with_partial_results | failed | timed_out | null
  "outcome_reason": "steps did not succeed: trufflehog",
  "started_at": "2026-12-06T10:02:11Z",
  "finished_at": "2026-12-06T10:02:16Z",
  "firmware_sha256": "…",
  "sbom_sha256": "…",
  "provenance": {
    "tool_versions": {"gitleaks": "8.21.2", "trufflehog": null, "grype": "0.122.1"},  // null = not installed
    "rule_set_version": "0.3",
    "cve_snapshot": "schema v6.1.10, built 2026-12-06T06:20:04Z",
    "step_settings": {"min_string_length": 6, "run_time_limit_s": 600}
  },
  "steps": [   // always these six, in this order
    {"name": "extraction",     "status": "succeeded", "finding_count": 55, "ignored_count": null, "error_reason": null},
    {"name": "custom_scanner", "status": "succeeded", "finding_count": 2,  "ignored_count": 0, "error_reason": null},
    {"name": "gitleaks",       "status": "succeeded", "finding_count": 2,  "ignored_count": 5, "error_reason": null},
    {"name": "trufflehog",     "status": "failed",    "finding_count": null, "ignored_count": null, "error_reason": "trufflehog is not installed"},
    {"name": "assembly",       "status": "succeeded", "finding_count": 3,  "ignored_count": null, "error_reason": null},
    {"name": "cve_matching",   "status": "succeeded", "finding_count": 10, "ignored_count": null, "error_reason": null}
  ],
  "sbom_check": {"status": "verified", "basis": "hash", "reason": "the SBOM names this image's SHA-256"},
  "secrets": [
    {"id": 2, "category": "private_key", "value_status": "isolated", "location_status": "established",
     "hits": [
       {"detector": "custom_scanner", "rule_id": "CS-PEM-01", "native_category": "CS-PEM-01",
        "byte_start": 9488, "byte_end": 11162},
       {"detector": "gitleaks", "rule_id": "private-key", "native_category": "private-key",
        "byte_start": 9488, "byte_end": 11162}
     ]}
  ],
  "components": [
    {"id": 1, "name": "zlib", "version": "1.2.12", "check_status": "matched",       "reason": null, "update_to": "1.3.2", "comes_with": null},
    {"id": 6, "name": "lwip", "version": null,     "check_status": "not_evaluated", "reason": "version missing", "update_to": null, "comes_with": null}
  ],
  "cves": [
    {"id": 1, "component_id": 1, "component": "zlib", "version": "1.2.12",
     "cve_id": "CVE-2022-37434", "matching_tool": "grype", "location_status": "not_established",
     "severity": "critical", "epss": 0.19243, "known_exploited": false, "fixed_version": null}
  ]
}
```

### Meaning of the fields

| Field | Values |
|---|---|
| `steps[].status` | `pending`, `running`, `succeeded`, `failed`, `timed_out`, `not_run` |
| `steps[].finding_count` | Set **only** when the step succeeded (it can be `0`). A failed step has `null` and an `error_reason`: its results are missing, never zero. Extraction counts text lines, assembly findings, cve_matching CVEs, detectors hits. |
| `steps[].ignored_count` | Detectors that succeeded: how many hits the noise filter dropped because they hold no secret (private key lines without key data, placeholders). They are not in `finding_count`. `null` for every other step, and for runs made before rule set 0.3. |
| `secrets[].category` | `api_key`, `password`, `private_key`, `other` |
| `secrets[].value_status` | `isolated` (the detector gave the value; merged by fingerprint) or `not_isolated` (never merged) |
| `secrets[].location_status` | `established` or `not_established` (then the hits' bytes are `null`) |
| `hits[].byte_start/byte_end` | Byte range `[start, end)` of the value in the firmware image |
| `components[].check_status` | `matched`, `no_known_cve`, `not_evaluated` (with `reason`) |
| `components[].update_to` | The lowest version that has every fix the CVE data names for this component. It fixes the CVEs whose `fixed_version` is set, not necessarily all. `null`: the data names no fixed version, the component comes with ESP-IDF, or an older run. |
| `components[].comes_with` | E.g. `"ESP-IDF 5.5.6"`: the SBOM shows the component as part of ESP-IDF, so it is updated by updating ESP-IDF and `update_to` is `null`. `null`: a component of its own, or an older run. |
| `sbom_check` | Whether the SBOM belongs to this firmware, decided when the run is created (`backend/app/sbom_check.py`). `null` for a run stored before the check existed. |
| `sbom_check.status` | `verified`: the SBOM names this image's SHA-256 in `metadata.component.hashes`; this links the two files, not the correctness of the SBOM. `mismatch`: it names another SHA-256, or, without one, a project name, version or ESP-IDF version that both files give differs; then `cve_matching` is `not_run` (`"SBOM mismatch: …"`), no CVE is stored, and the outcome is *completed with partial results* at best. `unverified`: no usable SHA-256 and no difference; CVE matching runs, and its CVEs are the SBOM's. |
| `sbom_check.basis` | `hash`, `identity` (the image's ESP-IDF app description against the SBOM) or `none` (nothing to compare) |
| `sbom_check.reason` | One sentence for people. SHA-256 values are cut to 12 characters; of the identity it names only the fields that differ, never their values. |
| `cves[]` order | By component, then the most urgent first: known exploited, severity, EPSS. |
| `cves[].severity` | `critical`, `high`, `medium`, `low`, `negligible`, `unknown`. `null`: the run was made before it was stored; so are the next three fields. |
| `cves[].epss` | FIRST's estimate of the probability (0 to 1) that the CVE is exploited anywhere in the next 30 days. `null`: no data. |
| `cves[].known_exploited` | `true`: in CISA's catalogue of vulnerabilities exploited in the wild. |
| `cves[].fixed_version` | The nearest newer version with the fix. `null`: the CVE data names none, which does not mean that there is no fix. |
| `cves[].location_status` | Physical location of the component in the firmware image. Stage 1 leaves it `not_established`. The match still refers to the SBOM component via `component_id`. This image location does not affect the run outcome. |

## `GET /api/runs/{id}/text`

The lines of the Extraction step (`text.txt`) with their byte ranges, for the step details panel.
The text contains the secret values, so the server masks every found value before it sends a line:
it reads the value at each located hit and masks it **wherever it appears** in the text. That also
covers a hit of the same finding without a location of its own (same fingerprint, same value) and
a copy of the value no detector reported. A masked part carries only its finding id: no text, no
length, no fingerprint. See `frontend/src/mocks/run-text.json`.

```jsonc
{
  "run_id": 7,
  "line_count": 55,
  "lines": [
    {"line": 8, "byte_start": 7203, "byte_end": 7256,
     "segments": [
       {"text": "{\"wifi_ssid\":\"LabNet\",\"wifi_pass\":\"", "finding_id": null},
       {"text": null, "finding_id": 1},                  // masked: the value of finding 1
       {"text": "\"}", "finding_id": null}
     ]}
  ]
}
```

Nothing is sent (fail closed), with `409` and the reason in `detail`, when the run is still in
progress, extraction or assembly did not succeed (so found values are not known), a finding has no
location at all (so its value cannot be found in the text), or the stored text no longer matches
its source map. Text that is not a found value is sent as it was extracted.

## What is never in an answer

No secret value, no fingerprint and no raw tool output. They are not in the database either
(the fingerprint is, but it is not sent). The UI draws the value with a fixed-width mask, `••••••••`.
The extracted text is sent only with every found value masked (above).

## JSON export

The document contains `schema_version` (currently `1`), `exported_at` (an ISO 8601 UTC timestamp),
and `run` (the public result returned by `GET /api/runs/{id}`). All finished outcomes can be
exported, including failed, interrupted and timed out analyses. The server sends
`Content-Disposition: attachment; filename="run-0007.json"` and `Cache-Control: no-store`.
The export contains no secret values, value fragments, secret fingerprints or raw tool output.
Use `run.steps` to interpret empty lists. An empty `secrets` list means zero findings only if at
least one detector step and `assembly` succeeded. An empty `cves` list means zero matches only
if `cve_matching` succeeded. The export carries `run.sbom_check`.
CVE findings describe component and version matches against the recorded data snapshot.

## Delete a run

The UI asks for confirmation before deleting a finished run. The backend removes the run's
work files first. If cleanup fails, the run stays in history so deletion can be retried. Once
the files are gone, SQLite removes the run and its related records. Run IDs are never reused.
If the work folder points at another location, the server rejects the request before deleting anything.
Previously downloaded files are independent copies. In mock mode the deleted sample disappears
for the current page session.

## `GET /api/runs` item

```jsonc
{"id": 7, "name": "lab-fw", "firmware_name": "lab-fw.bin", "state": "finished",
 "outcome": "completed", "outcome_reason": null,
 "started_at": "…", "finished_at": "…",
 "steps": [ /* as above */ ],
 "sbom_check": {"status": "verified", "basis": "hash", "reason": "…"},   // null for older runs
 "secret_count": 3, "cve_count": 68}   // cve_count is 0 when cve_matching did not run: check steps
```
