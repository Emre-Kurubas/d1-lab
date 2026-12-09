# D1 lab

For the SENG 491 Group 03 **Running Skeleton (Part B)**, use the [installation and run instructions](running-skeleton/README.md) and the [one-page submission with screenshots](running-skeleton/docs/submission/SENG491_Group03_Skeleton.pdf).

Scaffold for the D1 physical-observation-first IoT lab (see `../D1_0_D1_3_Ayrintili_Rapor.pdf`, §4 and §D1-1).
Five services on one machine. Each allowed connection gets its own Docker network, so the report's trust boundaries are **enforced and tested**, not just described.

```
collector ──▶ mcp-server ──▶ ahp-host ──▶ panel (2+ browser tabs)
    └────────────┴──────────────┴──▶ audit (append-only, hash-chained)
```

| Service | Owner | Stack | Job |
|---|---|---|---|
| `collector` | A | Python (stdlib) | Read-only source → field allowlist + redaction → buffer |
| `mcp-server` | B | Python, `mcp` SDK | Exactly two read-only tools; re-validates every event |
| `audit` | B | Python, SQLite | Append-only log, hash chain, no read API |
| `ahp-host` | C | TypeScript | MCP adapter + session state + WebSocket for panels |
| `panel` | D | TypeScript, Vite | Read-only observer UI |

## Status: what is real and what is a placeholder

| | |
|---|---|
| ✅ Working on synthetic data | allowlist/redaction, audit chain, MCP tools, tool-surface check, version + origin checks, reconnect snapshot, panel |
| ⚠ **Placeholder** | `services/ahp-host/src/protocol.ts`: the message names are **not** AHP v0.9. Swap in the pinned AHP TS package (spec/v0.9.0, commit 6070633). |
| ⛔ Blocked by D1-0 gates | `collector/sources.py::serial()`, the real ESP32 source. Read its docstring first: opening a serial port can toggle DTR/RTS and **reset the ESP32**, which is a test-caused effect. |

## Run

```bash
docker compose up -d --build --wait
```

Then open http://localhost:5173 in **two tabs**. Both are AHP clients on the same session.

## Test

```bash
pytest                                              # unit + contract, no Docker needed
docker compose --profile test run --rm harness      # redaction/protocol checks inside the network
pytest tests/e2e/test_isolation.py                  # network boundaries (who can reach whom)
docker compose cp audit:/data/audit.db ./audit.db && python tools/verify_audit.py audit.db
```

CI (`.github/workflows/ci.yml`) runs all of the above on every PR.

### Without Docker

The backend runs natively too. Start each service with env overrides: `AUDIT_URL`, `COLLECTOR_URL`, `MCP_URL`, `ALLOWED_HOSTS=127.0.0.1:8000`, `CONTRACTS_DIR`, `REPLAY_FILE`. Then:

```bash
MCP_URL=http://127.0.0.1:8000/mcp AHP_URL=ws://127.0.0.1:8080 pytest tests/e2e/in_network
```

The isolation tests need Docker.

## Team rules

Day-to-day workflow (branches, PRs, reviews, Definition of Done) is in [CONTRIBUTING.md](CONTRIBUTING.md).

1. **Contracts first.** `contracts/` is the agreement between services. CODEOWNERS requests all four of us on any change, and nobody merges until everyone has reviewed it. A new event field is a D1-2 scope change, not a refactor.
2. **Nobody waits for hardware.** Everyone develops against `fixtures/raw_events.jsonl`. The fixtures contain canary values (fake SSID/MAC/IP/password); the tests fail if any canary gets past the collector.
3. **Real telemetry never enters git or CI.** `lab-data/` is gitignored, and fixtures are synthetic only. If your clone sits in a cloud-synced folder (OneDrive, Google Drive), keep real data outside it: `lab-data/` would be uploaded.
4. **Fail closed.** Unknown event kind → reject. Audit down → drop the event. Unknown MCP tool → ahp-host exits. Protocol version ≠ 0.9.x → refuse.
5. **Integrate weekly.** Run `docker compose up` together and rotate who owns the compose file and e2e tests.

## Open decisions for the team

- `category` field in `event.schema.json` (scaffold addition; see `contracts/README.md`).
- Audit volume: ahp-host polls every second, and each poll writes a `tool_call` record (~3.6k/hour). Decide whether to audit only non-empty reads or to increase `POLL_MS`.
- `mcp` Python SDK is pinned to 1.27.2. 2.x exists; upgrade deliberately.
- On Windows, Docker Desktop can't pass USB through directly. The real serial source will need `usbipd-win` or must run the collector natively.
