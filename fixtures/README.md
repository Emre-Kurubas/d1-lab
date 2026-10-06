# Fixtures — synthetic only

`raw_events.jsonl` imitates what a parsed ESP32 log line *might* look like before redaction. **Every value is fake.** Real lab telemetry stays local, isn't backed up, and must never be committed (report §2.1).

The raw events deliberately contain **canary values**: a fake SSID, MAC, IP and password. `canaries.json` lists them. The redaction tests fail if a canary appears anywhere past the collector. The values come from reserved ranges:

- MAC `02:...`: locally-administered bit, never a real vendor OUI
- IP `192.0.2.x`: TEST-NET-1 (RFC 5737)

`kind` values that the collector doesn't recognise (e.g. `ble_scan_result`) must be **rejected**, not passed through. That's the fail-closed check.
