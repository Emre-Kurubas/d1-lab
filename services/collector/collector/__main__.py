"""Collector service: source -> normalizer -> audit -> in-memory buffer -> GET /events.

Only mcp-server can reach this service (core-net). An event is published only
after its audit record has been written; if audit is down, the event is dropped
(fail-closed).
"""

from __future__ import annotations

import json
import logging
import os
import threading
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import audit_client, sources
from .normalizer import REDACTION_VERSION, SCHEMA_VERSION, Normalizer, Rejected

log = logging.getLogger("collector")

BUFFER: deque[dict] = deque(maxlen=1000)
BUFFER_LOCK = threading.Lock()
STATS = {"accepted": 0, "rejected": 0, "dropped_audit_unavailable": 0}

VERSIONS = {
    "schema_version": SCHEMA_VERSION,
    "redaction_version": REDACTION_VERSION,
    "policy_version": audit_client.POLICY_VERSION,
}


def ingest_loop() -> None:
    normalizer = Normalizer()
    mode = os.environ.get("SOURCE", "replay")
    if mode == "replay":
        stream = sources.replay(
            Path(os.environ.get("REPLAY_FILE", "/fixtures/raw_events.jsonl")),
            interval_s=float(os.environ.get("REPLAY_INTERVAL_S", "1.5")),
            loop=os.environ.get("REPLAY_LOOP", "true") == "true",
            realtime=os.environ.get("REPLAY_REALTIME", "true") == "true",
        )
    elif mode == "serial":
        stream = sources.serial(os.environ["SERIAL_PORT"])
    else:
        raise SystemExit(f"unknown SOURCE={mode}")

    for source_key, raw in stream:
        try:
            event = normalizer.normalize(raw, source_key)
        except Rejected as exc:
            STATS["rejected"] += 1
            audit_client.write({
                "source_label": "collector",
                "action": "event_rejected",
                "outcome": "invalid",
                "reason_code": exc.reason_code,
                "versions": VERSIONS,
                "correlation": {},
            })
            log.info("rejected raw event: %s", exc.reason_code)  # never log the raw event
            continue

        ok = audit_client.write({
            "source_label": "collector",
            "action": "event_accepted",
            "outcome": "valid",
            "versions": VERSIONS,
            "correlation": {"event_id": event["event_id"]},
        })
        if not ok:
            STATS["dropped_audit_unavailable"] += 1
            log.warning("audit unavailable, dropping event %s", event["event_id"])
            continue

        with BUFFER_LOCK:
            BUFFER.append(event)
        STATS["accepted"] += 1


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        url = urlparse(self.path)
        if url.path == "/health":
            return self._json(200, {"ok": True})
        if url.path == "/status":
            with BUFFER_LOCK:
                buffered = len(BUFFER)
            return self._json(200, {"buffered": buffered, **STATS, **VERSIONS})
        if url.path == "/events":
            q = parse_qs(url.query)
            after = q.get("after", [None])[0]
            limit = max(1, min(50, int(q.get("limit", ["20"])[0])))
            with BUFFER_LOCK:
                items = list(BUFFER)
            start = 0
            if after:
                ids = [e["event_id"] for e in items]
                start = ids.index(after) + 1 if after in ids else 0
            return self._json(200, {"events": items[start:start + limit]})
        self._json(404, {"error": "not_found"})

    def _json(self, status: int, body: dict) -> None:
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args) -> None:  # keep request lines out of the logs
        pass


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    threading.Thread(target=ingest_loop, daemon=True).start()
    port = int(os.environ.get("PORT", "7000"))
    log.info("collector listening on :%d", port)
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
