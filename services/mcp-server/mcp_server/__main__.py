"""Read-only MCP server: exactly the two tools in contracts/mcp-tools.json.

Defense in depth: events from the collector are re-validated against
event.schema.json here. Anything that doesn't match is dropped, never "fixed"
or passed through. Collector output is treated as untrusted data (report: tool
output / device data is not a command).
"""

from __future__ import annotations

import json
import logging
import os
import urllib.request
import uuid
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations
from starlette.requests import Request
from starlette.responses import JSONResponse

log = logging.getLogger("mcp-server")

CONTRACTS = Path(os.environ.get("CONTRACTS_DIR", "/contracts"))
EVENT_VALIDATOR = Draft202012Validator(
    json.loads((CONTRACTS / "event.schema.json").read_text()), format_checker=FormatChecker()
)
POLICY_VERSION = json.loads((CONTRACTS / "mcp-tools.json").read_text())["policy_version"]
COLLECTOR_URL = os.environ.get("COLLECTOR_URL", "http://collector:7000")
AUDIT_URL = os.environ.get("AUDIT_URL", "http://audit:7100/records")
SCHEMA_VERSION = "1.0.0"
REDACTION_VERSION = os.environ.get("REDACTION_VERSION", "1.0.0")

READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)

mcp = FastMCP(
    "d1-lab",
    host=os.environ.get("HOST", "0.0.0.0"),
    port=int(os.environ.get("PORT", "8000")),
    stateless_http=True,
    json_response=True,
    transport_security=TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=os.environ.get("ALLOWED_HOSTS", "mcp-server:8000").split(","),
        allowed_origins=[],
    ),
)


def _get(path: str) -> dict:
    with urllib.request.urlopen(f"{COLLECTOR_URL}{path}", timeout=3) as resp:
        return json.loads(resp.read())


def _audit(record: dict) -> bool:
    req = urllib.request.Request(
        AUDIT_URL, data=json.dumps(record).encode(), headers={"Content-Type": "application/json"}
    )
    try:
        with urllib.request.urlopen(req, timeout=2) as resp:
            return resp.status == 201
    except OSError:
        return False


def _versions() -> dict:
    return {"schema_version": SCHEMA_VERSION, "redaction_version": REDACTION_VERSION, "policy_version": POLICY_VERSION}


def _audit_call(tool_name: str, tool_call_id: str) -> None:
    if not _audit({
        "source_label": "mcp",
        "action": "tool_call",
        "outcome": "n/a",
        "versions": _versions(),
        "correlation": {"tool_call_id": tool_call_id, "tool_name": tool_name},
    }):
        # Fail closed: no audit, no data.
        raise RuntimeError("audit unavailable")


@mcp.tool(name="lab.telemetry.read", annotations=READ_ONLY,
          description="Return normalized, redacted lab events after an optional cursor.")
def telemetry_read(after_event_id: str | None = None, limit: int = 20) -> dict:
    tool_call_id = str(uuid.uuid4())
    _audit_call("lab.telemetry.read", tool_call_id)

    limit = max(1, min(50, limit))
    query = f"/events?limit={limit}"
    if after_event_id:
        query += f"&after={uuid.UUID(after_event_id)}"  # UUID() rejects anything that isn't one
    events = _get(query)["events"]

    valid = [e for e in events if EVENT_VALIDATOR.is_valid(e)]
    if len(valid) != len(events):
        log.warning("dropped %d events that failed event.schema.json", len(events) - len(valid))
    return {"tool_call_id": tool_call_id, "events": valid}


@mcp.tool(name="lab.session.status", annotations=READ_ONLY,
          description="Return pipeline status and active schema/redaction/policy versions.")
def session_status() -> dict:
    tool_call_id = str(uuid.uuid4())
    _audit_call("lab.session.status", tool_call_id)
    try:
        status = _get("/status")
        reachable = True
    except OSError:
        status, reachable = {}, False
    return {
        "tool_call_id": tool_call_id,
        "collector_reachable": reachable,
        "buffered_events": status.get("buffered", 0),
        "accepted": status.get("accepted", 0),
        "rejected": status.get("rejected", 0),
        **_versions(),
    }


@mcp.custom_route("/health", methods=["GET"])
async def health(_: Request) -> JSONResponse:
    return JSONResponse({"ok": True})


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    mcp.run(transport="streamable-http")
