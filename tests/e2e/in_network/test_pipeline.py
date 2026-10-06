"""End-to-end checks, run INSIDE the compose network by the `harness` service:

    docker compose --profile test run --rm harness

The harness is attached to mcp-net and ui-net only, i.e. it sees exactly what
ahp-host and the panel see.
"""

import asyncio
import json
import os
import time

import pytest
import websockets
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from tests.conftest import assert_no_canaries

MCP_URL = os.environ.get("MCP_URL", "http://mcp-server:8000/mcp")
AHP_URL = os.environ.get("AHP_URL", "ws://ahp-host:8080")
ORIGIN = "http://localhost:5173"


async def mcp_call(tool: str, args: dict | None = None) -> dict:
    async with streamable_http_client(MCP_URL) as (read, write, _):
        async with ClientSession(read, write) as s:
            await s.initialize()
            result = await s.call_tool(tool, args or {})
            return json.loads(result.content[0].text)


async def mcp_tools() -> list[str]:
    async with streamable_http_client(MCP_URL) as (read, write, _):
        async with ClientSession(read, write) as s:
            await s.initialize()
            return [t.name for t in (await s.list_tools()).tools]


async def ahp_initialize(version: str = "0.9.0", origin: str = ORIGIN):
    ws = await websockets.connect(AHP_URL, origin=origin)
    await ws.send(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": version}}))
    return ws, json.loads(await asyncio.wait_for(ws.recv(), 5))


@pytest.fixture(scope="module", autouse=True)
def wait_for_events():
    deadline = time.time() + 60
    while time.time() < deadline:
        try:
            if len(asyncio.run(mcp_call("lab.telemetry.read", {"limit": 50}))["events"]) >= 5:
                return
        except Exception:
            pass
        time.sleep(2)
    pytest.fail("pipeline produced no events within 60s")


def test_tool_surface_matches_contract(tools_contract):
    assert sorted(asyncio.run(mcp_tools())) == sorted(t["name"] for t in tools_contract["tools"])


def test_mcp_output_is_schema_valid_and_redacted(event_validator, canaries):
    result = asyncio.run(mcp_call("lab.telemetry.read", {"limit": 50}))
    assert result["events"]
    for e in result["events"]:
        assert event_validator.is_valid(e), e
    assert_no_canaries(result, canaries)


def test_mcp_status_reports_versions():
    status = asyncio.run(mcp_call("lab.session.status"))
    assert status["collector_reachable"] is True
    assert {"schema_version", "redaction_version", "policy_version"} <= status.keys()
    assert status["rejected"] >= 1  # the fixture's bad events were refused


def test_ahp_snapshot_and_live_updates_are_redacted(event_validator, canaries):
    async def run():
        ws, init = await ahp_initialize()
        snapshot = init["result"]["snapshot"]
        seen = [snapshot]
        try:
            end = time.time() + 6
            while time.time() < end:
                try:
                    seen.append(json.loads(await asyncio.wait_for(ws.recv(), 1)))
                except TimeoutError:
                    pass
        finally:
            await ws.close()
        return snapshot, seen

    snapshot, seen = asyncio.run(run())
    assert snapshot["events"]
    for e in snapshot["events"]:
        assert event_validator.is_valid(e)
    assert_no_canaries(seen, canaries)
    assert any(m.get("method") == "session/changed" for m in seen[1:]), "no live updates received"


def test_reconnect_gets_fresh_snapshot():
    async def run():
        ws1, a = await ahp_initialize()
        await ws1.close()
        ws2, b = await ahp_initialize()
        await ws2.close()
        return a["result"], b["result"]

    a, b = asyncio.run(run())
    assert a["snapshot"]["session_id"] == b["snapshot"]["session_id"]  # same shared session
    assert a["clientSessionId"] != b["clientSessionId"]


def test_wrong_protocol_version_fails_closed():
    async def run():
        ws, resp = await ahp_initialize(version="1.0.0")
        await ws.close()
        return resp

    resp = asyncio.run(run())
    assert "error" in resp and "0.9" in resp["error"]["message"]


def test_foreign_origin_is_refused():
    with pytest.raises(websockets.exceptions.InvalidStatus):
        asyncio.run(ahp_initialize(origin="http://evil.example"))


def test_panel_cannot_call_anything_but_initialize():
    async def run():
        ws, _ = await ahp_initialize()
        await ws.send(json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                                  "params": {"name": "lab.telemetry.read"}}))
        resp = json.loads(await asyncio.wait_for(ws.recv(), 5))
        while resp.get("id") != 2:  # skip interleaved notifications
            resp = json.loads(await asyncio.wait_for(ws.recv(), 5))
        await ws.close()
        return resp

    assert asyncio.run(run())["error"]["code"] == -32601
