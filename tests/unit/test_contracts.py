"""The contracts themselves stay consistent."""

import json

from tests.conftest import CONTRACTS, REPO


def test_contracts_are_closed(event_validator, audit_validator):
    assert event_validator.schema["additionalProperties"] is False
    assert audit_validator.schema["additionalProperties"] is False


def test_tool_contract_is_read_only(tools_contract):
    names = [t["name"] for t in tools_contract["tools"]]
    assert names == ["lab.telemetry.read", "lab.session.status"]
    assert all(t["readOnly"] for t in tools_contract["tools"])


def test_audit_tool_names_match_tool_contract(tools_contract):
    audit = json.loads((CONTRACTS / "audit-record.schema.json").read_text())
    allowed = audit["properties"]["correlation"]["properties"]["tool_name"]["enum"]
    assert sorted(allowed) == sorted(t["name"] for t in tools_contract["tools"])


def test_mcp_server_registers_exactly_the_contract_tools(tools_contract):
    src = (REPO / "services" / "mcp-server" / "mcp_server" / "__main__.py").read_text()
    for t in tools_contract["tools"]:
        assert f'name="{t["name"]}"' in src
    assert src.count("@mcp.tool(") == len(tools_contract["tools"])
