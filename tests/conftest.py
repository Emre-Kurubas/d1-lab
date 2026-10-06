import json
import os
import sys
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator, FormatChecker

REPO = Path(__file__).resolve().parent.parent
CONTRACTS = Path(os.environ.get("CONTRACTS_DIR", REPO / "contracts"))
FIXTURES = REPO / "fixtures"

# Let unit tests import service code directly.
sys.path.insert(0, str(REPO / "services" / "collector"))
sys.path.insert(0, str(REPO / "services" / "audit"))


def _validator(name: str) -> Draft202012Validator:
    return Draft202012Validator(json.loads((CONTRACTS / name).read_text()), format_checker=FormatChecker())


@pytest.fixture(scope="session")
def event_validator():
    return _validator("event.schema.json")


@pytest.fixture(scope="session")
def audit_validator():
    return _validator("audit-record.schema.json")


@pytest.fixture(scope="session")
def canaries() -> list[str]:
    return json.loads((FIXTURES / "canaries.json").read_text())["strings"]


@pytest.fixture(scope="session")
def raw_events() -> list[dict]:
    lines = (FIXTURES / "raw_events.jsonl").read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines if line.strip()]


@pytest.fixture(scope="session")
def tools_contract() -> dict:
    return json.loads((CONTRACTS / "mcp-tools.json").read_text())


def assert_no_canaries(payload: object, canaries: list[str]) -> None:
    text = json.dumps(payload)
    leaked = [c for c in canaries if c.lower() in text.lower()]
    assert not leaked, f"canary values leaked past the collector: {leaked}"
