"""Network-boundary checks, run from the HOST against a running stack:

    docker compose up -d --build --wait
    pytest tests/e2e/test_isolation.py

Each case runs a probe inside one container and asserts what it can / cannot reach.
The "can reach" cases are positive controls: they prove the probe method works,
so a "cannot reach" result is meaningful and not just a broken probe.
"""

import subprocess

import pytest

PY_PROBE = "import urllib.request,sys; urllib.request.urlopen(sys.argv[1], timeout=3)"
NODE_PROBE = "fetch(process.argv[1],{signal:AbortSignal.timeout(3000)}).then(()=>process.exit(0),()=>process.exit(1))"


def probe(service: str, url: str) -> bool:
    if service == "panel":
        cmd = ["wget", "-q", "-T", "3", "-O", "/dev/null", url]
    elif service == "ahp-host":
        cmd = ["node", "-e", NODE_PROBE, url]
    else:
        cmd = ["python", "-c", PY_PROBE, url]
    result = subprocess.run(["docker", "compose", "exec", "-T", service, *cmd], capture_output=True, timeout=30)
    return result.returncode == 0


@pytest.mark.parametrize(
    "service,url,reachable",
    [
        # panel: only the browser-facing side, nothing inside
        ("panel", "http://mcp-server:8000/health", False),
        ("panel", "http://collector:7000/health", False),
        ("panel", "http://audit:7100/health", False),
        # ahp-host: MCP yes, collector no (adapter only talks MCP)
        ("ahp-host", "http://mcp-server:8000/health", True),
        ("ahp-host", "http://collector:7000/health", False),
        # mcp-server: collector yes, panel no
        ("mcp-server", "http://collector:7000/health", True),
        ("mcp-server", "http://panel:8080/", False),
        # collector: audit yes, everything else no
        ("collector", "http://audit:7100/health", True),
        ("collector", "http://mcp-server:8000/health", False),
        ("collector", "http://ahp-host:8080/", False),
        # internal networks: no internet egress
        ("collector", "http://example.com/", False),
        ("mcp-server", "http://example.com/", False),
        ("audit", "http://example.com/", False),
    ],
)
def test_network_boundary(service, url, reachable):
    assert probe(service, url) is reachable
