"""Our own rules (custom_scanner), line by line over text.txt.

The rule set has a version: a rule change changes results, so it is recorded with every run.
"""
import re
from pathlib import Path

from .common import Hit, make_hit

RULE_SET_VERSION = "0.2"

_PEM_BEGIN = re.compile(r"^-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----$")     # CS-PEM-01
_PEM_END = re.compile(r"^-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----$")
_RULES = [
    # CS-PWD-01: a password inside an embedded JSON config, e.g. {"wifi_pass":"..."}
    ("CS-PWD-01", re.compile(r'"(?:wifi_)?pass(?:word)?"\s*:\s*"([^"]{6,})"', re.IGNORECASE)),
    # CS-PWD-02: password=... / pwd=... in a key=value text
    ("CS-PWD-02", re.compile(r"\b(?:pass(?:word)?|pwd)\s*=\s*([^\s\"'&;,]{6,})", re.IGNORECASE)),
]


def scan(text_path: Path) -> list[Hit]:
    lines = text_path.read_text(encoding="ascii").splitlines()
    hits: list[Hit] = []
    i = 0
    while i < len(lines):
        line = lines[i].strip()
        if _PEM_BEGIN.match(line):
            end = next((j for j in range(i + 1, min(i + 200, len(lines))) if _PEM_END.match(lines[j].strip())), None)
            if end is None:   # a header without its block: report it, but the value is not isolated
                hits.append(make_hit("custom_scanner", "CS-PEM-01", None, i + 1))
            else:
                hits.append(make_hit("custom_scanner", "CS-PEM-01", "\n".join(lines[i:end + 1]), i + 1, end + 1))
                i = end
        else:
            for rule_id, pattern in _RULES:
                for m in pattern.finditer(lines[i]):
                    hits.append(make_hit("custom_scanner", rule_id, m.group(1), i + 1))
        i += 1
    return hits
