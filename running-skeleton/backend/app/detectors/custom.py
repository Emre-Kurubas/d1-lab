"""Our own rules (custom_scanner) over text.txt.

The rule set has a version: a rule change changes results, so it is recorded with every run. The
version covers the noise filter too (filters.py), which decides what of a rule's hits is reported.
"""
import re
from pathlib import Path

from .common import Hit, make_hit
from .filters import URL_LOGIN, key_blocks

RULE_SET_VERSION = "0.3"

# A name that means "password": alone, after a separator (mqtt_password, sta.psk) or in camel case
# (mqttPassword), optionally numbered (wifi_pass2). Not bypass or compass.
_NAME = (r"(?:(?:[\w.-]{0,40}[_.-])?(?i:pass(?:word|wd|phrase|code)?|pwd|psk)"
         r"|[\w.-]{0,40}[a-z0-9](?:Pass(?:word|wd|phrase|Phrase|code)?|Pwd|Psk|PSK))[_-]?\d{0,2}")
# program text, not a value: getPassword(), document.x, '+encodeURIComponent(p)
_CODE = r"[A-Za-z_$][\w$.]{0,80}\(|(?:document|window|this|self|event)\.|[\"']\s*\+"

_LINE_RULES = [
    # CS-PWD-01: a password inside an embedded JSON config, e.g. {"wifi_pass":"..."}
    ("CS-PWD-01", re.compile(rf'"{_NAME}"\s*:\s*"((?:[^"\\]|\\.){{4,}})"')),
    # CS-PWD-02: password=... / mqtt_password="..." in a key=value text
    ("CS-PWD-02", re.compile(rf"(?<![\w.-]){_NAME}\s*=(?!=)\s*(?!{_CODE})[\"']?([^\s\"'&;,]{{6,}})")),
    # CS-PWD-03: "password: value" at the end of a line. Messages look the same ("Password: incorrect"),
    # so the value needs a digit or mixed case, and no printf conversion.
    ("CS-PWD-03", re.compile(rf"(?<![\w.-]){_NAME}\s*:\s*(?=\S*(?:\d|[a-z][A-Z]|[A-Z]{{2}}\S*[a-z]))"
                             r"(?!\S*%[-0-9.*]*l*[sduxXcp])([^\s\"',;]{6,})\s*$")),
    # CS-URL-01: the password in a URL, e.g. mqtt://device:...@broker
    ("CS-URL-01", URL_LOGIN),
]
_URL_EXAMPLE = re.compile(r"pass(?:word|wd)?|pwd", re.IGNORECASE)   # user:password@host in a help text


def scan(text_path: Path) -> list[Hit]:
    text = text_path.read_text(encoding="ascii")
    # CS-PEM-01: a PEM private key, BEGIN to END line. A BEGIN line without key data becomes a hit too:
    # the noise filter ignores and counts it, as it does for the other detectors.
    hits = []
    for start, end, _ in key_blocks(text):
        first = text.count("\n", 0, start) + 1
        value = text[start:end] if end is not None else None
        hits.append(make_hit("custom_scanner", "CS-PEM-01", value, first, first + (value or "").count("\n")))
    for n, line in enumerate(text.splitlines(), 1):
        for rule_id, pattern in _LINE_RULES:
            for m in pattern.finditer(line):
                if rule_id != "CS-URL-01" or not _URL_EXAMPLE.fullmatch(m.group(1)):
                    hits.append(make_hit("custom_scanner", rule_id, m.group(1), n))
    return hits
