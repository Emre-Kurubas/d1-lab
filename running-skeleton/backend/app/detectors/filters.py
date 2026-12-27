"""Noise filter: every detector's hits pass through it before they are located and counted.

Two kinds of text look like a secret and are none; both were measured on published firmware
(firmware/real/README.md):

  - PEM private key lines without key data. Mbed TLS's PEM parser compares against the strings
    "-----BEGIN RSA PRIVATE KEY-----" ..., so every image that links it holds them.
  - placeholders: <your-password>, %s, ${WIFI_PASS}, ********

A dropped hit is counted (step.ignored_count) and shown with the step: nothing disappears silently.
When in doubt a hit is kept. A weak password such as "changeme" is a finding, not a placeholder.
"""
import re

from .common import Hit

# An Ed25519 key, the shortest in use, has 64 base64 characters.
MIN_KEY_CHARS = 40

_BEGIN = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----")
_END = re.compile(r"-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----")
# what may follow a BEGIN line: PEM headers ("Proc-Type: 4,ENCRYPTED"), then base64. A line break is
# a real one, or the two characters \n when the key sits in a JSON string.
_GAP = r"(?:\s|\\[rn/])"
_BODY = re.compile(rf"(?:{_GAP}*[A-Za-z][A-Za-z0-9-]*: [^\n\\]*)*((?:[A-Za-z0-9+/=]|{_GAP})*)")

_PLACEHOLDER = re.compile(r"""
    <[^<>]*>                                              # <your-password>
  | \$?\{+[^{}]*\}+ | \$\([^()]*\) | \[[^\[\]]*\]         # ${WIFI_PASS} {{password}} $(PASS) [password]
  | (?:%[-+0-9.*]*(?:hh?|ll?|[zjt])?[sdiuxXcp][^A-Za-z0-9]*)+    # printf: %s %.*s
  | ([*.x_\#?-])\1*                                       # ******** xxxxxxxx
  | your[ _a-z-]*(?:pass(?:word|wd)?|pwd|key|token|secret)(?:[ _-]?here)?
  | true|false|null|none|nil|undefined|string|text|hidden|required|optional
""", re.VERBOSE | re.IGNORECASE)

URL_LOGIN = re.compile(r"\b[a-z][a-z0-9+.-]{0,20}://[^\s:/@\"'<>]{0,200}:([^\s@/\"'<>]{3,200})@[^\s@/\"'<>]", re.IGNORECASE)


def key_blocks(text: str) -> list[tuple[int, int | None, bool]]:
    """Every BEGIN ... PRIVATE KEY in the text: (start, end, has_key_data). end is None when no END
    line follows the key data. Without key data, end is the end of the BEGIN line."""
    blocks = []
    for begin in _BEGIN.finditer(text):
        body = _BODY.match(text, begin.end())
        chunks = re.split(rf"{_GAP}+", body.group(1).strip())
        end = _END.match(text, body.end())
        if end and sum(map(len, chunks)) >= MIN_KEY_CHARS:
            blocks.append((begin.start(), end.end(), True))
        elif not end and max(map(len, chunks)) >= MIN_KEY_CHARS:   # words after a parser string are no key
            blocks.append((begin.start(), None, True))
        else:
            blocks.append((begin.start(), begin.end(), False))
    return blocks


def is_placeholder(value: str) -> bool:
    return bool(_PLACEHOLDER.fullmatch(value.strip()))


def _cut_to_key(hit: Hit) -> bool:
    """Cut a private key hit to the block that holds key data; False if there is none."""
    start, end = next(((s, e) for s, e, has_data in key_blocks(hit.value) if has_data), (None, None))
    if start is None:
        return False
    if end is not None:
        hit.first_line += hit.value.count("\n", 0, start)
        hit.value = hit.value[start:end]
        hit.last_line = hit.first_line + hit.value.count("\n")
    return True


def clean(hits: list[Hit]) -> tuple[list[Hit], int]:
    """The hits worth reporting, and how many were ignored."""
    kept = []
    for hit in hits:
        if hit.value and "PRIVATE KEY" in hit.value:
            if not _cut_to_key(hit):
                continue
        elif hit.value:
            if hit.detector == "trufflehog" and (login := URL_LOGIN.match(hit.value)):
                hit.value = login.group(1)     # the secret is the password: the same value our rule reports
            if is_placeholder(hit.value):
                continue
        kept.append(hit)
    return kept, len(hits) - len(kept)
