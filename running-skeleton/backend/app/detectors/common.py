"""What every detector returns (Hit), our four categories, the fingerprint and locating a hit in the image."""
import hashlib
import hmac
import os
from dataclasses import dataclass, field

CATEGORIES = ("api_key", "password", "private_key", "other")

_CATEGORY_OF = {
    "private-key": "private_key", "PrivateKey": "private_key", "CS-PEM-01": "private_key",
    "github-pat": "api_key", "Github": "api_key", "aws-access-token": "api_key", "AWS": "api_key",
    "generic-api-key": "api_key",
    "CS-PWD-01": "password", "CS-PWD-02": "password", "CS-PWD-03": "password", "CS-URL-01": "password",
    "URI": "password",   # TruffleHog: a URL with a login
}


def category_of(native: str | None) -> str:
    return _CATEGORY_OF.get(native or "", "other")


@dataclass
class Hit:
    detector: str              # "custom_scanner" | "gitleaks" | "trufflehog"
    rule_id: str | None        # "CS-PWD-01", "private-key", "Github" ...
    native_category: str       # the tool's own name for it
    category: str              # api_key | password | private_key | other
    value: str | None = field(repr=False)   # ONLY in memory. Never written to the database or a log.
    first_line: int = 1        # line of text.txt, counted from 1
    last_line: int = 1
    byte_start: int | None = None
    byte_end: int | None = None

    @property
    def value_status(self) -> str:
        return "isolated" if self.value else "not_isolated"

    @property
    def location_status(self) -> str:
        return "established" if self.byte_start is not None else "not_established"


def make_hit(detector: str, rule_id: str | None, value: str | None, first_line: int, last_line: int | None = None) -> Hit:
    return Hit(detector=detector, rule_id=rule_id, native_category=rule_id or "", category=category_of(rule_id),
               value=value or None, first_line=first_line, last_line=last_line or first_line)


# --- fingerprint -------------------------------------------------------------------------------

def _local_key() -> bytes:
    """32 random bytes made on first use and kept in data/ (not in Git). Without it the
    fingerprint of a weak password cannot be guessed by hashing candidates."""
    from .. import store
    path = store.DATA_DIR / "fingerprint.key"
    if not path.exists():
        store.DATA_DIR.mkdir(parents=True, exist_ok=True)
        path.write_bytes(os.urandom(32))
    return path.read_bytes()


def normalise(value: str) -> str:
    if "PRIVATE KEY" in value:
        return "".join(value.split())      # tools differ in line breaks inside a PEM block
    return value.strip().strip("\"'")


def fingerprint(value: str) -> str:
    return hmac.new(_local_key(), normalise(value).encode(), hashlib.sha256).hexdigest()


# --- locate: from text line to image bytes -------------------------------------------------------

def locate(hit: Hit, lines: list[str], source_map: list[tuple[int, int]]) -> None:
    """Set hit.byte_start / byte_end, or leave them empty: the finding is kept either way (FR-RUN-011).

    Characters of a text line map one to one to bytes of the image (the extractor keeps only
    printable ASCII), so a position inside a line is the line's start byte plus the column.
    """
    needle = (hit.value or "").strip()   # e.g. TruffleHog ends a PEM value with a newline
    if not lines or not needle:
        return
    first = min(max(hit.first_line, 1), len(lines)) - 1
    # tools count lines slightly differently: search from the line before the reported one
    begin = max(first - 1, 0)
    starts, pos = [], 0
    for line in lines:
        starts.append(pos)
        pos += len(line) + 1
    text = "\n".join(lines)
    i = text.find(needle, starts[begin])
    if i != -1 and i <= starts[min(first + 1, len(lines) - 1)] + len(lines[min(first + 1, len(lines) - 1)]):
        j = i + len(needle) - 1
        ls, le = _line_at(starts, i), _line_at(starts, j)
        hit.first_line, hit.last_line = ls + 1, le + 1
        hit.byte_start = source_map[ls][0] + (i - starts[ls])
        hit.byte_end = source_map[le][0] + (j - starts[le]) + 1
        return
    if "PRIVATE KEY" in needle:
        # a PEM value the tool reformatted: from its BEGIN line to the next END line
        for ls in range(begin, min(first + 2, len(lines))):
            if lines[ls].startswith("-----BEGIN") and "PRIVATE KEY" in lines[ls]:
                for le in range(ls, len(lines)):
                    if lines[le].startswith("-----END"):
                        hit.first_line, hit.last_line = ls + 1, le + 1
                        hit.byte_start, hit.byte_end = source_map[ls][0], source_map[le][1]
                        return
                return


def _line_at(starts: list[int], index: int) -> int:
    lo, hi = 0, len(starts) - 1
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if starts[mid] <= index:
            lo = mid
        else:
            hi = mid - 1
    return lo
