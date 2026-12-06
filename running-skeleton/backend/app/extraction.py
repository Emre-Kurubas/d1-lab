"""Text Extractor (SDD 4.5, Module 3): readable text of the image plus its source map."""
import re
from pathlib import Path

MIN_STRING_LENGTH = 6
# printable ASCII runs, like `strings -n 6`. No newline, so line n of the text is exactly run n.
_PRINTABLE = re.compile(rb"[\x20-\x7e\t]{%d,}" % MIN_STRING_LENGTH)


def extract_text(image: bytes, work: Path) -> tuple[Path, int]:
    """Write text.txt and source_map.txt: line n of the map is the byte range [start, end) of line n."""
    text_lines, map_lines = [], []
    for m in _PRINTABLE.finditer(image):
        text_lines.append(m.group().decode("ascii"))
        map_lines.append(f"{m.start()} {m.end()}")
    text_path = work / "text.txt"
    text_path.write_text("\n".join(text_lines) + "\n", encoding="ascii", newline="\n")
    (work / "source_map.txt").write_text("\n".join(map_lines) + "\n", encoding="ascii", newline="\n")
    return text_path, len(text_lines)


def read_source_map(work: Path) -> list[tuple[int, int]]:
    rows = (work / "source_map.txt").read_text(encoding="ascii").split()
    return [(int(rows[i]), int(rows[i + 1])) for i in range(0, len(rows), 2)]
