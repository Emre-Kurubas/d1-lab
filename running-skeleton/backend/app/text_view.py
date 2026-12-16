"""Extracted text for the UI: the lines of text.txt, with the value of every found secret masked.

The text holds the secret values, so it is sent only when every found value can be masked: the
run has finished, extraction and assembly succeeded, and every finding has at least one hit with
a byte range in the image. The value at that range is then masked wherever it appears in the
text, which also covers a hit of the same finding that has no range (same fingerprint, same
value) and a second copy of the value that no detector reported. Otherwise nothing is sent
(fail closed). A masked part keeps only the id of its finding: not its text, length or
fingerprint. Text that is not a found value is shown as it was extracted.
"""
from bisect import bisect_right


class NotShown(Exception):
    """The text cannot be sent; the message says why, for the Analyst."""


def build(run: dict, extracted: tuple[list[str], list[tuple[int, int]]] | None) -> dict:
    """run: the answer of store.get_run. extracted: text.txt lines and source map, None if not stored."""
    if run["state"] != "finished":
        raise NotShown("The analysis is still running.")
    status = {s["name"]: s["status"] for s in run["steps"]}
    if status.get("extraction") != "succeeded":
        raise NotShown("There is no extracted text: extraction did not succeed.")
    if status.get("assembly") != "succeeded":
        raise NotShown("The text is not shown: the secret check did not finish, so found values could not be masked.")
    unlocated = sum(all(h["byte_start"] is None for h in s["hits"]) for s in run["secrets"])
    if unlocated:
        findings = "1 secret finding has" if unlocated == 1 else f"{unlocated} secret findings have"
        its = "its value" if unlocated == 1 else "their values"
        raise NotShown(f"The text is not shown: {findings} no location in the image, so {its} could not be masked.")
    if extracted is None:
        raise NotShown("The extracted text is no longer stored.")
    lines, source_map = extracted
    lines = lines[:len(source_map)]
    if len(lines) != len(source_map) or any(e - s != len(t) for t, (s, e) in zip(lines, source_map)):
        raise NotShown("The stored text does not match its source map.")

    # positions in `joined` (the lines joined by "\n"), where a value spanning lines is one string
    joined = "\n".join(lines)
    starts, pos = [], 0
    for line in lines:
        starts.append(pos)
        pos += len(line) + 1
    masks = []
    for finding in run["secrets"]:
        for value in {_value_at(h, joined, starts, source_map) for h in finding["hits"] if h["byte_start"] is not None}:
            i = joined.find(value)
            while i != -1:
                masks.append((i, i + len(value), finding["id"]))
                i = joined.find(value, i + 1)
    masks = _merge(masks)
    ends = [end for _, end, _ in masks]
    return {
        "run_id": run["id"],
        "line_count": len(lines),
        "lines": [{"line": n + 1, "byte_start": start, "byte_end": end,
                   "segments": _segments(text, starts[n], masks, ends)}
                  for n, (text, (start, end)) in enumerate(zip(lines, source_map))],
    }


def _value_at(hit: dict, joined: str, starts: list[int], source_map: list[tuple[int, int]]) -> str:
    """The text at the hit's byte range. A character of a line is one byte of the image."""
    def index(byte: int) -> int:
        n = bisect_right(source_map, (byte, float("inf"))) - 1
        if n < 0 or not source_map[n][0] <= byte < source_map[n][1]:
            raise NotShown("The stored text does not match the findings' locations.")
        return starts[n] + byte - source_map[n][0]
    return joined[index(hit["byte_start"]):index(hit["byte_end"] - 1) + 1]


def _merge(masks: list[tuple[int, int, int]]) -> list[list[int]]:
    """Ranges to mask, sorted and without overlaps; an overlap keeps the finding that starts first."""
    out: list[list[int]] = []
    for start, end, finding_id in sorted(masks):
        if out and start < out[-1][1]:
            out[-1][1] = max(out[-1][1], end)
        else:
            out.append([start, end, finding_id])
    return out


def _segments(text: str, start: int, masks: list[list[int]], ends: list[int]) -> list[dict]:
    """The line (at `start` in the joined text) as plain parts and masked parts."""
    end, out, pos = start + len(text), [], start
    i = bisect_right(ends, start)          # the first mask that ends after the line starts
    while i < len(masks) and masks[i][0] < end:
        mask_start, mask_end, finding_id = masks[i]
        if mask_start > pos:
            out.append({"text": text[pos - start:mask_start - start], "finding_id": None})
        out.append({"text": None, "finding_id": finding_id})
        pos = min(mask_end, end)
        i += 1
    if pos < end:
        out.append({"text": text[pos - start:], "finding_id": None})
    return out
