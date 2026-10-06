"""Event sources. Each yields (source_key, raw_dict)."""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator


def replay(path: Path, interval_s: float, loop: bool, realtime: bool) -> Iterator[tuple[str, dict]]:
    """Replays synthetic fixtures. With realtime=True, valid timestamps are
    rewritten to "now" so the panel looks live; invalid ones are left alone so
    the rejection path still runs."""
    while True:
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            raw = json.loads(line)
            if realtime and _is_valid_ts(raw.get("ts")):
                raw["ts"] = datetime.now(timezone.utc).isoformat()
            yield raw.get("device", "unknown"), raw
            time.sleep(interval_s)
        if not loop:
            return


def serial(port: str) -> Iterator[tuple[str, dict]]:
    """Read-only UART source for the real ESP32. BLOCKED until the D1-0 gates pass.

    Before this can be implemented, the D1-0 target manifest has to answer the
    following (report §D1-0, G0.2 / G0.3):
      - Which board / USB-UART bridge is used, and is the wiring observe-only?
      - Opening a serial port usually toggles DTR/RTS, and on most ESP32 dev
        boards that RESETS the chip or enters download mode. That would be a
        test-caused reboot, which D1-1's passivity rule forbids. Use pyserial
        with dtr/rts set False *before* open(), and verify the "zero
        test-caused effects" check on the bench.
      - Never write to the port.
    """
    raise NotImplementedError("serial source is gated by D1-0 (see docstring)")


def _is_valid_ts(value: object) -> bool:
    try:
        return isinstance(value, str) and datetime.fromisoformat(value).tzinfo is not None
    except ValueError:
        return False
