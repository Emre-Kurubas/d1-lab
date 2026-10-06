"""Field-level allowlist + redaction (report §D1-1, "Veri modeli ve alan bazlı minimizasyon").

Design rule: the output event is BUILT from scratch out of allowlisted values.
Nothing is ever copied from the raw dict, so a new raw field (ssid, bssid, ip,
payload...) can't leak by accident. Unknown kinds are rejected (fail-closed).
"""

from __future__ import annotations

import re
import secrets
import uuid
from datetime import datetime, timezone

SCHEMA_VERSION = "1.0.0"
REDACTION_VERSION = "1.0.0"

RESET_REASONS = {
    "POWERON_RESET": "power_on",
    "SW_RESET": "software_reset",
    "SW_CPU_RESET": "software_reset",
    "TG0WDT_SYS_RESET": "watchdog_reset",
    "TG1WDT_SYS_RESET": "watchdog_reset",
    "RTCWDT_SYS_RESET": "watchdog_reset",
    "BROWNOUT_RESET": "brownout_reset",
}

ERROR_SUBSYSTEMS = {
    "wifi": "wifi_error",
    "nvs": "storage_error",
    "spi_flash": "storage_error",
}

# raw kind -> (event_kind, function(raw) -> category)
KIND_MAP = {
    "boot": ("boot", lambda r: RESET_REASONS.get(r.get("reset_reason"), "other_reset")),
    "wifi_connected": ("connection_state", lambda r: "connected"),
    "wifi_disconnected": ("connection_state", lambda r: "disconnected"),
    "got_ip": ("connection_state", lambda r: "ip_acquired"),
    "error": ("status_code", lambda r: ERROR_SUBSYSTEMS.get(r.get("subsystem"), "other_error")),
}

# Last-line guard: even though output values come from fixed tables, refuse to
# emit anything that looks like a MAC or IPv4 address.
_MAC = re.compile(r"(?i)\b[0-9a-f]{2}([:-][0-9a-f]{2}){5}\b")
_IPV4 = re.compile(r"\b\d{1,3}(\.\d{1,3}){3}\b")


class Rejected(Exception):
    """Raw event refused. reason_code goes to the audit log; the raw event does not."""

    def __init__(self, reason_code: str):
        super().__init__(reason_code)
        self.reason_code = reason_code


class Normalizer:
    def __init__(self) -> None:
        # Physical source key -> random lab label. Labels are regenerated each
        # run and are never derived from MAC/IP/serial.
        self._labels: dict[str, str] = {}

    def lab_device_id(self, source_key: str) -> str:
        if source_key not in self._labels:
            self._labels[source_key] = f"lab-{secrets.token_hex(4)}"
        return self._labels[source_key]

    def normalize(self, raw: dict, source_key: str) -> dict:
        kind = raw.get("kind")
        if kind not in KIND_MAP:
            raise Rejected("unknown_kind")

        event_kind, category_of = KIND_MAP[kind]
        event = {
            "schema_version": SCHEMA_VERSION,
            "redaction_version": REDACTION_VERSION,
            "event_id": str(uuid.uuid4()),
            "event_kind": event_kind,
            "category": category_of(raw),
            "observed_at": _normalize_timestamp(raw.get("ts")),
            "lab_device_id": self.lab_device_id(source_key),
            "source_label": "collector",
        }
        _assert_clean(event)
        return event


def _normalize_timestamp(value: object) -> str:
    if not isinstance(value, str):
        raise Rejected("bad_timestamp")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        raise Rejected("bad_timestamp") from None
    if parsed.tzinfo is None:
        raise Rejected("bad_timestamp")
    return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _assert_clean(event: dict) -> None:
    for key, value in event.items():
        if key in ("observed_at", "event_id"):
            continue
        if isinstance(value, str) and (_MAC.search(value) or _IPV4.search(value)):
            raise Rejected("forbidden_pattern")
