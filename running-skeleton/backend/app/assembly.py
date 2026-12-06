"""Assembly (SDD Module 4): the same secret found by several detectors becomes one finding.

Same fingerprint = same finding. A hit whose value could not be isolated is never merged: it
becomes a finding of its own (FR-NRM-013). After this step the values are dropped from memory.
"""
from dataclasses import dataclass, field

from .detectors.common import Hit, fingerprint

# when detectors name the same secret differently, the more specific category wins
_PRIORITY = {"private_key": 0, "api_key": 1, "password": 2, "other": 3}


@dataclass
class Finding:
    category: str
    value_status: str
    location_status: str
    fingerprint: str | None
    hits: list[Hit] = field(default_factory=list)


def assemble(hits: list[Hit]) -> list[Finding]:
    groups: dict[str, list[Hit]] = {}
    alone: list[list[Hit]] = []
    for hit in hits:
        if hit.value:
            groups.setdefault(fingerprint(hit.value), []).append(hit)
        else:
            alone.append([hit])

    findings = []
    for fp, group in [*groups.items(), *((None, g) for g in alone)]:
        findings.append(Finding(
            category=min((h.category for h in group), key=_PRIORITY.__getitem__),
            value_status="isolated" if fp else "not_isolated",
            location_status="established" if any(h.byte_start is not None for h in group) else "not_established",
            fingerprint=fp,
            hits=group,
        ))
    for hit in hits:
        hit.value = None
    # stable, readable order: by where the secret is in the image
    findings.sort(key=lambda f: min((h.byte_start for h in f.hits if h.byte_start is not None), default=1 << 62))
    return findings
