"""CVE matching (SDD Module 5): SBOM components -> Grype -> component statuses and CVE findings.

Updating the CVE database (`grype db update`) is maintenance, never part of an analysis
(FR-CVE-004): during a run Grype is told not to go online.
A match does not mean the vulnerability can be exploited on this device (FR-CVE-005).
"""
import json
from dataclasses import dataclass, field
from pathlib import Path

from . import tools
from .tools import StepFailed

VERSION_ARGS = ["version"]
# GRYPE_DB_VALIDATE_AGE: by default Grype refuses a database built more than 5 days ago. The tool
# never updates the database during a run, so without this every analysis would fail 5 days after
# the last `grype db update`. How old the data is stays visible: its build date is the run's
# cve_snapshot.
OFFLINE = {"GRYPE_DB_AUTO_UPDATE": "false", "GRYPE_CHECK_FOR_APP_UPDATE": "false", "GRYPE_DB_VALIDATE_AGE": "false"}


@dataclass
class Component:
    name: str | None
    version: str | None
    bom_ref: str | None
    check_status: str = "no_known_cve"     # matched | no_known_cve | not_evaluated
    reason: str | None = None
    cves: list[str] = field(default_factory=list)


def read_components(sbom: dict) -> list[Component]:
    """Every component of the SBOM (nested ones too). One that cannot be checked is marked
    not_evaluated with its reason before Grype runs."""
    out: list[Component] = []

    def walk(items):
        for c in items or []:
            if not isinstance(c, dict):
                continue
            comp = Component(name=c.get("name") or None, version=c.get("version") or None, bom_ref=c.get("bom-ref"))
            missing = [what for what, ok in (("name", comp.name), ("version", comp.version),
                                             ("CPE or purl", c.get("cpe") or c.get("purl"))) if not ok]
            if missing:
                comp.check_status, comp.reason = "not_evaluated", " and ".join(missing) + " missing"
            out.append(comp)
            walk(c.get("components"))

    walk(sbom.get("components"))
    return out


def apply_matches(components: list[Component], grype_report: dict) -> None:
    """Grype gives the SBOM's bom-ref back as artifact.id; name + version is the fallback."""
    by_ref = {c.bom_ref: c for c in components if c.bom_ref}
    by_name = {(c.name.lower(), c.version): c for c in components if c.name and c.version}
    for m in grype_report.get("matches", []):
        art, vuln = m.get("artifact", {}), m.get("vulnerability", {})
        comp = by_ref.get(art.get("id")) or by_name.get(((art.get("name") or "").lower(), art.get("version")))
        if comp is None or comp.check_status == "not_evaluated":
            continue
        cve_id = vuln.get("id") or ""
        if not cve_id.startswith("CVE-"):   # e.g. GHSA-...: use the CVE it is the same as
            cve_id = next((r["id"] for r in m.get("relatedVulnerabilities", []) if r.get("id", "").startswith("CVE-")), cve_id)
        if cve_id and cve_id not in comp.cves:
            comp.cves.append(cve_id)
            comp.check_status = "matched"


def match(sbom_path: Path, work: Path, timeout: float) -> tuple[list[Component], str | None]:
    try:
        sbom = json.loads(sbom_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise StepFailed("the SBOM could not be read")
    components = read_components(sbom)

    exe = tools.require("grype")
    snapshot = db_snapshot(exe)
    proc = tools.run([exe, f"sbom:{sbom_path}", "-o", "json"], timeout, env=OFFLINE)
    (work / "grype.json").write_text(proc.stdout, encoding="utf-8")
    (work / "grype.log").write_text(proc.stderr, encoding="utf-8")
    if proc.returncode != 0:
        if "db" in proc.stderr.lower() and ("not found" in proc.stderr.lower() or "update" in proc.stderr.lower()):
            raise StepFailed("the grype CVE database is missing: run `grype db update` once")
        raise StepFailed(f"grype exited with code {proc.returncode}")
    try:
        report = json.loads(proc.stdout)
    except ValueError:
        raise StepFailed("grype report could not be read")
    apply_matches(components, report)
    return components, snapshot


def db_snapshot(exe: str) -> str | None:
    """Which CVE data the run was checked against, e.g. 'schema v6.1.10, built 2026-12-06T06:20:04Z'."""
    try:
        proc = tools.run([exe, "db", "status"], 30, env=OFFLINE)
    except StepFailed:
        return None
    fields = dict(line.split(":", 1) for line in proc.stdout.splitlines() if ":" in line)
    fields = {k.strip().lower(): v.strip() for k, v in fields.items()}
    if fields.get("status") != "valid":
        raise StepFailed("the grype CVE database is missing: run `grype db update` once")
    return f"schema {fields.get('schema', '?')}, built {fields.get('built', '?')}"
