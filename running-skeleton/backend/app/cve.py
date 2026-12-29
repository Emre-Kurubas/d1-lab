"""CVE matching (SDD Module 5): SBOM components -> Grype -> component statuses and CVE findings.

Updating the CVE database (`grype db update`) is maintenance, never part of an analysis
(FR-CVE-004): during a run Grype is told not to go online.
A match does not mean the vulnerability can be exploited on this device (FR-CVE-005). What Grype knows
besides the match (severity, exploitation data, fixed version) orders the list; it removes nothing.
"""
import json
import re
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


SEVERITIES = ("critical", "high", "medium", "low", "negligible", "unknown")   # most severe first


@dataclass
class Cve:
    cve_id: str
    severity: str = "unknown"              # one of SEVERITIES
    epss: float | None = None              # FIRST's estimate: probability of exploitation in the next 30 days, 0..1
    known_exploited: bool = False          # in CISA's catalogue of vulnerabilities exploited in the wild
    fixed_version: str | None = None       # None: the CVE data names no newer version with the fix


@dataclass
class Component:
    name: str | None
    version: str | None
    bom_ref: str | None
    check_status: str = "no_known_cve"     # matched | no_known_cve | not_evaluated
    reason: str | None = None
    cves: list[Cve] = field(default_factory=list)   # the most urgent first
    update_to: str | None = None           # the lowest version with every fix the CVE data names
    comes_with: str | None = None          # e.g. "ESP-IDF 5.5.6": part of the framework, never updated on its own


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
    _mark_framework_parts(sbom, out)
    return out


_IDF_PURL = "pkg:github/espressif/esp-idf@"
# how esp-idf-sbom names a package inside a component, e.g. the FreeRTOS kernel in COMPONENT-freertos
_INNER_REFS = ("SUBPACKAGE-", "SUBMODULE-", "VIRTPACKAGE-")


def _mark_framework_parts(sbom: dict, components: list[Component]) -> None:
    """Mark what is part of ESP-IDF: its purl points into the ESP-IDF repository, or it is a package
    inside such a component. Its version changes only with ESP-IDF, so it gets no version of its own
    to update to. An SBOM of another tool, without these names, marks nothing."""
    purls = {}

    def walk(items):
        for c in items or []:
            if isinstance(c, dict):
                if isinstance(c.get("bom-ref"), str):
                    purls[c["bom-ref"]] = str(c.get("purl") or "")
                walk(c.get("components"))

    walk(sbom.get("components"))
    inside = {ref for ref, purl in purls.items() if purl.startswith(_IDF_PURL) and "#" in purl}
    deps = {d["ref"]: d.get("dependsOn") or [] for d in sbom.get("dependencies") or []
            if isinstance(d, dict) and isinstance(d.get("ref"), str)}
    todo = list(inside)
    while todo:
        for ref in deps.get(todo.pop(), []):
            if isinstance(ref, str) and ref.startswith(_INNER_REFS) and ref not in inside:
                inside.add(ref)
                todo.append(ref)
    idf = next((c.version for c in components if purls.get(c.bom_ref, "").startswith(_IDF_PURL)
                and "#" not in purls[c.bom_ref]), None)
    for c in components:
        if c.bom_ref in inside:
            c.comes_with = f"ESP-IDF {idf}" if idf else "ESP-IDF"


def _version_key(version: str) -> list[tuple[int, int, str]]:
    """Orders versions: 2.4.9 < 2.11.0, 1.1.1 < 1.1.1t (OpenSSL), 2.0.0-rc1 < 2.0.0."""
    key = []
    for token in re.findall(r"\d+|[a-z]+", version.lower().removeprefix("v")):
        if token.isdigit():
            key.append((3, int(token), ""))
        else:
            key.append((0 if token in ("rc", "alpha", "beta", "dev", "pre") else 2, 0, token))
    return [*key, (1, 0, "")]


def choose_fix(version: str, fixes: list[str]) -> str | None:
    """The nearest newer version with the fix: one CVE can be fixed in several release branches."""
    return min((f for f in fixes if _version_key(f) > _version_key(version)), key=_version_key, default=None)


def _details(cve_id: str, vuln: dict, version: str) -> Cve:
    severity = str(vuln.get("severity") or "").lower()
    scores = [e["epss"] for e in vuln.get("epss") or [] if isinstance(e.get("epss"), (int, float))]
    return Cve(cve_id, severity if severity in SEVERITIES else "unknown", max(scores, default=None),
               bool(vuln.get("knownExploited")), choose_fix(version, (vuln.get("fix") or {}).get("versions") or []))


def _merge(a: Cve, b: Cve) -> Cve:
    """The same CVE from two sources, e.g. NVD and a GitHub advisory: keep what either one knows."""
    return Cve(a.cve_id, min(a.severity, b.severity, key=SEVERITIES.index), a.epss if a.epss is not None else b.epss,
               a.known_exploited or b.known_exploited, a.fixed_version or b.fixed_version)


def urgency(cve: Cve) -> tuple:
    """Sort key: exploited in the wild, then severity, then how likely exploitation is."""
    return (not cve.known_exploited, SEVERITIES.index(cve.severity), -(cve.epss or 0), cve.cve_id)


def apply_matches(components: list[Component], grype_report: dict) -> None:
    """Grype gives the SBOM's bom-ref back as artifact.id; name + version is the fallback."""
    found: dict[int, dict[str, Cve]] = {}      # id(component) -> CVE id -> details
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
        if cve_id:
            cve, cves = _details(cve_id, vuln, comp.version), found.setdefault(id(comp), {})
            cves[cve_id] = _merge(cves[cve_id], cve) if cve_id in cves else cve
    for comp in components:
        if id(comp) in found:
            comp.check_status = "matched"
            comp.cves = sorted(found[id(comp)].values(), key=urgency)
            if comp.comes_with is None:
                comp.update_to = max((c.fixed_version for c in comp.cves if c.fixed_version), key=_version_key,
                                     default=None)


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
