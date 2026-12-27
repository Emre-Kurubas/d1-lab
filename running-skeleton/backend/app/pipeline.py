"""Run Orchestrator (SDD 4.4 / 5.4): runs the six steps of one run, in order, within its time limit.

  1 extraction      firmware.bin -> text.txt + source_map.txt
  2 custom_scanner  text.txt -> hits            (needs extraction)
  3 gitleaks        text.txt -> hits            (needs extraction)
  4 trufflehog      text.txt -> hits            (needs extraction)
  5 assembly        hits -> secret_finding, detector_hit   (needs at least one detector)
  6 cve_matching    sbom.json -> sbom_component, cve_finding (does not need extraction)
"""
import time
from pathlib import Path

from . import assembly, cve, extraction, store, tools
from .detectors import custom, filters, gitleaks, trufflehog
from .detectors.common import Hit, locate
from .outcome import DETECTORS, STEPS, decide_outcome
from .tools import StepFailed, StepTimedOut

_DETECTOR_SCAN = {
    "custom_scanner": lambda text, work, timeout: custom.scan(text),
    "gitleaks": gitleaks.scan,
    "trufflehog": trufflehog.scan,
}


def tool_versions() -> dict:
    return {"gitleaks": tools.version("gitleaks", gitleaks.VERSION_ARGS),
            "trufflehog": tools.version("trufflehog", trufflehog.VERSION_ARGS),
            "grype": tools.version("grype", cve.VERSION_ARGS)}


class _Run:
    def __init__(self, run_id: int, deadline: float):
        self.run_id, self.deadline, self.timed_out = run_id, deadline, False

    def remaining(self) -> float:
        return self.deadline - time.monotonic()

    def step(self, name: str, work, *, preserve_results: bool = False) -> bool:
        """Run one step; record succeeded / failed / timed_out. `work` returns (count, tool_version),
        a detector also how many hits the noise filter ignored."""
        if not preserve_results and (self.timed_out or self.remaining() <= 0):
            self.timed_out = True
            store.set_step(self.run_id, name, "timed_out", error_reason="run time limit reached")
            return False
        store.set_step(self.run_id, name, "running")
        try:
            count, version, ignored = (*work(), None)[:3]
        except StepTimedOut:
            self.timed_out = True
            store.set_step(self.run_id, name, "timed_out", error_reason="run time limit reached")
            return False
        except StepFailed as exc:
            store.set_step(self.run_id, name, "failed", error_reason=str(exc)[:200])
            return False
        except Exception as exc:  # noqa: BLE001 - any other failure is "failed", never "empty"
            store.set_step(self.run_id, name, "failed", error_reason=f"internal error ({exc.__class__.__name__})")
            return False
        store.set_step(self.run_id, name, "succeeded", finding_count=count, tool_version=version,
                       ignored_count=ignored)
        return True


def run_analysis(run_id: int, work: Path, deadline: float) -> None:
    run = _Run(run_id, deadline)
    versions = tool_versions()
    store.set_run_provenance(run_id, tool_versions=versions, rule_set_version=custom.RULE_SET_VERSION)

    # 1 extraction
    state: dict = {}

    def do_extraction():
        text_path, n = extraction.extract_text((work / "firmware.bin").read_bytes(), work)
        state["text_path"] = text_path
        state["lines"] = text_path.read_text(encoding="ascii").splitlines()
        state["source_map"] = extraction.read_source_map(work)
        return n, None

    extracted = run.step("extraction", do_extraction)

    # 2-4 detectors
    hits: list[Hit] = []
    succeeded: list[str] = []
    for name in DETECTORS:
        if not extracted:
            store.set_step(run_id, name, "timed_out" if run.timed_out else "not_run",
                           error_reason="run time limit reached" if run.timed_out else "extraction did not succeed")
            continue

        def do_detect(name=name):
            found, ignored = filters.clean(_DETECTOR_SCAN[name](state["text_path"], work, run.remaining()))
            for h in found:
                locate(h, state["lines"], state["source_map"])
            hits.extend(found)
            version = f"rule set {custom.RULE_SET_VERSION}" if name == "custom_scanner" else versions.get(name)
            return len(found), version, ignored

        if run.step(name, do_detect):
            succeeded.append(name)

    # 5 assembly
    unlocated = 0
    if succeeded:
        def do_assembly():
            nonlocal unlocated
            findings = assembly.assemble([h for h in hits if h.detector in succeeded])
            store.save_findings(run_id, findings)
            unlocated = sum(f.location_status == "not_established" for f in findings)
            return len(findings), None
        # Save results from successful detectors even if a later detector timed out.
        run.step("assembly", do_assembly, preserve_results=True)
    else:
        store.set_step(run_id, "assembly", "timed_out" if run.timed_out else "not_run",
                       error_reason="run time limit reached" if run.timed_out else "no detector step succeeded")
    hits.clear()   # values leave memory here

    # 6 cve_matching
    def do_cve():
        components, snapshot = cve.match(work / "sbom.json", work, run.remaining())
        store.save_components(run_id, components)
        store.set_run_provenance(run_id, cve_snapshot=snapshot)
        return sum(len(c.cves) for c in components), versions.get("grype")

    # A mismatched SBOM describes another image: its CVEs are not attributed to this one, and the
    # step says why instead of showing zero CVEs. The run's sbom_check holds the details.
    check = store.get_sbom_check(run_id)
    if check and check["status"] == "mismatch":
        store.set_step(run_id, "cve_matching", "not_run",
                       error_reason="SBOM mismatch: this SBOM does not match this firmware")
    else:
        run.step("cve_matching", do_cve)

    outcome, reason = decide_outcome(store.get_steps(run_id), unlocated)
    store.finish_run(run_id, outcome, reason)


__all__ = ["STEPS", "run_analysis"]
