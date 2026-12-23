"""Evaluator (SDD Module 6, doc M4): how many of the planted secrets and CVEs did the runs find?

    python -m evaluator.evaluate --key evaluator/keys/answer_key.v1.json --runs 7 8 9 \\
        --adjudications ../firmware/lab-fw/adjudications.v1.json

It reads the answer key and the stored runs (runs.db), never the pipeline: this package imports
nothing from app/, and the answer key never reaches the pipeline (FR-MEA-003). Secrets are matched
by fingerprint, computed with this machine's data/fingerprint.key, so evaluate on the machine that
made the runs. The result holds numbers and key ids, never a value. It is printed and kept in the
evaluation_result table, which has no foreign key to run: it outlives a deleted run (FR-DAT-009).

A finding that is not in the answer key is a false alarm (FP) only when we know it is not a
secret: it overlaps a negative control, a person gave it the verdict "not_secret" in the
adjudications file, or the key says the whole text was reviewed. Otherwise it is "not evaluated"
(FR-MEA-028), and precision is shown as a range: from "every one of them is a false alarm" to
"none is".
"""
import argparse
import hashlib
import json
import os
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

from .fingerprint import fingerprint

DEFAULT_DATA_DIR = Path(os.environ.get("FWSEC_DATA_DIR", Path(__file__).resolve().parents[1] / "data"))
DETECTORS = ("custom_scanner", "gitleaks", "trufflehog")
# what must be the same for two runs to count as repeats of one measurement (SDD Table 5-1)
REPEAT_FIELDS = ("firmware_sha256", "sbom_sha256", "tool_versions", "rule_set_version", "step_settings",
                 "cve_snapshot")
VERDICTS = ("not_secret",)

RESULT_SCHEMA = """
CREATE TABLE IF NOT EXISTS evaluation_result (
    id                   INTEGER PRIMARY KEY,
    created_at           TEXT NOT NULL,
    answer_key_version   TEXT NOT NULL,
    answer_key_sha256    TEXT NOT NULL,
    adjudications_sha256 TEXT,
    run_ids              TEXT NOT NULL,   -- JSON: [{"id": 7, "outcome": "completed", "counted": true}, ...]
    deleted_run_ids      TEXT,            -- JSON: runs asked for that had been deleted
    metrics              TEXT NOT NULL    -- JSON: the whole result, as printed
);
"""


class EvaluationError(Exception):
    """The evaluation cannot be made; the message says why."""


# --- inputs --------------------------------------------------------------------------------------

def _sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def load_key(path: Path) -> tuple[dict, str]:
    raw = path.read_bytes()
    key = json.loads(raw)
    for field in ("version", "firmware_sha256", "sbom_sha256", "secrets", "cves"):
        if field not in key:
            raise EvaluationError(f"the answer key has no '{field}'")
    if not all(isinstance(key[f], str) and len(key[f]) == 64 for f in ("firmware_sha256", "sbom_sha256")):
        raise EvaluationError("the answer key has no firmware/SBOM SHA-256 yet: run finalize_answer_key.py")
    for s in key["secrets"]:
        if not (s.get("key_id") and s.get("category") and s.get("value")):
            raise EvaluationError("every secret in the answer key needs key_id, category and value")
    for nc in key.get("negative_controls", []):
        if not isinstance(nc.get("byte_start"), int) or not isinstance(nc.get("byte_end"), int):
            raise EvaluationError(f"negative control {nc.get('key_id')} needs byte_start and byte_end")
    return key, _sha256(raw)


def load_adjudications(path: Path | None, key: dict) -> tuple[list[dict], str | None]:
    items, digest = list(key.get("adjudications", [])), None
    if path is not None:
        raw = path.read_bytes()
        doc = json.loads(raw)
        if doc.get("firmware_sha256") != key["firmware_sha256"]:
            raise EvaluationError("the adjudications file is for another firmware image (firmware_sha256 differs)")
        items += doc.get("adjudications", [])
        digest = _sha256(raw)
    for a in items:
        if not isinstance(a.get("byte_start"), int) or a.get("verdict") not in VERDICTS:
            raise EvaluationError(f"an adjudication needs an integer byte_start and a verdict in {VERDICTS}")
    return items, digest


def load_runs(con: sqlite3.Connection, run_ids: list[int]) -> tuple[list[dict], list[int]]:
    deleted_ids = {r[0] for r in con.execute("SELECT id FROM deleted_run")}
    runs, deleted = [], []
    for run_id in dict.fromkeys(run_ids):
        row = con.execute("SELECT * FROM run WHERE id = ?", (run_id,)).fetchone()
        if row is None:
            if run_id in deleted_ids:
                deleted.append(run_id)
                continue
            raise EvaluationError(f"run {run_id} does not exist")
        if row["state"] != "finished":
            raise EvaluationError(f"run {run_id} is still running")
        runs.append(dict(row))
    return runs, deleted


def run_data(con: sqlite3.Connection, run_id: int) -> tuple[dict, list[dict], set]:
    steps = {r["name"]: r["status"] for r in con.execute("SELECT name, status FROM step WHERE run_id = ?", (run_id,))}
    findings = []
    for f in con.execute("SELECT id, category, fingerprint FROM secret_finding WHERE run_id = ? ORDER BY id",
                         (run_id,)).fetchall():
        hits = con.execute(
            "SELECT s.name AS detector, h.rule_id, h.byte_start, h.byte_end FROM detector_hit h "
            "JOIN step s ON s.id = h.step_id WHERE h.finding_id = ? ORDER BY h.id", (f["id"],)).fetchall()
        findings.append({**dict(f), "hits": [dict(h) for h in hits]})
    cves = {((r["name"] or "").lower(), r["version"], r["cve_id"]) for r in con.execute(
        "SELECT c.name, c.version, f.cve_id FROM cve_finding f JOIN sbom_component c ON c.id = f.component_id "
        "WHERE f.run_id = ?", (run_id,))}
    return steps, findings, cves


# --- scoring -------------------------------------------------------------------------------------

def _overlaps(hit: dict, start: int, end: int | None) -> bool:
    if hit["byte_start"] is None:
        return False
    if end is None:                       # an adjudication may give only where the finding starts
        return hit["byte_start"] == start
    return hit["byte_start"] < end and start < hit["byte_end"]


def classify(finding: dict, key_fps: dict, controls: list[dict], adjudications: list[dict],
             fully_reviewed: bool) -> tuple[str, str | None]:
    """("tp", key_id) | ("fp", why) | ("not_evaluated", None)."""
    if finding["fingerprint"] and finding["fingerprint"] in key_fps:
        return "tp", key_fps[finding["fingerprint"]]
    for nc in controls:
        if any(_overlaps(h, nc["byte_start"], nc["byte_end"]) for h in finding["hits"]):
            return "fp", nc["key_id"]
    for a in adjudications:
        if any(_overlaps(h, a["byte_start"], a.get("byte_end")) for h in finding["hits"]):
            return "fp", "adjudicated not_secret"
    if fully_reviewed:
        return "fp", "not in the answer key"
    return "not_evaluated", None


def _ratio(a: int, b: int) -> float | None:
    return round(a / b, 4) if b else None


def score(classified: list[tuple[str, str | None]], key_ids: list[str]) -> dict:
    found = sorted({kid for kind, kid in classified if kind == "tp"})
    tp = len(found)
    fp = sum(kind == "fp" for kind, _ in classified)
    ne = sum(kind == "not_evaluated" for kind, _ in classified)
    return {"status": "evaluated", "tp": tp, "fp": fp, "fn": len(key_ids) - tp, "not_evaluated": ne,
            "precision_max": _ratio(tp, tp + fp), "precision_min": _ratio(tp, tp + fp + ne),
            "recall": _ratio(tp, len(key_ids)), "found": found,
            "missed": [k for k in key_ids if k not in found]}


def evaluate_run(con: sqlite3.Connection, run: dict, key: dict, adjudications: list[dict], fkey: bytes) -> dict:
    steps, findings, cves = run_data(con, run["id"])
    key_ids = [s["key_id"] for s in key["secrets"]]
    key_fps = {fingerprint(s["value"], fkey): s["key_id"] for s in key["secrets"]}
    controls = key.get("negative_controls", [])
    labels = {f["id"]: classify(f, key_fps, controls, adjudications, bool(key.get("text_fully_reviewed")))
              for f in findings}
    result: dict = {"run_id": run["id"], "outcome": run["outcome"]}

    if steps.get("assembly") != "succeeded":
        why = {"status": "not_evaluated", "reason": f"no stored findings: assembly step {steps.get('assembly')}"}
        result["secrets"] = why
        result["detectors"] = {d: why for d in DETECTORS}
        result["negative_controls"] = {nc["key_id"]: why for nc in controls}
        result["not_evaluated_findings"] = []
    else:
        combined = score(list(labels.values()), key_ids)
        missing = [d for d in DETECTORS if steps.get(d) != "succeeded"]
        if missing:
            combined["detectors_that_did_not_succeed"] = missing
        result["secrets"] = combined
        result["detectors"] = {}
        for d in DETECTORS:
            if steps.get(d) != "succeeded":   # a failed detector is "not evaluated", never 0 found
                result["detectors"][d] = {"status": "not_evaluated", "reason": f"{d} step {steps.get(d)}"}
            else:
                own = [labels[f["id"]] for f in findings if any(h["detector"] == d for h in f["hits"])]
                result["detectors"][d] = score(own, key_ids)
        result["negative_controls"] = {
            nc["key_id"]: {"status": "evaluated", "reported": [
                {"category": f["category"], "detectors": sorted({h["detector"] for h in f["hits"]})}
                for f in findings if labels[f["id"]] == ("fp", nc["key_id"])]}
            for nc in controls}
        result["not_evaluated_findings"] = [
            {"finding_id": f["id"], "category": f["category"],
             "hits": [{k: h[k] for k in ("detector", "rule_id", "byte_start", "byte_end")} for h in f["hits"]]}
            for f in findings if labels[f["id"]][0] == "not_evaluated"]

    expected = [(c["component"], c["version"], c["cve_id"]) for c in key["cves"]]
    if steps.get("cve_matching") != "succeeded":
        result["cves"] = {"status": "not_evaluated", "reason": f"cve_matching step {steps.get('cve_matching')}"}
    else:
        hit = [c for c in expected if (c[0].lower(), c[1], c[2]) in cves]
        result["cves"] = {"status": "evaluated", "found": [" ".join(c) for c in hit],
                          "missed": [" ".join(c) for c in expected if c not in hit],
                          "recall": _ratio(len(hit), len(expected)), "matched_in_run": len(cves)}
    return result


def repeat_check(runs: list[dict]) -> dict:
    differences = {}
    for field in REPEAT_FIELDS:
        values = {r["id"]: r[field] for r in runs}
        if len(set(values.values())) > 1:
            differences[field] = values
    return {"identical": not differences, "differences": differences}


def evaluate(data_dir: Path, key_path: Path, run_ids: list[int], adjudications_path: Path | None = None) -> dict:
    key, key_sha = load_key(key_path)
    adjudications, adj_sha = load_adjudications(adjudications_path, key)
    fkey_path, db_path = data_dir / "fingerprint.key", data_dir / "runs.db"
    if not db_path.is_file():
        raise EvaluationError(f"no runs.db in {data_dir}")
    if not fkey_path.is_file():
        raise EvaluationError(f"no fingerprint.key in {data_dir}: evaluate on the machine that made the runs")
    fkey = fkey_path.read_bytes()

    con = sqlite3.connect(f"file:{db_path.as_posix()}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    try:
        runs, deleted = load_runs(con, run_ids)
        entries, results, counted = [], [], []
        for run in runs:
            entry = {"id": run["id"], "outcome": run["outcome"], "counted": run["outcome"] == "completed"}
            if (run["firmware_sha256"], run["sbom_sha256"]) != (key["firmware_sha256"], key["sbom_sha256"]):
                entry.update(counted=False, excluded="firmware or SBOM differs from the answer key")
            else:
                results.append(evaluate_run(con, run, key, adjudications, fkey))
                if entry["counted"]:
                    counted.append(run)
            entries.append(entry)
    finally:
        con.close()
    return {
        "answer_key": {"version": key["version"], "sha256": key_sha, "secrets": len(key["secrets"]),
                       "negative_controls": len(key.get("negative_controls", [])), "cves": len(key["cves"]),
                       "text_fully_reviewed": bool(key.get("text_fully_reviewed"))},
        "adjudications": {"count": len(adjudications), "sha256": adj_sha},
        "runs": entries, "deleted_run_ids": deleted,
        "repeat_conditions": repeat_check(counted),
        "results": results,
    }


def save(data_dir: Path, result: dict) -> int:
    con = sqlite3.connect(data_dir / "runs.db")
    try:
        with con:
            con.executescript(RESULT_SCHEMA)
            cur = con.execute(
                "INSERT INTO evaluation_result (created_at, answer_key_version, answer_key_sha256, "
                "adjudications_sha256, run_ids, deleted_run_ids, metrics) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), result["answer_key"]["version"],
                 result["answer_key"]["sha256"], result["adjudications"]["sha256"], json.dumps(result["runs"]),
                 json.dumps(result["deleted_run_ids"]), json.dumps(result)))
            return cur.lastrowid
    finally:
        con.close()


# --- report --------------------------------------------------------------------------------------

def _num(x: float | None) -> str:
    return "-" if x is None else f"{x:.2f}"


def _precision(s: dict) -> str:
    if s["precision_min"] == s["precision_max"]:
        return _num(s["precision_max"])
    return f"{_num(s['precision_min'])}-{_num(s['precision_max'])}"


def _score_line(label: str, s: dict) -> str:
    if s["status"] != "evaluated":
        return f"{label:<21}not evaluated: {s['reason']}"
    found = ", ".join(s["found"]) or "none"
    if s["tp"] + s["fn"] == 0:        # the key holds no secret: nothing to recall, only false alarms to count
        return (f"{label:<21}FP {s['fp']}  not evaluated {s['not_evaluated']:<3}"
                "recall not evaluated: no secret in the answer key")
    return (f"{label:<21}TP {s['tp']}  FP {s['fp']}  FN {s['fn']}  not evaluated {s['not_evaluated']:<3}"
            f"precision {_precision(s):<11} recall {_num(s['recall'])}   found {found}")


def _comparable(r: dict) -> str:
    """A run's result without what differs between identical repeats (run id, finding ids)."""
    same = {k: v for k, v in r.items() if k not in ("run_id", "outcome", "not_evaluated_findings")}
    same["not_evaluated_at"] = sorted(json.dumps(f["hits"], sort_keys=True) for f in r["not_evaluated_findings"])
    return json.dumps(same, sort_keys=True)


def render(result: dict) -> str:
    k, a = result["answer_key"], result["adjudications"]
    out = [f"Answer key v{k['version']} (sha256 {k['sha256'][:8]}...) | {k['secrets']} secrets, "
           f"{k['negative_controls']} negative control(s), {k['cves']} CVEs | adjudications: {a['count']}"
           + ("" if k["text_fully_reviewed"] else " | text not fully reviewed")]
    counted = [str(r["id"]) for r in result["runs"] if r["counted"]]
    rc = result["repeat_conditions"]
    out.append(f"Runs: {', '.join(str(r['id']) for r in result['runs']) or 'none'} | counted (completed): "
               f"{', '.join(counted) or 'none'} | "
               + ("repeat conditions identical" if rc["identical"] else
                  "repeat conditions DIFFER: " + ", ".join(rc["differences"])))
    for r in result["runs"]:
        if r.get("excluded"):
            out.append(f"Run {r['id']} not evaluated: {r['excluded']}")
        elif not r["counted"]:
            out.append(f"Run {r['id']} is evaluated but not counted as a repeat: {r['outcome']}")
    if result["deleted_run_ids"]:
        out.append("Deleted runs asked for: " + ", ".join(map(str, result["deleted_run_ids"])))

    groups: dict[str, list[dict]] = {}
    for r in result["results"]:
        groups.setdefault(_comparable(r), []).append(r)
    for group in groups.values():
        r = group[0]
        others = [str(x["run_id"]) for x in group[1:]]
        out.append("")
        out.append(f"Run {r['run_id']}" + (f" (the same result in runs {', '.join(others)})" if others else ""))
        out.append("  " + _score_line("Secrets (combined)", r["secrets"]))
        if r["secrets"].get("detectors_that_did_not_succeed"):
            out.append("    combined over the detectors that succeeded; did not succeed: "
                       + ", ".join(r["secrets"]["detectors_that_did_not_succeed"]))
        for d, s in r["detectors"].items():
            out.append("    " + _score_line(d, s))
        for nc_id, nc in r["negative_controls"].items():
            if nc["status"] != "evaluated":
                out.append(f"  {'Negative control ' + nc_id:<21}not evaluated: {nc['reason']}")
            elif not nc["reported"]:
                out.append(f"  {'Negative control ' + nc_id:<21}not reported (correct)")
            else:
                said = "; ".join(f"{x['category']} by {', '.join(x['detectors'])}" for x in nc["reported"])
                out.append(f"  {'Negative control ' + nc_id:<21}reported as {said}: {len(nc['reported'])} FP")
        c = r["cves"]
        if c["status"] != "evaluated":
            out.append(f"  {'CVE recall':<21}not evaluated: {c['reason']}")
        else:
            n = len(c["found"]) + len(c["missed"])
            out.append(f"  {'CVE recall':<21}{len(c['found'])} / {n} = {_num(c['recall'])}"
                       f"   ({c['matched_in_run']} CVE matches in the run; extra ones are not false alarms)")
            out.append(f"    found:  {', '.join(c['found']) or '-'}")
            out.append(f"    missed: {', '.join(c['missed']) or '-'}")
        for x in group:
            if x["not_evaluated_findings"]:
                out.append(f"  Not evaluated findings of run {x['run_id']} (give each a verdict in the adjudications file):")
                for f in x["not_evaluated_findings"]:
                    where = ", ".join(f"{h['detector']}:{h['rule_id']} bytes {h['byte_start']}-{h['byte_end']}"
                                      for h in f["hits"])
                    out.append(f"    finding #{f['finding_id']}  {f['category']:<11} {where}")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m evaluator.evaluate",
                                     description="Measure stored runs against the answer key.")
    parser.add_argument("--key", type=Path, required=True, help="answer key JSON (made by firmware/lab-fw)")
    parser.add_argument("--runs", type=int, nargs="+", required=True, help="run ids to evaluate")
    parser.add_argument("--adjudications", type=Path, help="verdicts on findings that are not in the key")
    parser.add_argument("--data-dir", type=Path, default=DEFAULT_DATA_DIR, help="folder of runs.db and fingerprint.key")
    parser.add_argument("--no-save", action="store_true", help="print only, do not store an evaluation_result")
    args = parser.parse_args(argv)
    try:
        result = evaluate(args.data_dir, args.key, args.runs, args.adjudications)
    except (EvaluationError, OSError, ValueError, sqlite3.Error) as exc:
        print(f"Cannot evaluate: {exc}", file=sys.stderr)
        return 2
    print(render(result))
    if not args.no_save:
        print(f"\nSaved as evaluation_result {save(args.data_dir, result)}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
