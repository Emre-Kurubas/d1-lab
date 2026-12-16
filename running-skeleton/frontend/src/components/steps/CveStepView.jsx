import { STEP_COMMAND, fmtInt } from '../../labels.js'

const byName = (a, b) => (a.name ?? '').localeCompare(b.name ?? '')

/** CVE matching: what Grype was given, which data it used, and the result per SBOM component. */
export default function CveStepView({ run }) {
  const p = run.provenance ?? {}
  const counts = new Map()
  for (const c of run.cves) counts.set(c.component_id, (counts.get(c.component_id) ?? 0) + 1)
  const matched = run.components.filter((c) => c.check_status === 'matched')
    .sort((a, b) => (counts.get(b.id) ?? 0) - (counts.get(a.id) ?? 0) || byName(a, b))
  const clean = run.components.filter((c) => c.check_status === 'no_known_cve').sort(byName)
  const skipped = run.components.filter((c) => c.check_status === 'not_evaluated').sort(byName)
  const most = Math.max(1, ...counts.values())

  return (
    <>
      <dl className="facts">
        <dt>Tool</dt><dd>Grype <span className="mono">{p.tool_versions?.grype ?? 'not installed'}</span></dd>
        <dt>Runs</dt><dd><code>{STEP_COMMAND.cve_matching}</code></dd>
        <dt>Input</dt><dd>the SBOM <span className="mono small">sha256 {run.sbom_sha256?.slice(0, 12)}…</span></dd>
        <dt>CVE data</dt><dd className="small">{p.cve_snapshot ?? '—'} · never updated during a run</dd>
        <dt>Result</dt>
        <dd>
          {fmtInt(run.components.length)} components: {matched.length} with CVEs, {clean.length} without a known CVE,
          {' '}{skipped.length} not evaluated · {fmtInt(run.cves.length)} CVEs
        </dd>
      </dl>
      {matched.length > 0 && (
        <table className="findings compact components">
          <thead><tr><th>Component with CVEs</th><th>Version</th><th>CVEs</th></tr></thead>
          <tbody>
            {matched.map((c) => {
              const n = counts.get(c.id) ?? 0
              return (
                <tr key={c.id}>
                  <td>{c.name ?? '—'}</td>
                  <td className="mono">{c.version ?? '—'}</td>
                  <td>
                    <span className="cve-bar">
                      <span className="track" aria-hidden="true">
                        <i style={{ width: `${(n / most) * 100}%`, minWidth: n > 0 ? 3 : 0 }} />
                      </span>
                      <span>{n}</span>
                    </span>
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      )}
      {clean.length > 0 && (
        <details className="component-list">
          <summary>Without a known CVE ({clean.length})</summary>
          <p className="small">
            {clean.map((c) => <span key={c.id} className="chip">{c.name ?? '—'} <span className="mono muted">{c.version}</span></span>)}
          </p>
        </details>
      )}
      {skipped.length > 0 && (
        <div className="component-list">
          <h4>Not evaluated ({skipped.length})</h4>
          <ul className="small">
            {skipped.map((c) => <li key={c.id}>{c.name ?? '—'} <span className="mono">{c.version ?? ''}</span>: {c.reason ?? 'no reason given'}</li>)}
          </ul>
        </div>
      )}
    </>
  )
}
