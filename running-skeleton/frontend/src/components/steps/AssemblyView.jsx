import { CATEGORY, SECRET_DETECTORS, STEP_LABEL, fmtInt } from '../../labels.js'

/** What one detector said about one finding: its rule(s), nothing, or that it did not run. */
function Cell({ hits, status }) {
  if (status !== 'succeeded') return <span className="muted">{status === 'not_run' ? 'not run' : status.replace('_', ' ')}</span>
  if (hits.length === 0) return <span className="muted">—</span>
  const rules = hits.reduce((acc, h) => ({ ...acc, [h.rule_id ?? '—']: (acc[h.rule_id ?? '—'] ?? 0) + 1 }), {})
  return Object.entries(rules).map(([rule, n]) => (
    <span key={rule} className="hit-rule"><span aria-hidden="true">✓ </span><span className="mono">{rule}</span>{n > 1 && ` ×${n}`}</span>
  ))
}

/** How the detectors' hits became findings: one row per finding, one column per detector. */
export default function AssemblyView({ run }) {
  const status = Object.fromEntries(run.steps.map((s) => [s.name, s.status]))
  const ran = SECRET_DETECTORS.filter((d) => status[d] === 'succeeded')
  const hitCount = run.secrets.reduce((n, s) => n + s.hits.length, 0)

  return (
    <>
      <p className="flow">
        <b>{fmtInt(hitCount)}</b> {hitCount === 1 ? 'hit' : 'hits'} from {ran.length} {ran.length === 1 ? 'detector' : 'detectors'}
        <span className="arrow" aria-hidden="true"> → </span><span className="sr-only"> became </span>
        <b>{fmtInt(run.secrets.length)}</b> {run.secrets.length === 1 ? 'finding' : 'findings'}
      </p>
      <p className="muted small">
        Hits whose values have the same keyed fingerprint (HMAC) are the same secret and become one finding.
        A hit without an isolated value is never merged: it stays a finding of its own.
      </p>
      {run.secrets.length > 0 && (
        <table className="findings compact matrix">
          <thead>
            <tr>
              <th>Finding</th><th>Category</th>
              {SECRET_DETECTORS.map((d) => <th key={d}>{STEP_LABEL[d]}</th>)}
              <th>Hits</th>
            </tr>
          </thead>
          <tbody>
            {run.secrets.map((s, i) => (
              <tr key={s.id}>
                <td>#{i + 1}</td>
                <td className={`cat ${s.category}`}>{CATEGORY[s.category] ?? s.category}</td>
                {SECRET_DETECTORS.map((d) => (
                  <td key={d}><Cell hits={s.hits.filter((h) => h.detector === d)} status={status[d]} /></td>
                ))}
                <td>{s.hits.length}{s.value_status !== 'isolated' && <span className="muted small"> · not merged</span>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  )
}
