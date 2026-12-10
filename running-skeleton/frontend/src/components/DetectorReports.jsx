import { bytesRange, hitsByDetector, MASK, STEP_LABEL, stepDetail } from '../labels.js'

export default function DetectorReports({ detector, step, savedSecrets, secrets, selectedId, onSelect }) {
  if (!step) return <p className="muted">This detector was not checked.</p>
  if (step.status !== 'succeeded') return <p className="muted">{stepDetail(step)}</p>
  if (!savedSecrets) return <p className="muted">Secret results are unavailable.</p>

  const reports = hitsByDetector(secrets, detector)
  const count = step.finding_count
  return (
    <>
      <p>{STEP_LABEL[detector]} · {count} {count === 1 ? 'report' : 'reports'}</p>
      {reports.length > 0 && (
        <table className="findings">
          <thead>
            <tr><th>Rule</th><th>Value</th><th>Location</th><th /></tr>
          </thead>
          <tbody>
            {reports.map(({ id, findingId, valueStatus, hit }) => (
              <tr key={id} className={findingId === selectedId ? 'selected' : ''}>
                <td className="mono">{hit.rule_id || hit.native_category || '—'}</td>
                <td className="mask">{valueStatus === 'isolated' ? MASK : 'not isolated'}</td>
                <td className="mono small">{bytesRange(hit)}</td>
                <td><button className="link" onClick={() => onSelect(findingId)}>Details</button></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  )
}
