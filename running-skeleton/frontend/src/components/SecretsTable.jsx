import { CATEGORY, MASK, STEP_LABEL, bytesRange } from '../labels.js'

const detectorsOf = (secret) => [...new Set(secret.hits.map((h) => h.detector))]

export default function SecretsTable({ secrets, selectedId, onSelect, finished }) {
  if (secrets.length === 0) {
    return <p className="muted">{finished ? 'No hardcoded secrets were reported.' : 'Findings appear when the analysis has finished.'}</p>
  }
  return (
    <table className="findings">
      <thead>
        <tr><th>#</th><th>Category</th><th>Value</th><th>Found by</th><th>Location</th><th /></tr>
      </thead>
      <tbody>
        {secrets.map((s, i) => (
          <tr key={s.id} className={s.id === selectedId ? 'selected' : ''}>
            <td className="muted">{i + 1}</td>
            <td><span className={`cat ${s.category}`}>{CATEGORY[s.category] ?? s.category}</span></td>
            <td className="mask" title="The value is never shown">{s.value_status === 'isolated' ? MASK : 'not isolated'}</td>
            <td>
              <div className="chips">
                {detectorsOf(s).map((d) => <span key={d} className="chip plain">{STEP_LABEL[d] ?? d}</span>)}
              </div>
            </td>
            <td className="mono small">{s.location_status === 'established' ? bytesRange(s.hits.find((h) => h.byte_start != null)) : 'Location not established'}</td>
            <td><button className="link" onClick={() => onSelect(s.id)}>Details</button></td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}
