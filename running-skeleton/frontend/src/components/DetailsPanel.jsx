import { CATEGORY, MASK, STEP_LABEL, bytesRange } from '../labels.js'

/** One finding: what it is, where it is in the image and which detectors reported it (SDD Fig. 3-3, left). */
export default function DetailsPanel({ secret, index, detectorView }) {
  if (!secret) {
    return (
      <section className="card" id="finding-details" tabIndex={-1}>
        <h2>Finding details</h2>
        <p className="muted">Choose “Details” on a finding.</p>
      </section>
    )
  }
  return (
    <section className="card" id="finding-details" tabIndex={-1}>
      <h2>{detectorView ? 'Combined finding' : 'Finding'} {index + 1} · {CATEGORY[secret.category] ?? secret.category}</h2>
      <dl className="facts">
        <dt>Value</dt>
        <dd className="mask">{secret.value_status === 'isolated' ? MASK : 'not isolated by the detector'}</dd>
        <dt>Location</dt>
        <dd>{secret.location_status === 'established' ? 'established' : 'Location not established'}</dd>
        <dt>Reported by</dt>
        <dd>{new Set(secret.hits.map((h) => h.detector)).size} detector(s)</dd>
      </dl>
      <table className="findings compact">
        <thead>
          <tr><th>Detector</th><th>Rule</th><th>Bytes in the image</th></tr>
        </thead>
        <tbody>
          {secret.hits.map((h, i) => (
            <tr key={i}>
              <td>{STEP_LABEL[h.detector] ?? h.detector}</td>
              <td className="mono">{h.rule_id ?? '—'}</td>
              <td className="mono small">{bytesRange(h)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  )
}
