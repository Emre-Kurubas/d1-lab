import { SBOM_CHECK } from '../labels.js'

/** Whether the SBOM belongs to this firmware (backend/app/sbom_check.py): a badge and one sentence.
 *  Verified only says that the SBOM names this image's SHA-256, not that its component list is right. */
export default function SbomCheck({ check }) {
  if (!check) return <p className="sbom-check muted small">SBOM not checked against the firmware (older run).</p>
  const label = SBOM_CHECK[check.status] ?? { badge: check.status, text: '' }
  return (
    <p className={`sbom-check ${check.status}`}>
      <span className={`badge sbom-${check.status}`}>{label.badge}</span>
      <span>{label.text}</span>
      <span className="muted small reason">{check.reason}</span>
    </p>
  )
}
