import { OUTCOME } from '../labels.js'

export default function OutcomeBadge({ run }) {
  if (run.state !== 'finished') return <span className="badge running">Running</span>
  return <span className={`badge ${run.outcome}`}>{OUTCOME[run.outcome] ?? run.outcome}</span>
}
