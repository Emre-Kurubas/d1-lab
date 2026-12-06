import { STEP_LABEL, stepDetail } from '../labels.js'

const ICON = { succeeded: '✓', failed: '✕', timed_out: '⏱', not_run: '–', running: '●', pending: '○' }

/** The steps of a run in order, each with its status. A failed step says why; it never shows 0. */
export default function StepList({ steps }) {
  return (
    <ol className="steps">
      {steps.map((s) => (
        <li key={s.name} className={`step ${s.status}`}>
          <span className="icon" aria-hidden="true">{ICON[s.status] ?? '○'}</span>
          <div>
            <b>{STEP_LABEL[s.name] ?? s.name}</b>
            <span>{stepDetail(s)}</span>
          </div>
        </li>
      ))}
    </ol>
  )
}
