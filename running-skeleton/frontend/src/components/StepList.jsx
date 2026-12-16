import { STEP_INFO, STEP_LABEL, stepDetail } from '../labels.js'

const ICON = { succeeded: '✓', failed: '✕', timed_out: '⏱', not_run: '–', running: '●', pending: '○' }

/** The steps of a run in order, each with its status. A failed step says why; it never shows 0.
 *  A step is a button: it opens its details (StepDetails) under the list, a second click closes them. */
export default function StepList({ steps, selected, onSelect }) {
  return (
    <ol className="steps">
      {steps.map((s) => {
        const open = selected === s.name
        return (
          <li key={s.name} className={`step ${s.status}${open ? ' selected' : ''}`}>
            <button type="button" className="step-main" aria-expanded={open}
              aria-controls={open ? 'step-details' : undefined} onClick={() => onSelect(open ? null : s.name)}>
              <span className="icon" aria-hidden="true">{ICON[s.status] ?? '○'}</span>
              <span className="step-text">
                <b>{STEP_LABEL[s.name] ?? s.name}</b>
                <span className="detail">{stepDetail(s)}</span>
              </span>
            </button>
            {STEP_INFO[s.name] && (
              <>
                <button type="button" className="step-info"
                  aria-label={`About ${STEP_LABEL[s.name] ?? s.name}`} aria-describedby={`step-info-${s.name}`}>
                  i
                </button>
                <div role="tooltip" id={`step-info-${s.name}`} className="step-tip">{STEP_INFO[s.name]}</div>
              </>
            )}
          </li>
        )
      })}
    </ol>
  )
}
