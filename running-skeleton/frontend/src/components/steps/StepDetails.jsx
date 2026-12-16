import { useMemo } from 'react'
import { STEP_INFO, STEP_LABEL, stepDetail } from '../../labels.js'
import AssemblyView from './AssemblyView.jsx'
import CveStepView from './CveStepView.jsx'
import DetectorStepView from './DetectorStepView.jsx'
import ExtractionView from './ExtractionView.jsx'
import { findingIndex } from './MaskedText.jsx'

/** A step that did not succeed: why, and that its results are missing, not zero. */
function StepProblem({ step }) {
  if (step.status === 'pending') return <p className="muted">This step has not started yet.</p>
  if (step.status === 'running') return <p className="muted">This step is running…</p>
  const why = step.status === 'timed_out' ? 'the run time limit was reached' : (step.error_reason ?? 'no reason given')
  return (
    <p className="warning">
      {step.status === 'not_run' ? 'This step did not run' : step.status === 'timed_out' ? 'This step was stopped' : 'This step failed'}
      : {why}. Its results are missing, not zero.
    </p>
  )
}

/** The panel under the step cards: what the chosen step did in this run. */
export default function StepDetails({ run, step, textState, onClose }) {
  const findings = useMemo(() => findingIndex(run.secrets), [run.secrets])
  const props = { run, step, textState, findings }
  let body = <StepProblem step={step} />
  if (step.status === 'succeeded' && run.state !== 'finished') {
    // while a run is in progress the API sends no findings, components or CVEs yet
    body = <p className="muted">This step is done. Its details appear when the analysis has finished.</p>
  } else if (step.status === 'succeeded') {
    if (step.name === 'extraction') body = <ExtractionView {...props} />
    else if (step.name === 'assembly') body = <AssemblyView {...props} />
    else if (step.name === 'cve_matching') body = <CveStepView {...props} />
    else body = <DetectorStepView {...props} />
  }

  return (
    <section id="step-details" className="step-panel" aria-label={`${STEP_LABEL[step.name] ?? step.name} details`}>
      <header className="step-panel-head">
        <h3>{STEP_LABEL[step.name] ?? step.name} <span className={`step-status ${step.status}`}>{stepDetail(step)}</span></h3>
        <p className="muted small">{STEP_INFO[step.name]}</p>
        <button type="button" className="close" onClick={onClose} aria-label="Close step details">×</button>
      </header>
      {body}
    </section>
  )
}
