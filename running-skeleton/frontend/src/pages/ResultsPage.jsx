import { useEffect, useState } from 'react'
import { deleteRun, exportRun } from '../api.js'
import CveTable from '../components/CveTable.jsx'
import DetailsPanel from '../components/DetailsPanel.jsx'
import DetectorReports from '../components/DetectorReports.jsx'
import OutcomeBadge from '../components/OutcomeBadge.jsx'
import RunDetailsPanel from '../components/RunDetailsPanel.jsx'
import SbomCheck from '../components/SbomCheck.jsx'
import SecretsTable from '../components/SecretsTable.jsx'
import StepList from '../components/StepList.jsx'
import StepDetails from '../components/steps/StepDetails.jsx'
import { useRunPolling } from '../hooks/useRunPolling.js'
import { useRunText } from '../hooks/useRunText.js'
import { SECRET_DETECTORS, STEP_LABEL, fmtTime, resultAvailability, runLabel } from '../labels.js'

const TEXT_STEPS = ['extraction', ...SECRET_DETECTORS]

export default function ResultsPage({ runId, onBack }) {
  const { run, error } = useRunPolling(runId)
  const [selectedId, setSelectedId] = useState(null)
  const [detector, setDetector] = useState('')
  const [action, setAction] = useState(null)
  const [actionError, setActionError] = useState('')
  const [confirmDelete, setConfirmDelete] = useState(false)
  const [stepName, setStepName] = useState(null)
  // the extracted text is asked for once, when a step that shows it is opened on a finished run
  const textState = useRunText(runId, run?.state === 'finished' && TEXT_STEPS.includes(stepName))

  // show the first finding's details once the results are in
  useEffect(() => {
    if (run?.secrets?.length && !run.secrets.some((s) => s.id === selectedId)) setSelectedId(run.secrets[0].id)
  }, [run, selectedId])

  const back = <button className="link back" onClick={onBack}>← All analyses</button>

  if (!run) {
    return (
      <main>
        {back}
        <section className="card">
          {error?.status === 404 ? <p className="rejected">There is no run #{runId}.</p>
            : error ? <p className="rejected">{error.message} Trying again…</p>
              : <p className="muted">Loading…</p>}
        </section>
      </main>
    )
  }

  const finished = run.state === 'finished'
  const { checkedSecrets, savedSecrets, checkedCves } = resultAvailability(run.steps)
  const notOk = run.steps.filter((step) => step.status !== 'succeeded')
  const unlocated = run.secrets.filter((finding) => finding.location_status === 'not_established').length
  const index = run.secrets.findIndex((s) => s.id === selectedId)
  const openStep = run.steps.find((step) => step.name === stepName)

  // "Details": the panel is under the CVE list, often off screen. Bring it into view and mark it,
  // so the click has a visible effect; focus moves there too, for keyboard and screen reader users.
  function showFinding(id) {
    setSelectedId(id)
    requestAnimationFrame(() => {
      const panel = document.getElementById('finding-details')
      if (!panel) return
      const still = window.matchMedia('(prefers-reduced-motion: reduce)').matches
      panel.scrollIntoView({ behavior: still ? 'auto' : 'smooth', block: 'nearest' })
      panel.focus({ preventScroll: true })
      if (!still) {
        panel.animate([{ boxShadow: '0 0 0 3px rgb(61 123 224 / 0.6)' }, { boxShadow: '0 0 0 3px rgb(61 123 224 / 0)' }],
          { duration: 1400, easing: 'ease-out' })
      }
    })
  }

  async function downloadRun() {
    setActionError('')
    setAction('export')
    try {
      const blob = await exportRun(runId)
      const url = URL.createObjectURL(blob)
      const link = document.createElement('a')
      link.href = url
      link.download = `run-${String(runId).padStart(4, '0')}.json`
      link.click()
      setTimeout(() => URL.revokeObjectURL(url), 1000)
    } catch (err) {
      setActionError(err.message)
    } finally {
      setAction(null)
    }
  }

  async function removeRun() {
    setActionError('')
    setAction('delete')
    try {
      await deleteRun(runId)
      onBack()
    } catch (err) {
      if (err.status === 404) onBack()
      else setActionError(err.message)
    } finally {
      setAction(null)
    }
  }

  return (
    <main>
      {back}
      <section className="card">
        <div className="run-head">
          <div>
            <h2>{runLabel(run)}</h2>
            <span className="muted small">{run.firmware_name} · started {fmtTime(run.started_at)} UTC</span>
          </div>
          <div className="run-actions">
            <OutcomeBadge run={run} />
            <button className="primary" type="button" onClick={downloadRun} disabled={!finished || action !== null}>
              {action === 'export' ? 'Preparing JSON…' : 'Export JSON'}
            </button>
            <button type="button" className="danger" disabled={!finished || action !== null || confirmDelete}
              onClick={() => { setActionError(''); setConfirmDelete(true) }}>
              Delete run
            </button>
          </div>
        </div>
        {confirmDelete && (
          <section className="warning" aria-label="Confirm deletion">
            <p>Delete {runLabel(run)} and its stored files? Downloaded JSON files are kept.</p>
            <div className="run-actions">
              <button type="button" className="danger" disabled={action !== null} onClick={removeRun}>
                {action === 'delete' ? 'Deleting…' : 'Confirm delete'}
              </button>
              <button type="button" className="secondary" disabled={action !== null} onClick={() => setConfirmDelete(false)}>
                Cancel
              </button>
            </div>
          </section>
        )}
        <SbomCheck check={run.sbom_check} />
        {!finished && <p className="muted small">Export and delete are available when the analysis has finished.</p>}
        <StepList steps={run.steps} selected={stepName} onSelect={setStepName} />
        {openStep && <StepDetails run={run} step={openStep} textState={textState} onClose={() => setStepName(null)} />}
        {finished && run.outcome !== 'completed' && (
          <p className="warning" role="status">
            {notOk.length > 0 && (
              <>These steps did not succeed: <b>{notOk.map((step) => STEP_LABEL[step.name] ?? step.name).join(', ')}</b>. Their results are missing, not zero.</>
            )}
            {unlocated > 0 && (
              <> {unlocated} secret {unlocated === 1 ? 'finding has' : 'findings have'} no established location.</>
            )}
            {notOk.length === 0 && unlocated === 0 && (run.outcome_reason ?? 'Some results are unavailable.')}
          </p>
        )}
        {error && <p className="rejected">{error.message} Trying again…</p>}
        {actionError && <p className="rejected" role="alert">{actionError}</p>}
      </section>

      <section className="card">
        <div className="run-head">
          <h2>Hardcoded secrets {finished && savedSecrets && !detector && <span className="count">{run.secrets.length}</span>}</h2>
          {finished && (
            <label className="run-actions">
              View
              <select value={detector} onChange={(event) => setDetector(event.target.value)}>
                <option value="">Combined</option>
                {SECRET_DETECTORS.map((name) => <option key={name} value={name}>{STEP_LABEL[name]}</option>)}
              </select>
            </label>
          )}
        </div>
        {detector ? (
          <DetectorReports detector={detector} step={run.steps.find((step) => step.name === detector)}
            savedSecrets={savedSecrets} secrets={run.secrets} selectedId={selectedId} onSelect={showFinding} />
        ) : finished && !savedSecrets
          ? <p className="muted">{checkedSecrets ? 'Secret results are unavailable.' : 'Secrets were not checked.'}</p>
          : <SecretsTable secrets={run.secrets} selectedId={selectedId} onSelect={showFinding} finished={finished} />}
      </section>

      <section className="card">
        <h2>Known vulnerabilities (CVE) {finished && checkedCves && <span className="count">{run.cves.length}</span>}</h2>
        {finished && !checkedCves
          ? run.sbom_check?.status === 'mismatch'
            ? <p className="muted"><b>Not checked: SBOM mismatch.</b> This SBOM does not match this firmware, so its CVEs are not listed.</p>
            : <p className="muted">CVE matching was not completed.</p>
          : (
            <>
              {run.sbom_check?.status === 'unverified' && (
                <p className="warning small">Could not verify that this SBOM belongs to the firmware: these CVEs are the SBOM's.</p>
              )}
              <CveTable components={run.components} cves={run.cves} finished={finished} />
            </>
          )}
      </section>

      <div className="two-col">
        <DetailsPanel secret={run.secrets[index]} index={index} detectorView={Boolean(detector)} />
        <RunDetailsPanel run={run} />
      </div>
    </main>
  )
}
