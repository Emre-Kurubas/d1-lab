import { useEffect, useState } from 'react'
import { deleteRun, exportRun } from '../api.js'
import CveTable from '../components/CveTable.jsx'
import DetailsPanel from '../components/DetailsPanel.jsx'
import OutcomeBadge from '../components/OutcomeBadge.jsx'
import RunDetailsPanel from '../components/RunDetailsPanel.jsx'
import SecretsTable from '../components/SecretsTable.jsx'
import StepList from '../components/StepList.jsx'
import { useRunPolling } from '../hooks/useRunPolling.js'
import { STEP_LABEL, fmtTime, runLabel } from '../labels.js'

export default function ResultsPage({ runId, onBack }) {
  const { run, error } = useRunPolling(runId)
  const [selectedId, setSelectedId] = useState(null)
  const [action, setAction] = useState(null)
  const [actionError, setActionError] = useState('')
  const [confirmDelete, setConfirmDelete] = useState(false)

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
  const notOk = run.steps.filter((s) => s.status !== 'succeeded')
  const index = run.secrets.findIndex((s) => s.id === selectedId)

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
        {!finished && <p className="muted small">Export and delete are available when the analysis has finished.</p>}
        <StepList steps={run.steps} />
        {finished && run.outcome !== 'completed' && (
          <p className="warning" role="status">
            {notOk.length > 0
              ? <>These steps did not succeed: <b>{notOk.map((s) => STEP_LABEL[s.name] ?? s.name).join(', ')}</b>. Their results are missing, not zero.</>
              : run.outcome_reason}
          </p>
        )}
        {error && <p className="rejected">{error.message} Trying again…</p>}
        {actionError && <p className="rejected" role="alert">{actionError}</p>}
      </section>

      <section className="card">
        <h2>Hardcoded secrets {finished && <span className="count">{run.secrets.length}</span>}</h2>
        <SecretsTable secrets={run.secrets} selectedId={selectedId} onSelect={setSelectedId} finished={finished} />
      </section>

      <section className="card">
        <h2>Known vulnerabilities (CVE) {finished && <span className="count">{run.cves.length}</span>}</h2>
        <CveTable components={run.components} cves={run.cves} finished={finished} />
      </section>

      <div className="two-col">
        <DetailsPanel secret={run.secrets[index]} index={index} />
        <RunDetailsPanel run={run} />
      </div>
    </main>
  )
}
