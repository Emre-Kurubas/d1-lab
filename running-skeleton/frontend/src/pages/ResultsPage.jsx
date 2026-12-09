import { useEffect, useState } from 'react'
import { exportRun } from '../api.js'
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
  const [exporting, setExporting] = useState(false)
  const [exportError, setExportError] = useState('')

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
    setExportError('')
    setExporting(true)
    try {
      const blob = await exportRun(runId)
      const url = URL.createObjectURL(blob)
      const link = document.createElement('a')
      link.href = url
      link.download = `run-${String(runId).padStart(4, '0')}.json`
      link.click()
      setTimeout(() => URL.revokeObjectURL(url), 1000)
    } catch (err) {
      setExportError(err.message)
    } finally {
      setExporting(false)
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
            <button className="primary" type="button" onClick={downloadRun} disabled={!finished || exporting}>
              {exporting ? 'Preparing JSON…' : 'Export JSON'}
            </button>
          </div>
        </div>
        {!finished && <p className="muted small">Export is available when the analysis has finished.</p>}
        <StepList steps={run.steps} />
        {finished && run.outcome !== 'completed' && (
          <p className="warning" role="status">
            {notOk.length > 0
              ? <>These steps did not succeed: <b>{notOk.map((s) => STEP_LABEL[s.name] ?? s.name).join(', ')}</b>. Their results are missing, not zero.</>
              : run.outcome_reason}
          </p>
        )}
        {error && <p className="rejected">{error.message} Trying again…</p>}
        {exportError && <p className="rejected" role="alert">{exportError}</p>}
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
