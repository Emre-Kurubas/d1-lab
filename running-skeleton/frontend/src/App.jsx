import { useEffect, useState } from 'react'

const OUTCOME = {
  completed: 'Completed',
  completed_with_partial_results: 'Completed with partial results',
  failed: 'Failed',
  timed_out: 'Timed out',
}
const STEP_LABEL = { extraction: 'Extraction', gitleaks: 'Gitleaks', custom_scanner: 'Custom scanner' }

function stepDetail(step) {
  if (step.status !== 'succeeded') return step.error_reason ? `${step.status}: ${step.error_reason}` : step.status
  const n = step.finding_count
  return step.name === 'extraction' ? `succeeded · ${n} lines` : `succeeded · ${n} found`
}

export default function App() {
  const [runs, setRuns] = useState([])
  const [firmware, setFirmware] = useState(null)
  const [sbom, setSbom] = useState(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  async function loadRuns() {
    const res = await fetch('/api/runs')
    if (res.ok) setRuns(await res.json())
    else setError(`Could not load the stored runs (HTTP ${res.status}).`)
  }

  useEffect(() => { loadRuns() }, [])

  async function startAnalysis(event) {
    event.preventDefault()
    setError('')
    setBusy(true)
    const body = new FormData()
    body.append('firmware', firmware)
    body.append('sbom', sbom)
    try {
      const res = await fetch('/api/runs', { method: 'POST', body })
      if (!res.ok) {
        const data = await res.json().catch(() => ({}))
        setError(typeof data.detail === 'string' ? data.detail : `Request failed (HTTP ${res.status}).`)
      }
      await loadRuns()
    } catch {
      setError('The server could not be reached.')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="page">
      <header className="bar">
        <span className="brand">IoT Firmware Security Analysis</span>
        <span className="muted">localhost, no login · running skeleton</span>
      </header>

      <main>
        <form className="card" onSubmit={startAnalysis}>
          <h2>New analysis</h2>
          <div className="fields">
            <label>
              Firmware image
              <input type="file" accept=".bin" onChange={(e) => setFirmware(e.target.files[0] ?? null)} />
            </label>
            <label>
              Build SBOM, CycloneDX JSON
              <input type="file" accept=".json" onChange={(e) => setSbom(e.target.files[0] ?? null)} />
            </label>
          </div>
          <button className="primary" disabled={!firmware || !sbom || busy}>
            {busy ? 'Running…' : 'Start analysis'}
          </button>
          {error && <p className="rejected">{error}</p>}
        </form>

        <section className="card">
          <h2>Previous analyses</h2>
          {runs.length === 0 ? (
            <p className="muted">No analyses yet.</p>
          ) : (
            <table>
              <thead>
                <tr><th>Run</th><th>Started (UTC)</th><th>Outcome</th><th>Steps</th></tr>
              </thead>
              <tbody>
                {runs.map((run) => (
                  <tr key={run.id}>
                    <td>{run.name} #{String(run.id).padStart(4, '0')}</td>
                    <td>{run.started_at.replace('T', ' ').replace('Z', '')}</td>
                    <td className={`outcome ${run.outcome ?? 'running'}`}>
                      {run.outcome ? OUTCOME[run.outcome] : 'Running'}
                    </td>
                    <td>
                      <div className="chips">
                        {run.steps.map((s) => (
                          <span key={s.name} className={`chip ${s.status}`} title={s.tool_version ?? ''}>
                            <b>{STEP_LABEL[s.name] ?? s.name}</b>
                            <span>{stepDetail(s)}</span>
                          </span>
                        ))}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </section>
      </main>
    </div>
  )
}
