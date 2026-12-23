import { useEffect, useState } from 'react'
import { listRuns, startRun } from '../api.js'
import OutcomeBadge from '../components/OutcomeBadge.jsx'
import { fmtTime, resultAvailability, runLabel } from '../labels.js'

export default function StartPage({ onOpen }) {
  const [runs, setRuns] = useState(null)
  const [firmware, setFirmware] = useState(null)
  const [sbom, setSbom] = useState(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    let timer
    let stopped = false
    async function load() {
      try {
        const list = await listRuns()
        if (stopped) return
        setRuns(list)
        // keep the list fresh while an analysis is still running
        if (list.some((r) => r.state !== 'finished')) timer = setTimeout(load, 2000)
      } catch (err) {
        if (!stopped) setError(`Could not load the stored runs: ${err.message}`)
      }
    }
    load()
    return () => { stopped = true; clearTimeout(timer) }
  }, [])

  async function submit(event) {
    event.preventDefault()
    setError('')
    setBusy(true)
    try {
      onOpen(await startRun(firmware, sbom))   // 202: go straight to the results screen
    } catch (err) {
      // 409: another analysis is running. 422: a file was rejected. Neither created a run.
      setError(err.message)
      setBusy(false)
    }
  }

  return (
    <main>
      <form className="card" onSubmit={submit}>
        <h2>New analysis</h2>
        <div className="fields">
          <label>
            Firmware image (ESP32 .bin)
            <input type="file" accept=".bin" onChange={(e) => setFirmware(e.target.files[0] ?? null)} />
          </label>
          <label>
            Build SBOM (CycloneDX JSON)
            <input type="file" accept=".json" onChange={(e) => setSbom(e.target.files[0] ?? null)} />
          </label>
        </div>
        <button className="primary" disabled={!firmware || !sbom || busy}>
          {busy ? 'Starting…' : 'Start analysis'}
        </button>
        {error && <p className="rejected" role="alert">{error}</p>}
      </form>

      <section className="card">
        <h2>Previous analyses</h2>
        {runs === null ? (
          <p className="muted">Loading…</p>
        ) : runs.length === 0 ? (
          <p className="muted">No analyses yet.</p>
        ) : (
          <table className="findings">
            <thead>
              <tr><th>Run</th><th>Started (UTC)</th><th>Outcome</th><th>Secrets</th><th>CVEs</th><th /></tr>
            </thead>
            <tbody>
              {runs.map((run) => {
                const { checkedSecrets, savedSecrets, checkedCves } = resultAvailability(run.steps)
                const finished = run.state === 'finished'
                const secretCount = savedSecrets ? run.secret_count : checkedSecrets ? 'Unavailable' : 'Not checked'
                return (
                  <tr key={run.id}>
                    <td><b>{runLabel(run)}</b><div className="muted small">{run.firmware_name}</div></td>
                    <td>{fmtTime(run.started_at)}</td>
                    <td><OutcomeBadge run={run} /></td>
                    <td>{finished ? secretCount : '…'}</td>
                    <td>{finished ? (checkedCves ? run.cve_count : run.sbom_check?.status === 'mismatch' ? 'Not checked (SBOM mismatch)' : 'Not checked') : '…'}</td>
                    <td><button className="link" onClick={() => onOpen(run.id)}>Open</button></td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        )}
      </section>
    </main>
  )
}
