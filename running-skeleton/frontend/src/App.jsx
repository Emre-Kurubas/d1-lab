import { useEffect, useState } from 'react'
import ResultsPage from './pages/ResultsPage.jsx'
import StartPage from './pages/StartPage.jsx'

// Two screens and no router: the open run lives in the address (#/runs/7), so a reload (F5)
// or the browser's back button keeps the user where they were.
function runIdFromHash() {
  const m = window.location.hash.match(/^#\/runs\/(\d+)$/)
  return m ? Number(m[1]) : null
}

export default function App() {
  const [runId, setRunId] = useState(runIdFromHash)

  useEffect(() => {
    const onHash = () => setRunId(runIdFromHash())
    window.addEventListener('hashchange', onHash)
    return () => window.removeEventListener('hashchange', onHash)
  }, [])

  const open = (id) => { window.location.hash = `#/runs/${id}` }
  const back = () => { window.location.hash = '' }

  return (
    <div className="page">
      <header className="bar">
        <span className="brand">IoT Firmware Security Analysis</span>
        <span className="muted">
          localhost, no login{import.meta.env.VITE_USE_MOCK === '1' && <b className="mock"> · MOCK DATA</b>}
        </span>
      </header>
      {runId === null ? <StartPage onOpen={open} /> : <ResultsPage key={runId} runId={runId} onBack={back} />}
    </div>
  )
}
