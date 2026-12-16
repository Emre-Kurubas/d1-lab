import { useState } from 'react'

const SHOWN = 6

function CveList({ cves }) {
  const [all, setAll] = useState(false)
  const shown = all ? cves : cves.slice(0, SHOWN)
  return (
    <div className="chips">
      {shown.map((c) => (
        <a key={c.id} className="chip cve" href={`https://nvd.nist.gov/vuln/detail/${c.cve_id}`} target="_blank" rel="noreferrer">
          {c.cve_id}
        </a>
      ))}
      {cves.length > SHOWN && (
        <button className="link" onClick={() => setAll(!all)}>{all ? 'show fewer' : `+${cves.length - SHOWN} more`}</button>
      )}
    </div>
  )
}

/** One row per SBOM component with a known CVE; checked components without one are only counted.
 *  Components that could not be checked are listed apart, with their reason. The reachability note
 *  is always shown (FR-CVE-005). */
export default function CveTable({ components, cves, finished }) {
  if (!finished && components.length === 0) return <p className="muted">CVE matches appear when the analysis has finished.</p>
  const checked = components.filter((c) => c.check_status !== 'not_evaluated')
  const matched = checked.filter((c) => c.check_status === 'matched')
  const clean = checked.length - matched.length
  const skipped = components.filter((c) => c.check_status === 'not_evaluated')
  const byComponent = (id) => cves.filter((c) => c.component_id === id)

  return (
    <>
      {checked.length === 0 && <p className="muted">No SBOM component could be checked.</p>}
      {matched.length > 0 && (
        <table className="findings">
          <thead>
            <tr><th>Component</th><th>Version</th><th>Known CVEs</th></tr>
          </thead>
          <tbody>
            {matched.map((c) => {
              const list = byComponent(c.id)
              return (
                <tr key={c.id}>
                  <td><b>{c.name}</b></td>
                  <td className="mono">{c.version}</td>
                  <td><div className="cve-cell"><span className="count">{list.length}</span><CveList cves={list} /></div></td>
                </tr>
              )
            })}
          </tbody>
        </table>
      )}
      {clean > 0 && (
        <p className="muted small clean-count">
          {matched.length > 0
            ? `${clean} other checked ${clean === 1 ? 'component has' : 'components have'} no known CVE.`
            : clean === 1 ? 'The checked component has no known CVE.' : `All ${clean} checked components have no known CVE.`}
        </p>
      )}

      {skipped.length > 0 && (
        <div className="skipped">
          <b>Not evaluated</b>
          <ul>
            {skipped.map((c) => <li key={c.id}><span className="mono">{c.name ?? '(no name)'}</span>: {c.reason}</li>)}
          </ul>
        </div>
      )}
      <p className="note">A match means the component version has a known vulnerability. It does not mean the
        vulnerability can be exploited on this device.</p>
    </>
  )
}
