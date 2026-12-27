import { useState } from 'react'
import { SEVERITY, byUrgency, fmtEpss } from '../labels.js'

const SHOWN = 4

function nvd(cve) {
  return <a href={`https://nvd.nist.gov/vuln/detail/${cve.cve_id}`} target="_blank" rel="noreferrer">{cve.cve_id}</a>
}

/** The CVEs of one component, the most urgent first (the server's order). */
function CveRows({ cves }) {
  const [all, setAll] = useState(false)
  // a run made before severity was stored: only the CVE ids are known
  const rated = cves.some((c) => c.severity != null)
  const shown = all ? cves : cves.slice(0, SHOWN)
  return (
    <>
      <table className="findings compact cve-rows">
        <thead>
          <tr><th>CVE</th>{rated && <><th>Severity</th><th>Exploitation likelihood</th><th>Fixed in</th></>}</tr>
        </thead>
        <tbody>
          {shown.map((c) => (
            <tr key={c.id}>
              <td className="mono nowrap">{nvd(c)}</td>
              {rated && (
                <>
                  <td><span className={`severity ${c.severity}`}>{SEVERITY[c.severity] ?? '—'}</span></td>
                  <td>{c.known_exploited && <b className="exploited">known exploited · </b>}{fmtEpss(c.epss)}</td>
                  <td>{c.fixed_version ? <span className="mono">{c.fixed_version}</span> : <span className="muted">not in the CVE data</span>}</td>
                </>
              )}
            </tr>
          ))}
        </tbody>
      </table>
      {cves.length > SHOWN && (
        <button type="button" className="link" onClick={() => setAll(!all)}>
          {all ? 'show fewer' : `show all ${cves.length}`}
        </button>
      )}
    </>
  )
}

function severityCounts(cves) {
  return Object.keys(SEVERITY).map((s) => [s, cves.filter((c) => c.severity === s).length]).filter(([, n]) => n > 0)
}

function ComponentCves({ component, cves }) {
  const fixed = cves.filter((c) => c.fixed_version).length
  const rated = cves.some((c) => c.severity != null)
  return (
    <section className="cve-component">
      <div className="cve-head">
        <h3>{component.name} <span className="mono">{component.version}</span></h3>
        <span className="muted small">
          {cves.length} {cves.length === 1 ? 'CVE' : 'CVEs'}
          {rated && <>: {severityCounts(cves).map(([s, n]) => `${n} ${SEVERITY[s].toLowerCase()}`).join(', ')}</>}
        </span>
      </div>
      {rated && (
        <p className="cve-update">
          {component.comes_with
            ? <>Comes with <b>{component.comes_with}</b>: update ESP-IDF, not this component alone.
              <span className="muted"> Espressif maintains its own copy, so check the ESP-IDF release notes for these CVEs.</span></>
            : component.update_to
            ? <>Update to <b className="mono">{component.update_to}</b> or later: fixes {fixed === cves.length ? 'all of them' : `${fixed} of ${cves.length}`}.
              {fixed < cves.length && (
                <span className="muted"> The CVE data names no fixed version for the other{cves.length - fixed > 1 && ` ${cves.length - fixed}`}.</span>
              )}</>
            : <span className="muted">The CVE data names no fixed version. Check the project's releases.</span>}
        </p>
      )}
      <CveRows cves={cves} />
    </section>
  )
}

/** One block per SBOM component with a known CVE: what to update to, then its CVEs, the most urgent
 *  first. Checked components without one are only counted. Components that could not be checked are
 *  listed apart, with their reason. The reachability note is always shown (FR-CVE-005). */
export default function CveTable({ components, cves, finished }) {
  if (!finished && components.length === 0) return <p className="muted">CVE matches appear when the analysis has finished.</p>
  const checked = components.filter((c) => c.check_status !== 'not_evaluated')
  const clean = checked.filter((c) => c.check_status !== 'matched').length
  const skipped = components.filter((c) => c.check_status === 'not_evaluated')
  const matched = checked.filter((c) => c.check_status === 'matched')
    .map((component) => ({ component, cves: cves.filter((c) => c.component_id === component.id) }))
    .sort((a, b) => byUrgency(a.cves[0], b.cves[0]))
  const updates = matched.filter((m) => m.component.update_to)
    .map((m) => ({ ...m, fixed: m.cves.filter((c) => c.fixed_version).length }))
    .sort((a, b) => b.fixed - a.fixed)

  return (
    <>
      {checked.length === 0 && <p className="muted">No SBOM component could be checked.</p>}
      {updates.length > 0 && (
        <p className="cve-summary">
          Updating {updates.length} {updates.length === 1 ? 'component' : 'components'} fixes{' '}
          <b>{updates.reduce((n, u) => n + u.fixed, 0)} of {cves.length}</b> CVEs.
          {updates.length > 1 && (
            <> The biggest step: <b>{updates[0].component.name}</b> <span className="mono">{updates[0].component.version}</span> to{' '}
              <span className="mono">{updates[0].component.update_to}</span>, {updates[0].fixed} CVEs.</>
          )}
        </p>
      )}
      {matched.map((m) => <ComponentCves key={m.component.id} component={m.component} cves={m.cves} />)}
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
        vulnerability can be exploited on this device. Exploitation likelihood (EPSS) is the estimated chance that the CVE
        is exploited anywhere in the next 30 days.</p>
    </>
  )
}
