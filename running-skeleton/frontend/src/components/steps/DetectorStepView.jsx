import { CUSTOM_RULES, STEP_COMMAND, STEP_LABEL, bytesRange, fmtInt, hitsByDetector } from '../../labels.js'
import MaskedText, { MaskChip, lineAt } from './MaskedText.jsx'

/** Where a hit sits in the extracted text: its line, with the value masked. A hit without a location
 *  of its own points to where another hit of its finding (the same value) was located. */
function HitContext({ hit, lines, findingId, findings, secrets }) {
  if (hit.byte_start == null) {
    const located = secrets.find((s) => s.id === findingId)?.hits.find((h) => h.byte_start != null)
    const at = located ? lineAt(lines, located.byte_start) : -1
    return (
      <span className="muted">
        not located in the text{at !== -1 && <> · the same value (finding #{findings.get(findingId)?.number}) is at line {lines[at].line}</>}
      </span>
    )
  }
  const first = lineAt(lines, hit.byte_start)
  const last = lineAt(lines, hit.byte_end - 1)
  if (first === -1 || last === -1) return <span className="muted">—</span>
  if (first === last) {
    return (
      <>
        <span className="ctx-line">line {lines[first].line}</span>
        <span className="ctx"><MaskedText segments={lines[first].segments} findings={findings} /></span>
      </>
    )
  }
  return (
    <>
      <span className="ctx-line">lines {lines[first].line}–{lines[last].line}</span>
      <span className="ctx"><MaskChip findingId={findingId} findings={findings} />
        <span className="muted"> {last - first + 1} lines masked</span></span>
    </>
  )
}

/** One secret detector: how it ran, its rules or command, and each of its hits in context. */
export default function DetectorStepView({ run, step, textState, findings }) {
  const p = run.provenance ?? {}
  const custom = step.name === 'custom_scanner'
  const reports = hitsByDetector(run.secrets, step.name)
  const extraction = run.steps.find((s) => s.name === 'extraction')
  const assembled = run.steps.find((s) => s.name === 'assembly')?.status === 'succeeded'
  const lines = textState.text?.lines
  const perRule = reports.reduce((acc, r) => ({ ...acc, [r.hit.rule_id]: (acc[r.hit.rule_id] ?? 0) + 1 }), {})
  const foundIn = [...new Set(reports.map((r) => findings.get(r.findingId)?.number).filter(Boolean))]

  return (
    <>
      <dl className="facts">
        <dt>Tool</dt>
        <dd>{custom ? <>our rules, rule set <span className="mono">{p.rule_set_version ?? '—'}</span></>
          : <>{STEP_LABEL[step.name]} <span className="mono">{p.tool_versions?.[step.name] ?? 'not installed'}</span></>}</dd>
        <dt>Runs</dt>
        <dd>{custom ? 'over the extracted text' : <code>{STEP_COMMAND[step.name]}</code>}</dd>
        <dt>Input</dt>
        <dd>the {extraction?.finding_count != null ? fmtInt(extraction.finding_count) : ''} extracted lines</dd>
        <dt>Result</dt>
        <dd>
          {fmtInt(step.finding_count)} {step.finding_count === 1 ? 'hit' : 'hits'}
          {foundIn.length > 0 && <> · in {foundIn.length === 1 ? 'finding' : 'findings'} {foundIn.map((n) => `#${n}`).join(', ')}</>}
        </dd>
        {step.ignored_count > 0 && (
          <>
            <dt>Ignored</dt>
            <dd>
              {fmtInt(step.ignored_count)} {step.ignored_count === 1 ? 'hit' : 'hits'} without a secret: private key
              lines with no key data between them, or placeholders like <code>&lt;your-password&gt;</code>
            </dd>
          </>
        )}
      </dl>

      {custom && (
        <table className="findings compact rules">
          <thead><tr><th>Rule</th><th>Looks for</th><th>Hits</th></tr></thead>
          <tbody>
            {Object.entries(CUSTOM_RULES).map(([id, text]) => (
              <tr key={id}><td className="mono">{id}</td><td>{text}</td><td>{perRule[id] ?? 0}</td></tr>
            ))}
          </tbody>
        </table>
      )}

      {!assembled ? <p className="muted">The hits were not saved: assembly did not succeed.</p>
        : reports.length === 0 ? <p className="muted">No hits: this detector reported nothing in the extracted text.</p>
          : (
            <>
              <h4>Hits</h4>
              {textState.error && <p className="warning small">Context not shown. {textState.error.message}</p>}
              <table className="findings compact hits">
                <thead>
                  <tr><th>Rule</th><th>Finding</th><th>Location</th>{!textState.error && <th>In the extracted text</th>}</tr>
                </thead>
                <tbody>
                  {reports.map(({ id, findingId, hit }) => (
                    <tr key={id}>
                      <td className="mono">{hit.rule_id || hit.native_category || '—'}</td>
                      <td>#{findings.get(findingId)?.number}</td>
                      <td className="mono small nowrap">{bytesRange(hit)}</td>
                      {!textState.error && (
                        <td className="context">
                          {lines ? <HitContext hit={hit} lines={lines} findingId={findingId} findings={findings} secrets={run.secrets} />
                            : <span className="muted">loading…</span>}
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            </>
          )}
    </>
  )
}
