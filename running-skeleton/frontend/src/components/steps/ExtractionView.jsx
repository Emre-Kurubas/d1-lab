import { useMemo, useState } from 'react'
import { fmtInt } from '../../labels.js'
import MaskedText, { MaskChip } from './MaskedText.jsx'

const PAGE = 300

/** Lines as table rows. Consecutive lines that are wholly one masked secret (a PEM block) become one row. */
function toRows(lines) {
  const rows = []
  for (const line of lines) {
    const only = line.segments.length === 1 ? line.segments[0] : null
    const whole = only && only.text === null ? only.finding_id : null
    const last = rows.at(-1)
    if (whole !== null && last && last.whole === whole && last.last + 1 === line.line) {
      last.last = line.line
      last.byte_end = line.byte_end
    } else {
      rows.push({ first: line.line, last: line.line, byte_start: line.byte_start, byte_end: line.byte_end,
        whole, segments: line.segments, masked: line.segments.some((seg) => seg.text === null) })
    }
  }
  return rows
}

/** The text extraction made of the image, as the server sends it: found secrets masked. */
export default function ExtractionView({ run, step, textState, findings }) {
  const [query, setQuery] = useState('')
  const [onlyMasked, setOnlyMasked] = useState(false)
  const [limit, setLimit] = useState(PAGE)
  const { text, error, loading } = textState
  const rows = useMemo(() => (text ? toRows(text.lines) : []), [text])
  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    return rows.filter((row) => (!onlyMasked || row.masked)
      && (!q || row.segments.some((seg) => seg.text?.toLowerCase().includes(q))))
  }, [rows, query, onlyMasked])
  const min = run.provenance?.step_settings?.min_string_length ?? 6
  const maskedLines = text ? text.lines.filter((line) => line.segments.some((seg) => seg.text === null)).length : 0

  return (
    <>
      <dl className="facts">
        <dt>Input</dt><dd>{run.firmware_name}</dd>
        <dt>Method</dt>
        <dd>every run of at least {min} printable ASCII characters is one line, like <code>strings -n {min}</code></dd>
        <dt>Output</dt>
        <dd>{fmtInt(step.finding_count)} lines, each with its byte range in the image (the source map)</dd>
        {text && <><dt>Masked</dt><dd>{fmtInt(maskedLines)} {maskedLines === 1 ? 'line holds' : 'lines hold'} a found secret</dd></>}
      </dl>

      {loading && <p className="muted">Loading the text…</p>}
      {error && <p className="warning">{error.message}</p>}
      {text && (
        <>
          <div className="text-tools">
            <input type="search" placeholder="Filter lines…" aria-label="Filter lines" value={query}
              onChange={(event) => { setQuery(event.target.value); setLimit(PAGE) }} />
            <label className="check">
              <input type="checkbox" checked={onlyMasked}
                onChange={(event) => { setOnlyMasked(event.target.checked); setLimit(PAGE) }} />
              Only lines with a secret
            </label>
            <span className="muted small">{fmtInt(filtered.length)} of {fmtInt(rows.length)} rows</span>
          </div>
          <div className="text-view" role="region" aria-label="Extracted text" tabIndex={0}>
            <table className="text-lines">
              <thead><tr><th>Line</th><th>Bytes</th><th>Text</th></tr></thead>
              <tbody>
                {filtered.slice(0, limit).map((row) => (
                  <tr key={row.first} className={row.masked ? 'has-secret' : ''}>
                    <td className="ln">{row.first === row.last ? row.first : `${row.first}–${row.last}`}</td>
                    <td className="bytes">{fmtInt(row.byte_start)}–{fmtInt(row.byte_end)}</td>
                    <td className="txt">
                      {row.whole !== null
                        ? <><MaskChip findingId={row.whole} findings={findings} />
                          <span className="muted"> {row.last - row.first + 1 === 1 ? 'whole line' : `${row.last - row.first + 1} lines`} masked</span></>
                        : <MaskedText segments={row.segments} findings={findings} />}
                    </td>
                  </tr>
                ))}
                {filtered.length === 0 && <tr><td colSpan={3} className="muted">No line matches.</td></tr>}
              </tbody>
            </table>
          </div>
          {filtered.length > limit && (
            <button type="button" className="link more" onClick={() => setLimit(limit + PAGE)}>
              Show {fmtInt(Math.min(PAGE, filtered.length - limit))} more
            </button>
          )}
          <p className="note">
            The server masks the value of every secret a detector found; the UI never receives it.
            Text that no detector reported is shown as it was extracted.
          </p>
        </>
      )}
    </>
  )
}
