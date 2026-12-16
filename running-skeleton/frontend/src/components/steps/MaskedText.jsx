import { CATEGORY, MASK } from '../../labels.js'

/** finding id -> { number, category }: numbered as in the Hardcoded secrets table. */
export function findingIndex(secrets) {
  return new Map(secrets.map((s, i) => [s.id, { number: i + 1, category: s.category }]))
}

/** A masked secret value: always the same 8 dots, so its length is not shown, and the finding it belongs to. */
export function MaskChip({ findingId, findings }) {
  const f = findings.get(findingId)
  const name = f ? `${CATEGORY[f.category] ?? f.category}, finding ${f.number}` : 'secret value'
  return (
    <span className={`masked ${f?.category ?? ''}`} title={`Masked: ${name}`}>
      {MASK}<small>{f ? `#${f.number}` : ''}</small>
    </span>
  )
}

/** One extracted line: plain parts as text, masked parts as a MaskChip. */
export default function MaskedText({ segments, findings }) {
  return segments.map((seg, i) => (seg.text === null
    ? <MaskChip key={i} findingId={seg.finding_id} findings={findings} />
    : <span key={i}>{seg.text}</span>))
}

/** Index of the line holding byte `at`, or -1. Lines are sorted by byte_start and do not overlap. */
export function lineAt(lines, at) {
  let lo = 0
  let hi = lines.length - 1
  let found = -1
  while (lo <= hi) {
    const mid = (lo + hi) >> 1
    if (lines[mid].byte_start <= at) { found = mid; lo = mid + 1 } else hi = mid - 1
  }
  return found >= 0 && at < lines[found].byte_end ? found : -1
}
