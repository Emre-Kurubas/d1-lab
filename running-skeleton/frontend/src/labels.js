export const OUTCOME = {
  completed: 'Completed',
  completed_with_partial_results: 'Completed with partial results',
  failed: 'Failed',
  timed_out: 'Timed out',
}

export const STEP_LABEL = {
  extraction: 'Extraction',
  custom_scanner: 'Custom scanner',
  gitleaks: 'Gitleaks',
  trufflehog: 'TruffleHog',
  assembly: 'Assembly',
  cve_matching: 'CVE matching',
}

export const CATEGORY = {
  private_key: 'Private key',
  api_key: 'API key',
  password: 'Password',
  other: 'Other',
}

export const MASK = '••••••••' // always 8 dots: the length of the value is not shown either

export const fmtTime = (iso) => (iso ? iso.replace('T', ' ').replace('Z', '') : '—')
export const fmtInt = (n) => n.toLocaleString('en-US')
export const runLabel = (run) => `${run.name} #${String(run.id).padStart(4, '0')}`

export function resultAvailability(steps) {
  const succeeded = new Set(steps.filter((step) => step.status === 'succeeded').map((step) => step.name))
  const checkedSecrets = ['custom_scanner', 'gitleaks', 'trufflehog'].some((name) => succeeded.has(name))
  return {
    checkedSecrets,
    savedSecrets: checkedSecrets && succeeded.has('assembly'),
    checkedCves: succeeded.has('cve_matching'),
  }
}

export function stepDetail(step) {
  const n = step.finding_count
  switch (step.status) {
    case 'succeeded': {
      const unit = { extraction: 'lines', assembly: 'findings', cve_matching: 'CVEs' }[step.name] ?? 'hits'
      return `${fmtInt(n)} ${n === 1 ? unit.replace(/s$/, '') : unit}`
    }
    case 'failed': return `failed: ${step.error_reason ?? 'no reason given'}`
    case 'not_run': return step.error_reason ? `not run: ${step.error_reason}` : 'not run'
    case 'timed_out': return 'timed out'
    case 'running': return 'running…'
    default: return 'waiting'
  }
}

export function bytesRange(hit) {
  if (hit.byte_start == null) return 'Location not established'
  return `bytes ${fmtInt(hit.byte_start)}–${fmtInt(hit.byte_end)}`
}
