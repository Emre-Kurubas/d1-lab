export const OUTCOME = {
  completed: 'Completed',
  completed_with_partial_results: 'Completed with partial results',
  failed: 'Failed',
  timed_out: 'Timed out',
}

/** The firmware-SBOM check (backend/app/sbom_check.py): badge and one sentence. */
export const SBOM_CHECK = {
  verified: {
    badge: 'SBOM matches firmware',
    text: 'The SBOM names this firmware\'s SHA-256. This links the two files; it does not show that the SBOM\'s component list is complete or correct.',
  },
  mismatch: {
    badge: 'SBOM mismatch',
    text: 'This SBOM does not match this firmware, so its CVEs are not attributed to it.',
  },
  unverified: {
    badge: 'SBOM not verified',
    text: 'Could not verify that this SBOM belongs to the firmware.',
  },
}

export const STEP_LABEL = {
  extraction: 'Extraction',
  custom_scanner: 'Custom scanner',
  gitleaks: 'Gitleaks',
  trufflehog: 'TruffleHog',
  assembly: 'Assembly',
  cve_matching: 'CVE matching',
}

/** What each step does, in one or two sentences: shown in the step's (i) tooltip. */
export const STEP_INFO = {
  extraction: 'Pulls the readable text out of the firmware image and records where each line sits in the file.',
  custom_scanner: 'Our own rules: PEM private keys, and passwords in JSON configs, in password=… and password: … lines and in URLs. A hit is one report.',
  gitleaks: 'The open-source secret scanner Gitleaks, run on the extracted text. A hit is one report.',
  trufflehog: 'The open-source secret scanner TruffleHog, run on the extracted text. It never tries a key against a real service.',
  assembly: 'Merges the scanners\' hits: one secret found by several scanners becomes one finding.',
  cve_matching: 'Checks the library versions listed in the SBOM against an offline CVE database (Grype).',
}

/** How a step runs, for its detail panel (backend/app/detectors/*.py, cve.py). */
export const STEP_COMMAND = {
  gitleaks: 'gitleaks dir text.txt --report-format json',
  trufflehog: 'trufflehog filesystem text.txt --json --no-verification --no-update',
  cve_matching: 'grype sbom:sbom.json -o json (offline)',
}

/** The custom scanner's rules (rule set 0.3, backend/app/detectors/custom.py). */
export const CUSTOM_RULES = {
  'CS-PEM-01': 'PEM private key block with key data, BEGIN to END line',
  'CS-PWD-01': 'password in a JSON config, e.g. "wifi_pass": "…"',
  'CS-PWD-02': 'password=… or mqtt_pwd=… in key=value text',
  'CS-PWD-03': 'password: … at the end of a line',
  'CS-URL-01': 'password in a URL, e.g. mqtt://user:…@host',
}

export const CATEGORY = {
  private_key: 'Private key',
  api_key: 'API key',
  password: 'Password',
  other: 'Other',
}

/** Severity of a CVE, most severe first. */
export const SEVERITY = {
  critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', negligible: 'Negligible', unknown: 'Unknown',
}
const SEVERITY_RANK = Object.keys(SEVERITY)

/** The most urgent CVE first: exploited in the wild, then severity, then EPSS (as backend/app/cve.py). */
export function byUrgency(a, b) {
  const rank = (c) => (c?.severity ? SEVERITY_RANK.indexOf(c.severity) : SEVERITY_RANK.length)
  return Number(b?.known_exploited ?? 0) - Number(a?.known_exploited ?? 0)
    || rank(a) - rank(b) || (b?.epss ?? 0) - (a?.epss ?? 0)
}

/** EPSS is a probability: 0.35027 -> "35%", 0.0024 -> "0.2%". */
export function fmtEpss(epss) {
  if (epss == null) return 'no data'
  const percent = epss * 100
  return percent < 0.1 ? 'under 0.1%' : `${percent.toFixed(percent < 10 ? 1 : 0)}%`
}

export const MASK = '••••••••' // always 8 dots: the length of the value is not shown either

export const fmtTime = (iso) => (iso ? iso.replace('T', ' ').replace('Z', '') : '—')
export const fmtInt = (n) => n.toLocaleString('en-US')
export const runLabel = (run) => `${run.name} #${String(run.id).padStart(4, '0')}`

export const SECRET_DETECTORS = ['custom_scanner', 'gitleaks', 'trufflehog']

export function hitsByDetector(secrets, detector) {
  return secrets.flatMap((secret) => secret.hits.flatMap((hit, index) => (
    hit.detector === detector
      ? [{ id: `${secret.id}-${index}`, findingId: secret.id, valueStatus: secret.value_status, hit }]
      : []
  ))).sort((a, b) => (a.hit.byte_start ?? Number.MAX_SAFE_INTEGER) - (b.hit.byte_start ?? Number.MAX_SAFE_INTEGER))
}

export function resultAvailability(steps) {
  const succeeded = new Set(steps.filter((step) => step.status === 'succeeded').map((step) => step.name))
  const checkedSecrets = SECRET_DETECTORS.some((name) => succeeded.has(name))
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
