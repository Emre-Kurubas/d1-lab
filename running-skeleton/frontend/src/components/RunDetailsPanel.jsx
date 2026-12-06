import { fmtTime } from '../labels.js'

/** What this run was checked with, so a result can be repeated (SDD Fig. 3-3, right). */
export default function RunDetailsPanel({ run }) {
  const p = run.provenance ?? {}
  const tools = p.tool_versions ?? {}
  const settings = p.step_settings ?? {}
  return (
    <section className="card">
      <h2>Run details</h2>
      <dl className="facts">
        <dt>Firmware</dt><dd>{run.firmware_name}</dd>
        <dt>Firmware SHA-256</dt><dd className="mono small hash">{run.firmware_sha256}</dd>
        <dt>SBOM SHA-256</dt><dd className="mono small hash">{run.sbom_sha256}</dd>
        <dt>Started / finished</dt><dd>{fmtTime(run.started_at)} / {fmtTime(run.finished_at)} UTC</dd>
        <dt>Tools</dt>
        <dd>
          {['gitleaks', 'trufflehog', 'grype'].map((t) => (
            <span key={t} className="tool">{t} <span className="mono">{tools[t] ?? 'not installed'}</span></span>
          ))}
        </dd>
        <dt>Custom rule set</dt><dd className="mono">{p.rule_set_version ?? '—'}</dd>
        <dt>CVE data</dt><dd className="small">{p.cve_snapshot ?? '—'}</dd>
        <dt>Settings</dt>
        <dd className="small">min. string length {settings.min_string_length ?? '—'} · time limit {settings.run_time_limit_s ?? '—'} s</dd>
      </dl>
    </section>
  )
}
