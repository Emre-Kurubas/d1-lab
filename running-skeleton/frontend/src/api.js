// The UI's only door to the backend (docs/api-contract.md).
// With VITE_USE_MOCK=1 every call answers from src/mocks/, so the UI runs without a backend.
import runFinished from './mocks/run-finished.json'
import exportMetadata from './mocks/run-export.json'
import runRunning from './mocks/run-running.json'
import runText from './mocks/run-text.json'
import runsList from './mocks/runs-list.json'

const USE_MOCK = import.meta.env.VITE_USE_MOCK === '1'

export class ApiError extends Error {
  constructor(status, detail) {
    super(detail)
    this.status = status
  }
}

async function requestResponse(path, options) {
  let res
  try {
    res = await fetch(path, options)
  } catch {
    throw new ApiError(0, 'The server could not be reached.')
  }
  if (!res.ok) {
    const data = await res.json().catch(() => ({}))
    throw new ApiError(res.status, typeof data.detail === 'string' ? data.detail : `Request failed (HTTP ${res.status}).`)
  }
  return res
}

async function request(path, options) {
  const res = await requestResponse(path, options)
  return res.json().catch(() => ({}))
}

const copy = (x) => JSON.parse(JSON.stringify(x))
const mockPolls = {}
const deletedMockRuns = new Set()
const later = (value) => new Promise((resolve) => setTimeout(() => resolve(copy(value)), 150))

function finishedMock(id) {
  const { secret_count, cve_count, ...summary } = runsList.find((item) => item.id === id) ?? {}
  return {
    ...runFinished, ...summary, id,
    secrets: secret_count === 0 ? [] : runFinished.secrets,
    components: cve_count === 0 ? [] : runFinished.components,
    cves: cve_count === 0 ? [] : runFinished.cves,
  }
}

/** Short list of stored runs, newest first: no findings. */
export function listRuns() {
  if (USE_MOCK) return later(runsList.filter((run) => !deletedMockRuns.has(run.id)))
  return request('/api/runs')
}

/** Everything about one run. While it runs: state "in_progress", findings empty. */
export function getRun(id) {
  if (USE_MOCK) {
    if (deletedMockRuns.has(id)) return Promise.reject(new ApiError(404, 'No such run.'))
    if (id !== runFinished.id && runsList.some((item) => item.id === id)) return later(finishedMock(id))
    mockPolls[id] = (mockPolls[id] ?? 0) + 1
    const run = mockPolls[id] <= 2 ? runRunning : runFinished
    return later({ ...run, id: Number(id) })
  }
  return request(`/api/runs/${id}`)
}

/** The extracted text of a finished run, every found secret masked; ApiError 409 says why it is not sent. */
export function getRunText(id) {
  if (USE_MOCK) {
    if (deletedMockRuns.has(id)) return Promise.reject(new ApiError(404, 'No such run.'))
    if (id === runFinished.id && (mockPolls[id] ?? 0) <= 2) {
      return Promise.reject(new ApiError(409, 'The analysis is still running.'))
    }
    const steps = runsList.find((item) => item.id === id)?.steps ?? runFinished.steps
    if (steps.find((step) => step.name === 'extraction')?.status !== 'succeeded') {
      return Promise.reject(new ApiError(409, 'There is no extracted text: extraction did not succeed.'))
    }
    if (id !== runFinished.id) return later({ run_id: id, line_count: 1, lines: runText.lines.slice(0, 1) })
    return later(runText)
  }
  return request(`/api/runs/${id}/text`)
}

/** A JSON download for a finished run. */
export async function exportRun(id) {
  if (USE_MOCK) {
    if (deletedMockRuns.has(id)) throw new ApiError(404, 'No such run.')
    if (id === runFinished.id && (mockPolls[id] ?? 0) <= 2) throw new ApiError(409, 'The analysis is still running.')
    const data = await later({ ...exportMetadata, run: finishedMock(id) })
    return new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' })
  }
  const res = await requestResponse(`/api/runs/${id}/export`)
  return res.blob()
}

export async function deleteRun(id) {
  if (USE_MOCK) {
    if (deletedMockRuns.has(id)) throw new ApiError(404, 'No such run.')
    if (id === runFinished.id && (mockPolls[id] ?? 0) <= 2) throw new ApiError(409, 'The analysis is still running.')
    deletedMockRuns.add(id)
    return
  }
  await requestResponse(`/api/runs/${id}`, { method: 'DELETE' })
}

/** Start an analysis: resolves to the new run id (HTTP 202), or throws ApiError 409 / 422. */
export async function startRun(firmware, sbom) {
  if (USE_MOCK) {
    deletedMockRuns.delete(runFinished.id)
    delete mockPolls[runFinished.id]
    return (await later({ run_id: runFinished.id })).run_id
  }
  const body = new FormData()
  body.append('firmware', firmware)
  body.append('sbom', sbom)
  const data = await request('/api/runs', { method: 'POST', body })
  return data.run_id
}
