// The UI's only door to the backend (docs/api-contract.md).
// With VITE_USE_MOCK=1 every call answers from src/mocks/, so the UI runs without a backend.
import runFinished from './mocks/run-finished.json'
import runRunning from './mocks/run-running.json'
import runsList from './mocks/runs-list.json'

const USE_MOCK = import.meta.env.VITE_USE_MOCK === '1'

export class ApiError extends Error {
  constructor(status, detail) {
    super(detail)
    this.status = status
  }
}

async function request(path, options) {
  let res
  try {
    res = await fetch(path, options)
  } catch {
    throw new ApiError(0, 'The server could not be reached.')
  }
  const data = await res.json().catch(() => ({}))
  if (!res.ok) {
    throw new ApiError(res.status, typeof data.detail === 'string' ? data.detail : `Request failed (HTTP ${res.status}).`)
  }
  return data
}

const copy = (x) => JSON.parse(JSON.stringify(x))
const mockPolls = {}
const later = (value) => new Promise((resolve) => setTimeout(() => resolve(copy(value)), 150))

/** Short list of stored runs, newest first: no findings. */
export function listRuns() {
  if (USE_MOCK) return later(runsList)
  return request('/api/runs')
}

/** Everything about one run. While it runs: state "in_progress", findings empty. */
export function getRun(id) {
  if (USE_MOCK) {
    mockPolls[id] = (mockPolls[id] ?? 0) + 1
    const run = mockPolls[id] <= 2 ? runRunning : runFinished
    return later({ ...run, id: Number(id) })
  }
  return request(`/api/runs/${id}`)
}

/** Start an analysis: resolves to the new run id (HTTP 202), or throws ApiError 409 / 422. */
export async function startRun(firmware, sbom) {
  if (USE_MOCK) return (await later({ run_id: runFinished.id })).run_id
  const body = new FormData()
  body.append('firmware', firmware)
  body.append('sbom', sbom)
  const data = await request('/api/runs', { method: 'POST', body })
  return data.run_id
}
