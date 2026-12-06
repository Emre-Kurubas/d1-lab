import { useEffect, useState } from 'react'
import { getRun } from '../api.js'

const INTERVAL_MS = 2000

/** Ask for the run every 2 s until it is finished. A setTimeout chain, not setInterval:
 *  a slow answer never makes requests pile up. Stops when the screen is left. */
export function useRunPolling(id) {
  const [run, setRun] = useState(null)
  const [error, setError] = useState(null)

  useEffect(() => {
    let timer
    let stopped = false
    setRun(null)
    setError(null)

    async function tick() {
      try {
        const next = await getRun(id)
        if (stopped) return
        setRun(next)
        setError(null)
        if (next.state !== 'finished') timer = setTimeout(tick, INTERVAL_MS)
      } catch (err) {
        if (stopped) return
        setError(err)
        if (err.status !== 404) timer = setTimeout(tick, INTERVAL_MS)   // a hiccup: keep asking
      }
    }

    tick()
    return () => {
      stopped = true
      clearTimeout(timer)
    }
  }, [id])

  return { run, error }
}
