import { useEffect, useRef, useState } from 'react'
import { getRunText } from '../api.js'

/** The run's extracted text (secrets masked), asked for once, the first time `wanted` is true.
 *  `error` holds the server's reason when the text is not sent. The Results page is keyed by
 *  run id, so one hook instance serves one run. */
export function useRunText(runId, wanted) {
  const asked = useRef(false)
  const [state, setState] = useState({ text: null, error: null, loading: false })

  useEffect(() => {
    if (!wanted || asked.current) return
    asked.current = true
    setState({ text: null, error: null, loading: true })
    getRunText(runId).then(
      (text) => setState({ text, error: null, loading: false }),
      (error) => setState({ text: null, error, loading: false }),
    )
  }, [runId, wanted])

  return state
}
