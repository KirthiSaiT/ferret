import { useCallback, useEffect, useRef, useState } from 'react'

export interface AsyncState<T> { data: T | null; error: string | null; loading: boolean; reload: () => void }

/**
 * Run an async loader on mount and whenever `reload` is called or `deps` change. Stale results are dropped.
 * With `refreshMs` the loader runs again on that interval while the tab is visible, keeping the old data on
 * screen (no loading flash) until the new data arrives.
 */
export function useAsync<T>(loader: () => Promise<T>, deps: unknown[] = [], refreshMs?: number): AsyncState<T> {
  const [data, setData] = useState<T | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)
  const [tick, setTick] = useState(0)
  const run = useRef(0)
  const hasData = useRef(false)
  useEffect(() => {
    const my = ++run.current
    if (!hasData.current) setLoading(true)
    loader().then(
      (d) => { if (my === run.current) { hasData.current = true; setData(d); setError(null); setLoading(false) } },
      (e: unknown) => { if (my === run.current) { setError(e instanceof Error ? e.message : String(e)); setLoading(false) } },
    )
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tick, ...deps])
  const reload = useCallback(() => setTick((t) => t + 1), [])
  useEffect(() => {
    if (!refreshMs) return
    const id = window.setInterval(() => { if (document.visibilityState === 'visible') setTick((t) => t + 1) }, refreshMs)
    return () => window.clearInterval(id)
  }, [refreshMs])
  return { data, error, loading, reload }
}
