import { useCallback, useEffect, useState } from 'react'

export type View = 'home' | 'overview' | 'scan' | 'findings' | 'connections' | 'history' | 'settings'
/** The app views shown in the nav (the landing homepage is not a nav tab). */
export const VIEWS: Exclude<View, 'home'>[] = ['overview', 'scan', 'findings', 'connections', 'history', 'settings']
const ALL: View[] = ['home', ...VIEWS]

export interface Route { view: View; scan: number | null }

function read(): Route {
  const h = new URLSearchParams(window.location.hash.slice(1))
  const v = h.get('view') as View | null
  const scan = h.get('scan')
  const view: View = v && ALL.includes(v) ? v : scan ? 'scan' : 'home'
  return { view, scan: scan && /^\d+$/.test(scan) ? Number(scan) : null }
}

export function hrefFor(view: View, scan?: number | null) {
  if (view === 'scan' && scan) return `#scan=${scan}`
  return `#view=${view}`
}

export function useRoute() {
  const [route, setRoute] = useState<Route>(read)
  useEffect(() => {
    const on = () => setRoute(read())
    window.addEventListener('hashchange', on)
    return () => window.removeEventListener('hashchange', on)
  }, [])
  const go = useCallback((view: View, scan?: number | null) => { window.location.hash = hrefFor(view, scan) }, [])
  return { route, go }
}

/** Replace the hash without triggering navigation (filters, current scan). */
export function replaceHash(params: Record<string, string | undefined>) {
  const h = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) if (v) h.set(k, v)
  const s = h.toString()
  try { history.replaceState(null, '', s ? `#${s}` : window.location.pathname + window.location.search) } catch { /* ignore */ }
}
