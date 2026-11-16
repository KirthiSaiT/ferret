import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react'
import type { Severity } from './api'

export interface Pin { kind: string; target: string }
export interface Prefs {
  density: 'comfortable' | 'compact'
  kind: string
  minSev: Severity
  remember: boolean
  reopen: boolean
  autoSave: boolean
  pageSize: number
  pins: Pin[]
  last: { kind: string; target: string; scan: number }
}

const KEY = 'secretsentry.prefs.v2'
const OLD_KEY = 'secretsentry.prefs.v1'
export const DEFAULTS: Prefs = {
  density: 'comfortable', kind: 'registry', minSev: 'low', remember: true, reopen: true, autoSave: true, pageSize: 10, pins: [],
  last: { kind: '', target: '', scan: 0 },
}

function load(): Prefs {
  try {
    const raw = localStorage.getItem(KEY) ?? localStorage.getItem(OLD_KEY) ?? '{}'
    const r = JSON.parse(raw) as Partial<Prefs>
    const pins = (Array.isArray(r.pins) ? r.pins : []).filter((x) => x && typeof x.target === 'string' && typeof x.kind === 'string').slice(0, 12)
    return { ...DEFAULTS, ...r, pins, last: { ...DEFAULTS.last, ...(r.last ?? {}) } }
  } catch {
    return { ...DEFAULTS }
  }
}

interface Ctx { prefs: Prefs; set: (patch: Partial<Prefs>) => void; reset: () => void }
const PrefsContext = createContext<Ctx | null>(null)

export function PrefsProvider({ children }: { children: ReactNode }) {
  const [prefs, setPrefs] = useState<Prefs>(load)
  useEffect(() => {
    try { localStorage.setItem(KEY, JSON.stringify(prefs)) } catch { /* storage unavailable */ }
  }, [prefs])
  const set = useCallback((patch: Partial<Prefs>) => setPrefs((p) => ({ ...p, ...patch })), [])
  const reset = useCallback(() => setPrefs((p) => ({ ...DEFAULTS, pins: p.pins })), [])
  const value = useMemo(() => ({ prefs, set, reset }), [prefs, set, reset])
  return <PrefsContext.Provider value={value}>{children}</PrefsContext.Provider>
}

export function usePrefs() {
  const c = useContext(PrefsContext)
  if (!c) throw new Error('usePrefs outside provider')
  return c
}
