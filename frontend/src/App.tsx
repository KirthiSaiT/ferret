import { useCallback, useEffect, useState } from 'react'
import { toast } from 'sonner'
import { LogOutIcon, SearchIcon, ShieldCheckIcon } from 'lucide-react'
import { Toaster } from '@/components/ui/sonner'
import { CommandMenu, NAV } from '@/components/command-menu'
import { AuthPage } from '@/pages/auth'
import { Landing } from '@/pages/landing'
import { Overview } from '@/pages/overview'
import { ScanPage } from '@/pages/scan'
import { FindingsPage } from '@/pages/findings'
import { ConnectionsPage } from '@/pages/connections'
import { HistoryPage } from '@/pages/history'
import { SettingsPage } from '@/pages/settings'
import { api, type User } from '@/lib/api'
import { hrefFor, useRoute, VIEWS, type View } from '@/lib/route'
import { useAsync } from '@/lib/useAsync'
import type { Pin } from '@/lib/prefs'
import { cn } from '@/lib/utils'

const TITLES: Record<Exclude<View, 'home'>, { title: string; desc: string }> = {
  overview: { title: 'Overview', desc: 'What’s exposed, how risky it is, and what ran lately.' },
  scan: { title: 'New scan', desc: 'Point SecretSentry at an image, repo or export to find leaked credentials.' },
  findings: { title: 'Findings', desc: 'Every leaked credential that is still open, riskiest first.' },
  connections: { title: 'Connections', desc: 'Connect your own Slack, container registry or GitHub account to scan it.' },
  history: { title: 'Scan history', desc: 'Everything you’ve scanned. Open a scan to see what it found.' },
  settings: { title: 'Preferences', desc: 'Choose what SecretSentry remembers for you. Saved in this browser only.' },
}

export default function App() {
  const { route, go } = useRoute()
  const [version, setVersion] = useState(0)
  const [statsTick, setStatsTick] = useState(0)
  const [palette, setPalette] = useState(false)
  const [user, setUser] = useState<User | null | undefined>(undefined)
  useEffect(() => { api.me().then(setUser, () => setUser(null)) }, [])
  const stats = useAsync(api.stats, [version, statsTick], 15000)
  const open = Object.values(stats.data?.open_by_severity ?? {}).reduce((a, b) => a + b, 0)

  const bump = useCallback(() => setVersion((v) => v + 1), [])
  const refreshStats = useCallback(() => setStatsTick((v) => v + 1), [])

  async function runPin(p: Pin) {
    try {
      const { scan_id } = await api.startScan(p.target, p.kind)
      toast.info('Scan started', { description: p.target })
      go('scan', scan_id)
    } catch (e) {
      toast.error('Could not start the scan', { description: e instanceof Error ? e.message : String(e) })
    }
  }

  if (route.view === 'home') return <Landing />
  if (user === undefined) return (                                                      // checking the session
    <div className="desk grid min-h-dvh place-items-center" aria-busy="true">
      <span className="text-muted-foreground fig text-sm">Loading…</span>
    </div>
  )
  if (!user) return <AuthPage onAuthed={setUser} />

  async function doLogout() { try { await api.logout() } finally { setUser(null); go('home') } }

  const { title, desc } = TITLES[route.view]
  const cell = (on: boolean) => cn('flex min-h-11 shrink-0 items-center gap-2 px-4 text-base font-medium transition-colors focus-visible:outline-3 focus-visible:-outline-offset-3', on ? 'bg-primary text-primary-foreground' : 'hover:bg-muted')

  return (
    <div className="min-h-dvh">
      <a href="#main" className="btn-ink sr-only z-50 px-3 py-2 focus:not-sr-only focus:absolute focus:top-2 focus:left-2">Skip to content</a>
      <header className="border-border sticky top-0 z-30 border-b" style={{ background: 'var(--cotton)' }}>
        <div className="mx-auto flex max-w-[1760px] flex-wrap items-center gap-x-5 gap-y-2 px-4 py-2.5 sm:px-6 lg:px-8">
          <a href={hrefFor('home')} className="font-heading flex items-center gap-2 text-xl font-semibold" aria-label="SecretSentry home"><ShieldCheckIcon className="size-7" style={{ color: 'var(--coral)' }} aria-hidden="true" />SecretSentry</a>
          <nav aria-label="Main" className="border-border order-3 flex max-w-full basis-full overflow-x-auto rounded-lg border lg:order-none lg:basis-auto" style={{ boxShadow: 'var(--edge-stock)' }}>
            {VIEWS.filter((v) => v !== 'settings').map((v, i) => {
              const N = NAV[v]
              return (
                <a key={v} href={hrefFor(v)} aria-current={route.view === v ? 'page' : undefined} className={cn(cell(route.view === v), i > 0 && 'border-border border-l')}>
                  <N.icon className="size-5" aria-hidden="true" />{N.label}
                  {v === 'findings' && open > 0 && <span className={cn('num rounded-full px-1.5 text-sm font-semibold', route.view === v ? 'bg-primary-foreground text-primary' : 'text-background')} style={route.view === v ? undefined : { background: 'var(--coral)' }}>{open}</span>}
                </a>
              )
            })}
          </nav>
          <div className="ml-auto flex items-center gap-2">
            <button type="button" onClick={() => setPalette(true)} aria-label="Open command palette" className="hover:bg-muted border-border flex min-h-11 items-center gap-2 rounded-lg border px-3 text-base font-medium focus-visible:outline-3">
              <SearchIcon className="size-5" aria-hidden="true" /><span className="hidden sm:inline">Search</span><kbd className="bg-muted hidden rounded px-1.5 text-sm font-sans sm:inline">Ctrl K</kbd>
            </button>
            <a href={hrefFor('settings')} aria-current={route.view === 'settings' ? 'page' : undefined} className={cn(cell(route.view === 'settings'), 'border-border rounded-lg border')}>
              <NAV.settings.icon className="size-5" aria-hidden="true" /><span className="hidden sm:inline">Preferences</span>
            </a>
            <span className="text-muted-foreground hidden max-w-40 truncate text-sm lg:inline" title={user.email}>{user.email}</span>
            <button type="button" onClick={doLogout} className="hover:bg-muted border-border flex min-h-11 items-center gap-2 rounded-lg border px-3 text-base font-medium focus-visible:outline-3" aria-label={`Sign out ${user.email}`}>
              <LogOutIcon className="size-5" aria-hidden="true" /><span className="hidden sm:inline">Sign out</span>
            </button>
          </div>
        </div>
      </header>

      <main id="main" className="mx-auto max-w-[1760px] px-4 py-4 sm:px-6 lg:px-8">
        <div className="mb-3 flex flex-wrap items-baseline gap-x-4 gap-y-0">
          <h1 className="text-3xl">{title}</h1>
          <p className="text-muted-foreground text-lg">{desc}</p>
        </div>
        {route.view === 'overview' && <Overview key={version} />}
        {route.view === 'scan' && <ScanPage scanId={route.scan} version={version} onStarted={(id) => go('scan', id)} onChanged={() => { bump(); refreshStats() }} />}
        {route.view === 'findings' && <FindingsPage version={version} onChanged={bump} />}
        {route.view === 'connections' && <ConnectionsPage />}
        {route.view === 'history' && <HistoryPage version={version} />}
        {route.view === 'settings' && <SettingsPage />}
      </main>

      <CommandMenu open={palette} onOpenChange={setPalette} onGo={(v) => go(v)} onOpenScan={(id) => go('scan', id)} onRunPin={(p) => void runPin(p)} />
      <Toaster theme="light" position="bottom-right" />
    </div>
  )
}
