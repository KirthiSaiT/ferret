import { useCallback, useState } from 'react'
import { toast } from 'sonner'
import { SearchIcon, ShieldCheckIcon } from 'lucide-react'
import { Toaster } from '@/components/ui/sonner'
import { CommandMenu, NAV } from '@/components/command-menu'
import { Overview } from '@/pages/overview'
import { ScanPage } from '@/pages/scan'
import { FindingsPage } from '@/pages/findings'
import { HistoryPage } from '@/pages/history'
import { SettingsPage } from '@/pages/settings'
import { api } from '@/lib/api'
import { hrefFor, useRoute, VIEWS, type View } from '@/lib/route'
import { useAsync } from '@/lib/useAsync'
import type { Pin } from '@/lib/prefs'
import { cn } from '@/lib/utils'

const TITLES: Record<View, { title: string; desc: string }> = {
  overview: { title: 'Overview', desc: 'What’s exposed, how risky it is, and what ran lately.' },
  scan: { title: 'New scan', desc: 'Point SecretSentry at an image, repo or export to find leaked credentials.' },
  findings: { title: 'Findings', desc: 'Every leaked credential that is still open, riskiest first.' },
  history: { title: 'Scan history', desc: 'Everything you’ve scanned. Open a scan to see what it found.' },
  settings: { title: 'Preferences', desc: 'Choose what SecretSentry remembers for you. Saved in this browser only.' },
}

export default function App() {
  const { route, go } = useRoute()
  const [version, setVersion] = useState(0)
  const [statsTick, setStatsTick] = useState(0)
  const [palette, setPalette] = useState(false)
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

  const { title, desc } = TITLES[route.view]
  const cell = (on: boolean) => cn('flex min-h-11 shrink-0 items-center gap-2 px-4 text-base font-semibold transition-colors focus-visible:outline-3 focus-visible:-outline-offset-3', on ? 'bg-primary text-primary-foreground' : 'bg-card hover:bg-muted')

  return (
    <div className="min-h-dvh">
      <a href="#main" className="bg-primary text-primary-foreground sr-only z-50 px-3 py-2 focus:not-sr-only focus:absolute focus:top-2 focus:left-2">Skip to content</a>
      <header className="bg-background border-b-2 border-foreground">
        <div className="mx-auto flex max-w-[1760px] flex-wrap items-center gap-x-5 gap-y-2 px-4 py-2 sm:px-6 lg:px-8">
          <a href={hrefFor('overview')} className="font-heading flex items-center gap-2 text-xl font-bold" aria-label="SecretSentry overview"><ShieldCheckIcon className="text-primary size-7" aria-hidden="true" />SecretSentry</a>
          <nav aria-label="Main" className="order-3 flex max-w-full basis-full overflow-x-auto border-2 border-foreground lg:order-none lg:basis-auto">
            {VIEWS.filter((v) => v !== 'settings').map((v, i) => {
              const N = NAV[v]
              return (
                <a key={v} href={hrefFor(v)} aria-current={route.view === v ? 'page' : undefined} className={cn(cell(route.view === v), i > 0 && 'border-l-2 border-foreground')}>
                  <N.icon className="size-5" aria-hidden="true" />{N.label}
                  {v === 'findings' && open > 0 && <span className={cn('num px-1.5 text-sm font-bold', route.view === v ? 'bg-primary-foreground text-primary' : 'bg-foreground text-background')}>{open}</span>}
                </a>
              )
            })}
          </nav>
          <div className="ml-auto flex items-center gap-2">
            <button type="button" onClick={() => setPalette(true)} aria-label="Open command palette" className="hover:bg-muted bg-card flex min-h-11 items-center gap-2 border-2 border-foreground px-3 text-base font-semibold focus-visible:outline-3">
              <SearchIcon className="size-5" aria-hidden="true" /><span className="hidden sm:inline">Search</span><kbd className="bg-muted hidden px-1.5 text-sm font-sans sm:inline">Ctrl K</kbd>
            </button>
            <a href={hrefFor('settings')} aria-current={route.view === 'settings' ? 'page' : undefined} className={cn(cell(route.view === 'settings'), 'border-2 border-foreground')}>
              <NAV.settings.icon className="size-5" aria-hidden="true" /><span className="hidden sm:inline">Preferences</span>
            </a>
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
        {route.view === 'history' && <HistoryPage version={version} />}
        {route.view === 'settings' && <SettingsPage />}
      </main>

      <CommandMenu open={palette} onOpenChange={setPalette} onGo={(v) => go(v)} onOpenScan={(id) => go('scan', id)} onRunPin={(p) => void runPin(p)} />
      <Toaster theme="light" position="bottom-right" />
    </div>
  )
}
