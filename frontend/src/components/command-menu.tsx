import { useEffect, useState } from 'react'
import { ClockIcon, KeyRoundIcon, LayoutDashboardIcon, PinIcon, PlugIcon, ScanSearchIcon, SlidersHorizontalIcon } from 'lucide-react'
import { Command, CommandDialog, CommandEmpty, CommandGroup, CommandInput, CommandItem, CommandList, CommandShortcut } from '@/components/ui/command'
import { api, kindLabel, when } from '@/lib/api'
import { usePrefs, type Pin } from '@/lib/prefs'
import { VIEWS, type View } from '@/lib/route'
import { useAsync } from '@/lib/useAsync'

const NAV: Record<Exclude<View, 'home'>, { label: string; icon: typeof ClockIcon }> = {
  overview: { label: 'Overview', icon: LayoutDashboardIcon },
  scan: { label: 'New scan', icon: ScanSearchIcon },
  findings: { label: 'Findings', icon: KeyRoundIcon },
  connections: { label: 'Connections', icon: PlugIcon },
  history: { label: 'Scan history', icon: ClockIcon },
  settings: { label: 'Preferences', icon: SlidersHorizontalIcon },
}
export { NAV }

export function CommandMenu({ open, onOpenChange, onGo, onOpenScan, onRunPin }: { open: boolean; onOpenChange: (o: boolean) => void; onGo: (v: View) => void; onOpenScan: (id: number) => void; onRunPin: (p: Pin) => void }) {
  const { prefs } = usePrefs()
  const [query, setQuery] = useState('')
  useEffect(() => { if (open) setQuery('') }, [open])
  const scans = useAsync(() => (open ? api.scans(6) : Promise.resolve([])), [open])

  useEffect(() => {
    const down = (e: KeyboardEvent) => {
      if (e.key.toLowerCase() === 'k' && (e.metaKey || e.ctrlKey)) { e.preventDefault(); onOpenChange(!open) }
    }
    window.addEventListener('keydown', down)
    return () => window.removeEventListener('keydown', down)
  }, [open, onOpenChange])

  const done = (fn: () => void) => () => { onOpenChange(false); fn() }

  return (
    <CommandDialog open={open} onOpenChange={onOpenChange} title="Command palette" description="Jump to a page, open a recent scan or re-run a pinned target.">
      <Command>
        <CommandInput value={query} onValueChange={setQuery} placeholder="Search pages, scans and pinned targets" />
        <CommandList>
          <CommandEmpty>Nothing matches that.</CommandEmpty>
          <CommandGroup heading="Go to">
            {VIEWS.map((v) => { const N = NAV[v]; return <CommandItem key={v} value={`go ${N.label}`} onSelect={done(() => onGo(v))}><N.icon />{N.label}</CommandItem> })}
          </CommandGroup>
          {prefs.pins.length > 0 && (
            <CommandGroup heading="Run a pinned target">
              {prefs.pins.map((p) => <CommandItem key={`${p.kind}|${p.target}`} value={`scan ${p.target}`} onSelect={done(() => onRunPin(p))}><PinIcon />Scan {p.target}<CommandShortcut>{kindLabel(p.kind).split(' (')[0]}</CommandShortcut></CommandItem>)}
            </CommandGroup>
          )}
          {(scans.data ?? []).length > 0 && (
            <CommandGroup heading="Recent scans">
              {(scans.data ?? []).map((s) => <CommandItem key={s.id} value={`open ${s.root} ${s.id}`} onSelect={done(() => onOpenScan(s.id))}><ClockIcon /><span className="truncate">{s.root}</span><CommandShortcut>{when(s.started)}</CommandShortcut></CommandItem>)}
            </CommandGroup>
          )}
        </CommandList>
      </Command>
    </CommandDialog>
  )
}
