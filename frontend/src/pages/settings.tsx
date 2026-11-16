import type { ReactNode } from 'react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Label } from '@/components/ui/label'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Switch } from '@/components/ui/switch'
import { KINDS, kindLabel, SEV_LABEL, SEVERITIES, type Severity } from '@/lib/api'
import { usePrefs } from '@/lib/prefs'
import { pingCloud, supabaseConfigured, supabaseHost } from '@/lib/cloud'

function Row({ id, title, desc, children }: { id: string; title: string; desc: string; children: ReactNode }) {
  return (
    <div className="grid items-center gap-3 border-t-2 border-border px-4 py-3 first:border-t-0 sm:grid-cols-[minmax(0,1fr)_14rem]">
      <div className="grid"><Label htmlFor={id} className="text-base font-semibold">{title}</Label><p className="text-muted-foreground">{desc}</p></div>
      <div className="flex sm:justify-end">{children}</div>
    </div>
  )
}
function Group({ title, children }: { title: string; children: ReactNode }) {
  return <section className="box min-w-0"><h2 className="box-head px-4 py-3 text-lg">{title}</h2>{children}</section>
}

const sevLabel = (s: Severity) => (s === 'low' ? 'Low and above (everything)' : `${SEV_LABEL[s]}${s === 'critical' ? ' only' : ' and above'}`)

export function SettingsPage() {
  const { prefs, set, reset } = usePrefs()
  return (
    <div className="grid gap-4">
      <div className="grid items-start gap-4 xl:grid-cols-2">
        <Group title="Scanning">
          <Row id="p-kind" title="Default source type" desc="Selected when you open a new scan.">
            <Select value={prefs.kind} onValueChange={(v) => v && set({ kind: v })} items={KINDS.map((k) => ({ value: k.value, label: k.label }))}>
              <SelectTrigger id="p-kind" className="w-full"><SelectValue /></SelectTrigger>
              <SelectContent>{KINDS.map((k) => <SelectItem key={k.value} value={k.value}>{k.label}</SelectItem>)}</SelectContent>
            </Select>
          </Row>
          <Row id="p-remember" title="Remember my last target" desc="Fill in the previous source type and target next time."><Switch id="p-remember" checked={prefs.remember} onCheckedChange={(on) => set(on ? { remember: true } : { remember: false, last: { kind: '', target: '', scan: 0 } })} /></Row>
          <Row id="p-reopen" title="Reopen my last scan" desc="Show the most recent result when you return."><Switch id="p-reopen" checked={prefs.reopen} onCheckedChange={(on) => set({ reopen: on })} /></Row>
        </Group>

        <Group title="Findings">
          <Row id="p-sev" title="Minimum severity" desc="Hide findings below this level until you change the filter.">
            <Select value={prefs.minSev} onValueChange={(v) => v && set({ minSev: v as Severity })} items={SEVERITIES.map((s) => ({ value: s, label: sevLabel(s) }))}>
              <SelectTrigger id="p-sev" className="w-full"><SelectValue /></SelectTrigger>
              <SelectContent>{SEVERITIES.slice().reverse().map((s) => <SelectItem key={s} value={s}>{sevLabel(s)}</SelectItem>)}</SelectContent>
            </Select>
          </Row>
          <Row id="p-density" title="Table density" desc="Compact fits more rows on screen.">
            <Select value={prefs.density} onValueChange={(v) => v && set({ density: v as 'comfortable' | 'compact' })} items={[{ value: 'comfortable', label: 'Comfortable' }, { value: 'compact', label: 'Compact' }]}>
              <SelectTrigger id="p-density" className="w-full"><SelectValue /></SelectTrigger>
              <SelectContent><SelectItem value="comfortable">Comfortable</SelectItem><SelectItem value="compact">Compact</SelectItem></SelectContent>
            </Select>
          </Row>
        </Group>

        <Group title="Supabase">
          <Row id="p-autosave" title="Save finished scans" desc="Copy each finished scan and its findings to Supabase. Only masked values are stored."><Switch id="p-autosave" checked={prefs.autoSave} disabled={!supabaseConfigured} onCheckedChange={(on) => set({ autoSave: on })} /></Row>
          <Row id="p-conn" title="Connection" desc={supabaseConfigured ? `Project ${supabaseHost}` : 'Not configured. Add the Supabase URL and key to frontend/.env.local.'}>
            <Button id="p-conn" variant="outline" disabled={!supabaseConfigured} onClick={() => pingCloud().then((n) => toast.success('Supabase is reachable', { description: `${n} saved scan${n === 1 ? '' : 's'}.` }), (e: unknown) => toast.error('Could not reach Supabase', { description: e instanceof Error ? e.message : String(e) }))}>Test connection</Button>
          </Row>
        </Group>

        <Group title="Pinned targets">
          {prefs.pins.length === 0 ? <p className="text-muted-foreground px-4 py-3">Nothing pinned yet. Pin a target from the New scan page and it appears here.</p> : (
            <ul>{prefs.pins.map((p) => (
              <li key={`${p.kind}|${p.target}`} className="flex items-center justify-between gap-4 border-t-2 border-border px-4 py-3 first:border-t-0">
                <span className="min-w-0 break-all"><span className="font-semibold">{p.target}</span><span className="text-muted-foreground block">{kindLabel(p.kind)}</span></span>
                <Button variant="outline" size="sm" aria-label={`Remove ${p.target} from pinned targets`} onClick={() => set({ pins: prefs.pins.filter((x) => x !== p) })}>Remove</Button>
              </li>
            ))}</ul>
          )}
        </Group>
      </div>

      <div className="flex flex-wrap items-center gap-3">
        <Button variant="outline" className="text-destructive" onClick={() => { reset(); toast('Preferences reset', { description: 'Pinned targets were kept.' }) }}>Reset preferences</Button>
        <p className="text-muted-foreground">Settings are saved in this browser only. The server never sees them.</p>
      </div>
    </div>
  )
}
