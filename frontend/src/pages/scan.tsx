import { useEffect, useRef, useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { CheckCircle2Icon, PinIcon, PinOffIcon, ScanSearchIcon, SearchIcon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { InputGroup, InputGroupAddon, InputGroupInput } from '@/components/ui/input-group'
import { Label } from '@/components/ui/label'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Tag } from '@/components/severity'
import { FindingsWorkspace } from '@/components/findings-workspace'
import { api, KINDS, kindLabel, when, type Finding, type Scan } from '@/lib/api'
import { isSaved, saveScan, supabaseConfigured } from '@/lib/cloud'
import { usePrefs } from '@/lib/prefs'
import { hrefFor, replaceHash } from '@/lib/route'
import { useAsync } from '@/lib/useAsync'

const EXAMPLES = ['alpine', 'python:3.12-slim', 'nginx:1.27']

type Phase = 'idle' | 'loading' | 'running' | 'failed' | 'done'

export function ScanPage({ scanId, version, onStarted, onChanged }: { scanId: number | null; version: number; onStarted: (id: number) => void; onChanged: () => void }) {
  const { prefs, set } = usePrefs()
  const [kind, setKind] = useState(() => (prefs.remember && prefs.last.kind && KINDS.some((k) => k.value === prefs.last.kind) ? prefs.last.kind : prefs.kind))
  const [target, setTarget] = useState(() => (prefs.remember ? prefs.last.target : ''))
  const [invalid, setInvalid] = useState(false)
  const [starting, setStarting] = useState(false)
  const [phase, setPhase] = useState<Phase>('idle')
  const [scan, setScan] = useState<Scan | null>(null)
  const [findings, setFindings] = useState<Finding[]>([])
  const [error, setError] = useState<string | null>(null)
  const [cloud, setCloud] = useState<'idle' | 'saving' | 'saved' | 'error'>('idle')
  const [connectionId, setConnectionId] = useState<number | null>(null)
  const reopened = useRef(false)
  const recent = useAsync(() => api.scans(8), [scanId])
  const conns = useAsync(api.connections, [])

  const meta = KINDS.find((k) => k.value === kind) ?? KINDS[0]
  const connType = kind === 'slack-live' ? 'slack' : kind === 'registry' ? 'registry' : null
  const usable = (conns.data ?? []).filter((c) => c.type === connType)
  const trimmed = target.trim()
  const pinned = prefs.pins.some((p) => p.kind === kind && p.target === trimmed)
  const pins = prefs.pins.filter((p) => p.kind === kind)
  const busy = starting || phase === 'running'

  // Reopen the last scan once, when the page opens without one in the address.
  useEffect(() => {
    if (!reopened.current && !scanId && prefs.reopen && prefs.last.scan) { reopened.current = true; onStarted(prefs.last.scan) }
    reopened.current = true
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  useEffect(() => {
    if (!scanId) { setPhase('idle'); setScan(null); setFindings([]); setError(null); setCloud('idle'); replaceHash({ view: 'scan' }); return }
    let dead = false
    let timer: number | undefined
    const run = async () => {
      try {
        const s = await api.scan(scanId)
        if (dead) return
        setScan(s)
        if (s.status === 'running') { setPhase('running'); timer = window.setTimeout(run, 900); return }
        if (s.status === 'failed' || s.error) { setPhase('failed'); setError(s.error ?? 'unknown error'); onChanged(); return }
        const f = await api.scanFindings(scanId)
        if (dead) return
        setFindings(f); setPhase('done'); setError(null)
        if (supabaseConfigured && s.status === 'done') {
          if (isSaved(s)) setCloud('saved')
          else if (prefs.autoSave) {
            setCloud('saving')
            saveScan(s, f).then(
              (r) => { if (dead) return; setCloud('saved'); if (r === 'saved') toast.success('Saved to Supabase', { description: `${f.length} finding${f.length === 1 ? '' : 's'}, masked values only.` }) },
              (e: unknown) => { if (dead) return; setCloud('error'); toast.error('Could not save to Supabase', { description: e instanceof Error ? e.message : String(e) }) },
            )
          } else setCloud('idle')
        }
        if (prefs.remember) set({ last: { ...prefs.last, scan: scanId } })
        onChanged()
      } catch (e) {
        if (dead) return
        setPhase('failed'); setError(e instanceof Error ? e.message : String(e))
        if (prefs.last.scan === scanId) set({ last: { ...prefs.last, scan: 0 } })
      }
    }
    setPhase((p) => (p === 'idle' ? 'loading' : p))
    void run()
    return () => { dead = true; if (timer) window.clearTimeout(timer) }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [scanId, version])

  async function submit(e: FormEvent) {
    e.preventDefault()
    if (!trimmed) { setInvalid(true); return }
    setStarting(true)
    if (prefs.remember) set({ last: { ...prefs.last, kind, target: trimmed } })
    try {
      const { scan_id } = await api.startScan(trimmed, kind, connectionId)
      toast.info('Scan started', { description: trimmed })
      onStarted(scan_id)
    } catch (err) {
      toast.error('Could not start the scan', { description: err instanceof Error ? err.message : String(err) })
    } finally { setStarting(false) }
  }

  function togglePin() {
    if (!trimmed) return
    if (pinned) { set({ pins: prefs.pins.filter((p) => !(p.kind === kind && p.target === trimmed)) }); toast('Removed from pinned targets') }
    else if (prefs.pins.length >= 12) toast.error('You can pin up to 12 targets', { description: 'Remove one in Preferences first.' })
    else { set({ pins: [{ kind, target: trimmed }, ...prefs.pins] }); toast.success('Pinned', { description: trimmed }) }
  }

  const open = findings.filter((f) => f.state === 'open')

  return (
    <div className="grid gap-4">
      <form onSubmit={submit} className="box grid gap-3 p-4" noValidate aria-label="Start a scan">
        <div className="grid items-end gap-3 lg:grid-cols-[20rem_minmax(0,1fr)_auto_auto]">
          <div className="grid gap-1.5">
            <Label htmlFor="source" className="text-base font-semibold">Source type</Label>
            <Select value={kind} onValueChange={(v) => { if (v) { setKind(v); setConnectionId(null) } }} items={KINDS.map((k) => ({ value: k.value, label: k.label }))}>
              <SelectTrigger id="source" className="w-full"><SelectValue /></SelectTrigger>
              <SelectContent>{KINDS.map((k) => <SelectItem key={k.value} value={k.value}>{k.label}</SelectItem>)}</SelectContent>
            </Select>
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="target" className="text-base font-semibold">Target</Label>
            <InputGroup>
              <InputGroupAddon><SearchIcon aria-hidden="true" /></InputGroupAddon>
              <InputGroupInput id="target" name="target" value={target} onChange={(e) => { setTarget(e.target.value); setInvalid(false) }} placeholder={meta.placeholder} autoComplete="off" autoCapitalize="off" spellCheck={false} aria-invalid={invalid} aria-describedby="target-help" />
            </InputGroup>
          </div>
          <Button type="submit" disabled={busy} className="min-w-32">{busy ? 'Scanning…' : <><ScanSearchIcon data-icon="inline-start" />Run scan</>}</Button>
          <Button type="button" variant="outline" disabled={!trimmed} onClick={togglePin}>{pinned ? <><PinOffIcon data-icon="inline-start" />Unpin</> : <><PinIcon data-icon="inline-start" />Pin</>}</Button>
        </div>
        <p id="target-help" className={invalid ? 'text-destructive font-semibold' : 'text-muted-foreground'}>{invalid ? 'Enter an image name or path first.' : meta.hint}</p>
        {connType && (
          <div className="flex flex-wrap items-center gap-2">
            <Label htmlFor="conn" className="font-semibold">Account</Label>
            {usable.length > 0 ? (
              <Select value={connectionId ? String(connectionId) : 'server'} onValueChange={(v) => setConnectionId(v && v !== 'server' ? Number(v) : null)} items={[{ value: 'server', label: 'Server default' }, ...usable.map((c) => ({ value: String(c.id), label: c.label || c.type }))]}>
                <SelectTrigger id="conn" className="w-72"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="server">Server default ({connType === 'slack' ? 'env token' : 'env credentials'})</SelectItem>
                  {usable.map((c) => <SelectItem key={c.id} value={String(c.id)}>{c.label || c.type} — {c.masked}</SelectItem>)}
                </SelectContent>
              </Select>
            ) : (
              <span className="text-muted-foreground">No {connType} connection yet. <a href={hrefFor('connections')} className="text-foreground underline underline-offset-4">Add one</a> to scan your own account.</span>
            )}
          </div>
        )}
        {(pins.length > 0 || kind === 'registry') && (
          <div className="flex flex-wrap items-center gap-2">
            {pins.length > 0 && <span className="text-muted-foreground font-semibold">Pinned</span>}
            {pins.map((p) => <Button key={p.target} type="button" variant="outline" size="sm" onClick={() => setTarget(p.target)}><PinIcon data-icon="inline-start" />{p.target}</Button>)}
            {kind === 'registry' && <span className="text-muted-foreground font-semibold">Try</span>}
            {kind === 'registry' && EXAMPLES.map((x) => <Button key={x} type="button" variant="outline" size="sm" onClick={() => setTarget(x)}>{x}</Button>)}
          </div>
        )}
      </form>

      <div className="grid gap-4" aria-live="polite">
        {phase === 'idle' && (
          <div className="grid items-start gap-4 xl:grid-cols-2">
            <section className="box rise">
              <header className="box-head px-4 py-3"><h2 className="text-lg">Recent scans</h2><p className="text-muted-foreground">Pick up where you left off.</p></header>
              <div className="p-4">
                {recent.loading ? <Skeleton className="h-32 w-full" /> : (recent.data ?? []).length === 0 ? (
                  <p className="text-lg">No scans yet. Enter an image name to run your first one.</p>
                ) : (
                  <ul className="grid divide-y-2 divide-border">{(recent.data ?? []).map((s) => (
                    <li key={s.id}><a href={hrefFor('scan', s.id)} className="hover:bg-muted flex items-center justify-between gap-3 px-1 py-2.5">
                      <span className="min-w-0"><span className="block truncate font-semibold">{s.root}</span><span className="text-muted-foreground block">{kindLabel(s.kind)}, {when(s.started)}</span></span>
                      <Tag value={s.status} /></a></li>
                  ))}</ul>
                )}
              </div>
            </section>
            <section className="box rise">
              <header className="box-head px-4 py-3"><h2 className="text-lg">What you can scan</h2><p className="text-muted-foreground">Choose a source type above.</p></header>
              <ul className="grid divide-y-2 divide-border px-4">
                {KINDS.map((k) => (
                  <li key={k.value} className="py-2.5"><button type="button" onClick={() => setKind(k.value)} className="grid gap-0.5 text-left hover:underline"><span className="font-semibold">{k.label}</span><span className="text-muted-foreground no-underline">{k.hint}</span></button></li>
                ))}
              </ul>
            </section>
          </div>
        )}

        {(phase === 'loading' || phase === 'running') && (
          <section className="box p-4">
            <h2 className="text-xl">{phase === 'running' ? 'Scanning…' : 'Loading scan…'}</h2>
            <p className="text-muted-foreground mt-1">{scan ? <>{scan.root}. <span className="num font-semibold">{scan.items ?? 0}</span> files read{scan.detail ? `, ${scan.detail}` : ''}.</> : 'One moment.'}</p>
            <div className="mt-4 grid gap-3"><Skeleton className="h-8 w-1/3" /><Skeleton className="h-8 w-full" /><Skeleton className="h-8 w-5/6" /><Skeleton className="h-8 w-full" /></div>
          </section>
        )}

        {phase === 'failed' && (
          <Alert variant="destructive" role="alert"><AlertTitle className="text-lg font-bold">Scan failed</AlertTitle><AlertDescription>{error}</AlertDescription></Alert>
        )}

        {phase === 'done' && scan && (
          <>
            {open.length ? (
              <div className="rise flex flex-wrap items-baseline gap-x-4 gap-y-1">
                <h2 className="text-2xl">{open.length} possible secret{open.length > 1 ? 's' : ''} found</h2>
                {cloud !== 'idle' && <span className={cloud === 'error' ? 'text-destructive font-semibold' : 'text-muted-foreground'}>{cloud === 'saving' ? 'Saving to Supabase…' : cloud === 'saved' ? 'Saved to Supabase' : 'Not saved to Supabase'}</span>}
                <p className="text-muted-foreground w-full">Scanned <code className="break-all">{scan.root}</code> on {when(scan.started)}, <span className="num">{scan.items}</span> files read.{scan.suppressed ? ` ${scan.suppressed} third-party matches in installed packages were ignored; provider-key formats are still reported there.` : ''}</p>
              </div>
            ) : (
              <Alert className="rise border-ok bg-ok-bg text-ok"><CheckCircle2Icon /><AlertTitle className="text-lg font-bold">Looks clean</AlertTitle><AlertDescription className="text-ok">No credential patterns turned up in <code className="break-all">{scan.root}</code> after reading {scan.items} files.{scan.suppressed ? ` ${scan.suppressed} third-party matches were ignored.` : ''}</AlertDescription></Alert>
            )}
            {open.length > 0 && <FindingsWorkspace findings={findings} onChanged={onChanged} hashBase={{ scan: String(scanId) }} />}
            {open.length > 0 && <p className="text-muted-foreground max-w-prose">We mask every secret and never store the real value. Status stays “unknown” until you set up a validator, and credentials confirmed live rank higher.</p>}
          </>
        )}
      </div>
    </div>
  )
}
