import { useState } from 'react'
import { toast } from 'sonner'
import { CloudUploadIcon, RefreshCwIcon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Tag, ScoreMeter } from '@/components/severity'
import { api, kindLabel, when } from '@/lib/api'
import { isSaved, listCloudFindings, listCloudScans, saveScan, supabaseConfigured, supabaseHost, type CloudScan } from '@/lib/cloud'
import { useAsync } from '@/lib/useAsync'
import { cn } from '@/lib/utils'

export function CloudHistory({ version }: { version: number }) {
  const scans = useAsync(listCloudScans, [version])
  const [pick, setPick] = useState<CloudScan | null>(null)
  const [syncing, setSyncing] = useState(false)
  const rows = scans.data ?? []
  const open = pick ?? rows[0] ?? null
  const findings = useAsync(() => (open ? listCloudFindings(open.id) : Promise.resolve([])), [open?.id])

  if (!supabaseConfigured) {
    return (
      <Alert>
        <AlertTitle className="text-lg font-bold">Supabase is not connected</AlertTitle>
        <AlertDescription>Add VITE_SUPABASE_URL and VITE_SUPABASE_PUBLISHABLE_KEY to frontend/.env.local, then rebuild.</AlertDescription>
      </Alert>
    )
  }

  async function syncAll() {
    setSyncing(true)
    try {
      const local = (await api.scans(100)).filter((s) => s.status === 'done' && !isSaved(s))
      if (!local.length) {
        toast('Everything is already saved', { description: 'No finished server scans are missing from Supabase.' })
        return
      }
      let saved = 0
      for (const s of local) {
        const f = await api.scanFindings(s.id)
        if ((await saveScan(s, f)) === 'saved') saved++
      }
      toast.success(`Saved ${saved} scan${saved === 1 ? '' : 's'} to Supabase`)
      scans.reload()
    } catch (e) {
      toast.error('Could not save to Supabase', { description: e instanceof Error ? e.message : String(e) })
    } finally {
      setSyncing(false)
    }
  }

  return (
    <div className="grid gap-3">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-muted-foreground">Scans saved to Supabase project <code>{supabaseHost}</code>. Only masked values are stored.</p>
        <div className="flex gap-2">
          <Button variant="outline" onClick={scans.reload} disabled={scans.loading}><RefreshCwIcon data-icon="inline-start" />Refresh</Button>
          <Button onClick={() => void syncAll()} disabled={syncing}><CloudUploadIcon data-icon="inline-start" />{syncing ? 'Saving…' : 'Save all server scans'}</Button>
        </div>
      </div>

      {scans.error ? <Alert variant="destructive"><AlertDescription>Could not load saved scans: {scans.error}</AlertDescription></Alert>
        : scans.loading && !scans.data ? <Skeleton className="h-48 w-full" />
        : rows.length === 0 ? (
          <div className="box grid justify-items-start gap-2 p-6"><h2 className="text-2xl">Nothing saved yet</h2><p className="max-w-prose text-lg">Finished scans are saved here automatically. Use “Save all server scans” to copy the ones you already have.</p></div>
        ) : (
          <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,1.2fr)_minmax(24rem,1fr)]">
            <div className="box min-w-0">
              <Table>
                <TableHeader><TableRow><TableHead>Target</TableHead><TableHead>Status</TableHead><TableHead className="text-right">Findings</TableHead><TableHead>Started</TableHead></TableRow></TableHeader>
                <TableBody>
                  {rows.map((s) => {
                    const on = s.id === open?.id
                    return (
                      <TableRow key={s.id} aria-selected={on} className={cn('cursor-pointer', on && 'bg-primary/10 shadow-[inset_4px_0_0_var(--primary)] hover:bg-primary/10')} onClick={() => setPick(s)}>
                        <TableCell className="max-w-80"><button type="button" onClick={() => setPick(s)} className="text-left font-semibold break-all hover:underline">{s.root}</button><div className="text-muted-foreground">{kindLabel(s.kind)}</div></TableCell>
                        <TableCell><Tag value={s.status} /></TableCell>
                        <TableCell className="num text-right font-semibold">{s.scan_findings?.[0]?.count ?? 0}</TableCell>
                        <TableCell className="num text-muted-foreground">{when(new Date(s.started_at).getTime() / 1000)}</TableCell>
                      </TableRow>
                    )
                  })}
                </TableBody>
              </Table>
            </div>
            <section className="box min-w-0 xl:sticky xl:top-4" aria-label="Findings of the selected scan">
              {open && (
                <>
                  <header className="box-head grid gap-1 p-4">
                    <h2 className="text-xl break-all">{open.root}</h2>
                    <p className="text-muted-foreground">{kindLabel(open.kind)}, saved from scan {open.local_id}. <span className="num">{open.items}</span> files read.</p>
                  </header>
                  <div className="p-4">
                    {findings.error ? <Alert variant="destructive"><AlertDescription>{findings.error}</AlertDescription></Alert>
                      : findings.loading ? <Skeleton className="h-40 w-full" />
                      : (findings.data ?? []).length === 0 ? <p className="text-lg">This scan found nothing.</p> : (
                        <Table>
                          <TableHeader><TableRow><TableHead>Risk</TableHead><TableHead>Credential type</TableHead><TableHead>Secret</TableHead></TableRow></TableHeader>
                          <TableBody>
                            {(findings.data ?? []).map((f) => (
                              <TableRow key={f.id}>
                                <TableCell><ScoreMeter score={Number(f.score)} severity={f.severity} /></TableCell>
                                <TableCell><div className="flex items-center gap-2"><Tag value={f.severity} /><span className="font-semibold">{f.service}</span></div><div className="text-muted-foreground">{f.rule_id}</div>{f.locations[0] && <code className="break-all">{f.locations[0].location}</code>}</TableCell>
                                <TableCell><code>{f.masked}</code></TableCell>
                              </TableRow>
                            ))}
                          </TableBody>
                        </Table>
                      )}
                  </div>
                </>
              )}
            </section>
          </div>
        )}
    </div>
  )
}
