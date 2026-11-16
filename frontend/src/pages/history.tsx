import { useMemo, useState } from 'react'
import { ChevronLeftIcon, ChevronRightIcon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Tabs, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Tag } from '@/components/severity'
import { CloudHistory } from '@/components/cloud-history'
import { api, kindLabel, when } from '@/lib/api'
import { hrefFor } from '@/lib/route'
import { useAsync } from '@/lib/useAsync'

const PAGE = 15

export function HistoryPage({ version }: { version: number }) {
  const [source, setSource] = useState<'server' | 'supabase'>('server')
  return (
    <div className="grid gap-4">
      <Tabs value={source} onValueChange={(v) => setSource(v as 'server' | 'supabase')}>
        <TabsList><TabsTrigger value="server">This server</TabsTrigger><TabsTrigger value="supabase">Saved in Supabase</TabsTrigger></TabsList>
      </Tabs>
      {source === 'server' ? <ServerHistory version={version} /> : <CloudHistory version={version} />}
    </div>
  )
}

function ServerHistory({ version }: { version: number }) {
  const scans = useAsync(() => api.scans(100), [version], 15000)
  const [filter, setFilter] = useState('all')
  const [page, setPage] = useState(0)
  const all = scans.data ?? []
  const rows = useMemo(() => all.filter((s) => filter === 'all' || s.status === filter), [all, filter])
  const pages = Math.max(1, Math.ceil(rows.length / PAGE))
  const cur = Math.min(page, pages - 1)
  const count = (s: string) => all.filter((x) => x.status === s).length

  if (scans.error) return <Alert variant="destructive"><AlertDescription>Could not load scan history: {scans.error}</AlertDescription></Alert>
  if (scans.loading && !scans.data) return <Skeleton className="h-64 w-full" />
  if (!all.length) {
    return (
      <div className="box grid justify-items-start gap-3 p-6">
        <h2 className="text-2xl">No scans yet</h2>
        <p className="max-w-prose text-lg">Your scans will appear here with their status and results.</p>
        <Button render={<a href={hrefFor('scan')} />}>Run your first scan</Button>
      </div>
    )
  }
  return (
    <div className="grid gap-3">
      <div className="flex flex-wrap items-center gap-2" role="group" aria-label="Filter by status">
        {(['all', 'done', 'running', 'failed'] as const).map((s) => (
          <Button key={s} variant={filter === s ? 'default' : 'outline'} aria-pressed={filter === s} onClick={() => { setFilter(s); setPage(0) }}>
            <span className="capitalize">{s}</span> <span className="num">{s === 'all' ? all.length : count(s)}</span>
          </Button>
        ))}
      </div>
      <div className="box rise">
        <Table>
          <TableHeader><TableRow><TableHead>Target</TableHead><TableHead>Source type</TableHead><TableHead>Status</TableHead><TableHead className="text-right">New findings</TableHead><TableHead>Started</TableHead></TableRow></TableHeader>
          <TableBody>
            {rows.slice(cur * PAGE, cur * PAGE + PAGE).map((s) => (
              <TableRow key={s.id}>
                <TableCell className="max-w-[34rem]"><a href={hrefFor('scan', s.id)} className="text-primary font-semibold break-all hover:underline">{s.root}</a></TableCell>
                <TableCell>{kindLabel(s.kind)}</TableCell>
                <TableCell><Tag value={s.status} /></TableCell>
                <TableCell className="num text-right font-semibold">{s.status === 'done' ? s.new_findings : ''}</TableCell>
                <TableCell className="num text-muted-foreground">{when(s.started)}</TableCell>
              </TableRow>
            ))}
            {rows.length === 0 && <TableRow><TableCell colSpan={5} className="text-muted-foreground py-8 text-center">No {filter} scans.</TableCell></TableRow>}
          </TableBody>
        </Table>
        <div className="flex items-center justify-end gap-2 border-t-2 border-foreground p-3">
          <span className="num text-muted-foreground">Page {cur + 1} of {pages}</span>
          <Button variant="outline" size="icon-sm" disabled={cur === 0} onClick={() => setPage(cur - 1)} aria-label="Previous page"><ChevronLeftIcon /></Button>
          <Button variant="outline" size="icon-sm" disabled={cur >= pages - 1} onClick={() => setPage(cur + 1)} aria-label="Next page"><ChevronRightIcon /></Button>
        </div>
      </div>
    </div>
  )
}
