import { useMemo, type ReactNode } from 'react'
import { Bar, BarChart, CartesianGrid, Cell, XAxis, YAxis } from 'recharts'
import { ScanSearchIcon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { ChartContainer, ChartTooltip, ChartTooltipContent, type ChartConfig } from '@/components/ui/chart'
import { Skeleton } from '@/components/ui/skeleton'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Tag, ScoreMeter } from '@/components/severity'
import { api, kindLabel, SEVERITIES, SEV_LABEL, when } from '@/lib/api'
import { useAsync } from '@/lib/useAsync'
import { hrefFor } from '@/lib/route'

const REFRESH = 15000
const sevConfig = {
  count: { label: 'Open findings' },
  critical: { label: 'Critical', color: 'var(--chart-1)' },
  high: { label: 'High', color: 'var(--chart-2)' },
  medium: { label: 'Medium', color: 'var(--chart-3)' },
  low: { label: 'Low', color: 'var(--chart-4)' },
} satisfies ChartConfig
const dayConfig = { scans: { label: 'Scans', color: 'var(--chart-5)' } } satisfies ChartConfig

function Kpi({ label, value, hint, loading }: { label: string; value: number | string; hint: string; loading: boolean }) {
  return (
    <div className="grid gap-1 p-4">
      <span className="text-muted-foreground text-base font-semibold">{label}</span>
      {loading ? <Skeleton className="h-12 w-20" /> : <span className="num text-5xl leading-none font-bold">{value}</span>}
      <span className="text-muted-foreground">{hint}</span>
    </div>
  )
}

function Panel({ title, note, action, children, className = '' }: { title: string; note?: string; action?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={`box min-w-0 ${className}`}>
      <header className="box-head flex flex-wrap items-center justify-between gap-2 px-4 py-3">
        <div><h2 className="text-lg">{title}</h2>{note && <p className="text-muted-foreground">{note}</p>}</div>
        {action}
      </header>
      <div className="p-4">{children}</div>
    </section>
  )
}

export function Overview() {
  const stats = useAsync(api.stats, [], REFRESH)
  const scans = useAsync(() => api.scans(100), [], REFRESH)
  const findings = useAsync(api.findings, [], REFRESH)

  const bySev = stats.data?.open_by_severity ?? {}
  const openTotal = Object.values(bySev).reduce((a, b) => a + b, 0)
  const critHigh = (bySev.critical ?? 0) + (bySev.high ?? 0)
  const sevData = SEVERITIES.map((s) => ({ severity: s, label: SEV_LABEL[s], count: bySev[s] ?? 0, fill: `var(--color-${s})` }))

  const days = useMemo(() => {
    const out: { day: string; scans: number }[] = []
    const now = new Date(); now.setHours(0, 0, 0, 0)
    for (let i = 13; i >= 0; i--) {
      const d = new Date(now); d.setDate(d.getDate() - i)
      out.push({ day: d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' }), scans: 0 })
    }
    for (const s of scans.data ?? []) {
      const d = new Date(s.started * 1000); d.setHours(0, 0, 0, 0)
      const idx = 13 - Math.round((now.getTime() - d.getTime()) / 86400000)
      if (idx >= 0 && idx < 14) out[idx].scans += 1
    }
    return out
  }, [scans.data])

  const top = useMemo(() => [...(findings.data ?? [])].sort((a, b) => b.score - a.score).slice(0, 8), [findings.data])
  const recent = (scans.data ?? []).slice(0, 8)
  const failed = (scans.data ?? []).filter((s) => s.status === 'failed').length
  const error = stats.error ?? scans.error ?? findings.error

  return (
    <div className="grid gap-4">
      {error && <Alert variant="destructive"><AlertDescription>Could not load the overview: {error}</AlertDescription></Alert>}

      <div className="box grid grid-cols-2 divide-foreground max-xl:[&>*:nth-child(n+3)]:border-t-2 max-xl:[&>*:nth-child(even)]:border-l-2 max-xl:[&>*]:border-foreground xl:grid-cols-4 xl:divide-x-2">
        <Kpi label="Open findings" value={openTotal} hint={`${stats.data?.total ?? 0} tracked in total`} loading={stats.loading} />
        <Kpi label="Critical and high" value={critHigh} hint={critHigh ? 'Fix these first' : 'Nothing urgent'} loading={stats.loading} />
        <Kpi label="Confirmed active" value={stats.data?.open_active ?? 0} hint="Verified to still work" loading={stats.loading} />
        <Kpi label="Scans run" value={scans.data?.length ?? 0} hint={failed ? `${failed} failed` : 'All completed'} loading={scans.loading} />
      </div>

      <div className="grid gap-4 xl:grid-cols-12">
        <Panel title="Open findings by severity" note="What still needs fixing." className="xl:col-span-5">
          {stats.loading ? <Skeleton className="h-56 w-full" /> : (
            <ChartContainer config={sevConfig} className="h-56 w-full" role="img" aria-label="Bar chart of open findings by severity">
              <BarChart data={sevData} layout="vertical" margin={{ left: 8, right: 12 }}>
                <CartesianGrid horizontal={false} />
                <YAxis dataKey="label" type="category" tickLine={false} axisLine={false} width={70} tick={{ fontSize: 15 }} />
                <XAxis type="number" allowDecimals={false} hide />
                <ChartTooltip content={<ChartTooltipContent hideLabel />} />
                <Bar dataKey="count">{sevData.map((d) => <Cell key={d.severity} fill={d.fill} />)}</Bar>
              </BarChart>
            </ChartContainer>
          )}
        </Panel>
        <Panel title="Scan activity" note="Scans per day over the last 14 days." className="xl:col-span-7">
          {scans.loading ? <Skeleton className="h-56 w-full" /> : (
            <ChartContainer config={dayConfig} className="h-56 w-full" role="img" aria-label="Bar chart of scans started per day over the last 14 days">
              <BarChart data={days} margin={{ left: -12, right: 4 }}>
                <CartesianGrid vertical={false} />
                <XAxis dataKey="day" tickLine={false} axisLine={false} tickMargin={8} interval="preserveStartEnd" tick={{ fontSize: 14 }} />
                <YAxis allowDecimals={false} tickLine={false} axisLine={false} width={32} tick={{ fontSize: 14 }} />
                <ChartTooltip content={<ChartTooltipContent hideLabel={false} />} />
                <Bar dataKey="scans" fill="var(--color-scans)" />
              </BarChart>
            </ChartContainer>
          )}
        </Panel>
      </div>

      <div className="grid gap-4 xl:grid-cols-12">
        <Panel title="Highest risk findings" note="Your riskiest open credentials. Open one to see where it is." className="xl:col-span-7"
          action={<Button variant="outline" size="sm" render={<a href={hrefFor('findings')} />}>All findings</Button>}>
          {findings.loading ? <Skeleton className="h-48 w-full" /> : top.length === 0 ? (
            <div className="grid justify-items-start gap-3 py-4">
              <p className="max-w-prose text-lg">All clear. Scan an image or repo to check for leaks.</p>
              <Button render={<a href={hrefFor('scan')} />}><ScanSearchIcon data-icon="inline-start" />Run a scan</Button>
            </div>
          ) : (
            <Table>
              <TableHeader><TableRow><TableHead>Risk</TableHead><TableHead>Credential type</TableHead><TableHead>Secret</TableHead><TableHead>Severity</TableHead></TableRow></TableHeader>
              <TableBody>
                {top.map((f) => (
                  <TableRow key={f.id} className="cursor-pointer" onClick={() => { window.location.hash = `view=findings&fid=${f.id}` }}>
                    <TableCell><a href={`#view=findings&fid=${f.id}`} className="block" aria-label={`Open ${f.service}, risk score ${f.score}`}><ScoreMeter score={f.score} severity={f.severity} /></a></TableCell>
                    <TableCell><div className="font-semibold">{f.service}</div><div className="text-muted-foreground">{f.rule_id}</div></TableCell>
                    <TableCell><code>{f.masked}</code></TableCell>
                    <TableCell><Tag value={f.severity} /></TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </Panel>
        <Panel title="Latest scans" note="Jump back into a recent scan." className="xl:col-span-5"
          action={<Button variant="outline" size="sm" render={<a href={hrefFor('history')} />}>History</Button>}>
          {scans.loading ? <Skeleton className="h-48 w-full" /> : recent.length === 0 ? (
            <p className="py-4 text-lg">No scans yet. Run one and it shows up here.</p>
          ) : (
            <ul className="grid divide-y-2 divide-border">
              {recent.map((s) => (
                <li key={s.id}>
                  <a href={hrefFor('scan', s.id)} className="hover:bg-muted flex items-center justify-between gap-3 px-1 py-2.5">
                    <span className="min-w-0"><span className="block truncate font-semibold">{s.root}</span><span className="text-muted-foreground block">{kindLabel(s.kind)}, {when(s.started)}</span></span>
                    <span className="flex shrink-0 items-center gap-2"><span className="num text-muted-foreground">{s.status === 'done' ? `${s.new_findings} new` : ''}</span><Tag value={s.status} /></span>
                  </a>
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </div>
    </div>
  )
}
