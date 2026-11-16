import { useEffect, useMemo, useRef, useState, type KeyboardEvent } from 'react'
import { ArrowDownIcon, ArrowUpIcon, ArrowUpDownIcon, ChevronLeftIcon, ChevronRightIcon, SearchIcon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { InputGroup, InputGroupAddon, InputGroupInput } from '@/components/ui/input-group'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Tag, ScoreMeter } from '@/components/severity'
import { FindingPanel } from '@/components/finding-panel'
import { SEVERITIES, SEV_LABEL, type Finding, type Severity } from '@/lib/api'
import { usePrefs } from '@/lib/prefs'
import { replaceHash } from '@/lib/route'
import { cn } from '@/lib/utils'

type SortKey = 'score' | 'confidence' | 'service' | 'location'
const firstLoc = (f: Finding) => f.locations?.[0]?.location ?? ''
const PAGE_SIZES = [10, 25, 50, 100]

/** A ranked list of findings with the selected one open beside it. */
export function FindingsWorkspace({ findings, hashBase, onChanged }: { findings: Finding[]; hashBase: Record<string, string | undefined>; onChanged: () => void }) {
  const { prefs } = usePrefs()
  const initial = useMemo(() => new URLSearchParams(window.location.hash.slice(1)), [])
  const defaultSev = useMemo(() => SEVERITIES.slice(0, SEVERITIES.indexOf(prefs.minSev) + 1), [prefs.minSev])
  const [sev, setSev] = useState<Severity[]>(() => initial.has('sev') ? (initial.get('sev') ?? '').split(',').filter((x): x is Severity => SEVERITIES.includes(x as Severity)) : defaultSev)
  const [q, setQ] = useState(initial.get('q') ?? '')
  const [sort, setSort] = useState<SortKey>((initial.get('sort') as SortKey) || 'score')
  const [dir, setDir] = useState<'asc' | 'desc'>(initial.get('dir') === 'asc' ? 'asc' : 'desc')
  const [page, setPage] = useState(0)
  const [pageSize, setPageSize] = useState(Math.max(prefs.pageSize, 25))
  const [selId, setSelId] = useState<number | null>(initial.get('fid') ? Number(initial.get('fid')) : null)
  const listRef = useRef<HTMLDivElement>(null)

  const open = useMemo(() => findings.filter((f) => f.state === 'open'), [findings])
  const count = (s: Severity) => open.filter((f) => f.severity === s).length

  const rows = useMemo(() => {
    const term = q.trim().toLowerCase()
    const list = open.filter((f) => {
      if (SEVERITIES.includes(f.severity) && !sev.includes(f.severity)) return false
      if (!term) return true
      return [f.service, f.rule_id, f.masked, ...(f.locations ?? []).map((l) => l.location)].some((v) => String(v ?? '').toLowerCase().includes(term))
    })
    const val = (f: Finding): number | string => sort === 'score' ? f.score : sort === 'confidence' ? f.confidence : sort === 'service' ? f.service : firstLoc(f)
    list.sort((a, b) => {
      const x = val(a), y = val(b)
      const c = typeof x === 'number' && typeof y === 'number' ? x - y : String(x).localeCompare(String(y))
      return dir === 'asc' ? c : -c
    })
    return list
  }, [open, sev, q, sort, dir])

  const pages = Math.max(1, Math.ceil(rows.length / pageSize))
  const cur = Math.min(page, pages - 1)
  const slice = rows.slice(cur * pageSize, cur * pageSize + pageSize)
  // The selected finding is always one that is visible; fall back to the top row.
  const selected = rows.find((f) => f.id === selId) ?? slice[0] ?? null

  useEffect(() => { setPage(0) }, [sev, q, sort, dir, pageSize])
  useEffect(() => {
    const same = sev.length === defaultSev.length && sev.every((s) => defaultSev.includes(s))
    replaceHash({ ...hashBase, sev: same ? undefined : sev.join(','), q: q || undefined, sort: sort === 'score' ? undefined : sort, dir: dir === 'asc' ? 'asc' : undefined, fid: selected ? String(selected.id) : undefined })
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sev, q, sort, dir, defaultSev, selected?.id, JSON.stringify(hashBase)])

  function sortBy(k: SortKey) {
    if (sort === k) setDir((d) => (d === 'asc' ? 'desc' : 'asc'))
    else { setSort(k); setDir(k === 'score' || k === 'confidence' ? 'desc' : 'asc') }
  }
  function onKey(e: KeyboardEvent) {
    if ((e.key !== 'ArrowDown' && e.key !== 'ArrowUp') || !slice.length) return
    const t = e.target as HTMLElement
    if (t.closest('input,select,textarea,[role=combobox]')) return
    e.preventDefault()
    const i = Math.max(0, slice.findIndex((f) => f.id === selected?.id))
    const next = slice[Math.min(slice.length - 1, Math.max(0, i + (e.key === 'ArrowDown' ? 1 : -1)))]
    setSelId(next.id)
    listRef.current?.querySelector<HTMLElement>(`[data-row="${next.id}"] button`)?.focus()
  }

  const heads: { k: SortKey; label: string }[] = [{ k: 'score', label: 'Risk' }, { k: 'service', label: 'Credential type' }, { k: 'location', label: 'Location' }]
  const compact = prefs.density === 'compact'

  return (
    <div className="grid gap-4" onKeyDown={onKey}>
      <div className="flex flex-wrap items-stretch gap-3">
        <div className="box flex flex-wrap divide-x-2 divide-foreground" role="group" aria-label="Filter by severity">
          {SEVERITIES.map((s) => {
            const on = sev.includes(s)
            return (
              <button key={s} type="button" aria-pressed={on} onClick={() => setSev((c) => (on ? c.filter((x) => x !== s) : [...c, s]))}
                className={cn('flex min-h-11 items-center gap-2 px-4 text-base font-semibold transition-colors hover:bg-muted focus-visible:outline-3 focus-visible:-outline-offset-3', on ? 'bg-primary text-primary-foreground hover:bg-primary/90' : 'bg-card')}>
                {SEV_LABEL[s]} <span className="num font-bold">{count(s)}</span>
              </button>
            )
          })}
        </div>
        <InputGroup className="max-w-md min-w-56 flex-1">
          <InputGroupAddon><SearchIcon aria-hidden="true" /></InputGroupAddon>
          <InputGroupInput type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search type, rule or location" aria-label="Search findings" />
        </InputGroup>
        <p className="text-muted-foreground ml-auto self-center text-base" aria-live="polite">{rows.length === open.length ? `${open.length} open` : `${rows.length} of ${open.length} open match`}</p>
      </div>

      {rows.length === 0 ? (
        <div className="box grid justify-items-start gap-3 p-6">
          <p className="max-w-prose text-lg">Nothing matches those filters.</p>
          <Button variant="outline" onClick={() => { setSev([...SEVERITIES]); setQ('') }}>Clear filters</Button>
        </div>
      ) : (
        <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,1.35fr)_minmax(24rem,1fr)]">
          <div ref={listRef} className="box rise min-w-0">
            <Table>
              <TableHeader>
                <TableRow>
                  {heads.map((h) => {
                    const Icon = sort !== h.k ? ArrowUpDownIcon : dir === 'asc' ? ArrowUpIcon : ArrowDownIcon
                    return (
                      <TableHead key={h.k} aria-sort={sort === h.k ? (dir === 'asc' ? 'ascending' : 'descending') : 'none'}>
                        <button type="button" onClick={() => sortBy(h.k)} className="-ml-1 inline-flex min-h-9 items-center gap-1 px-1 font-semibold hover:underline">{h.label}<Icon className={cn('size-4', sort !== h.k && 'text-muted-foreground')} aria-hidden="true" /></button>
                      </TableHead>
                    )
                  })}
                  <TableHead>Severity</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {slice.map((f) => {
                  const on = f.id === selected?.id
                  const loc = firstLoc(f)
                  return (
                    <TableRow key={f.id} data-row={f.id} aria-selected={on} onClick={() => setSelId(f.id)}
                      className={cn('cursor-pointer', on && 'bg-primary/10 shadow-[inset_4px_0_0_var(--primary)] hover:bg-primary/10')}>
                      <TableCell className={compact ? 'py-1.5' : 'py-2.5'}>
                        <button type="button" onClick={() => setSelId(f.id)} className="text-left" aria-label={`Select ${f.service}, risk score ${f.score}, ${f.severity}`}><ScoreMeter score={f.score} severity={f.severity} /></button>
                      </TableCell>
                      <TableCell><div className="font-semibold">{f.service}</div><div className="text-muted-foreground">{f.rule_id}</div></TableCell>
                      <TableCell className="max-w-64">{loc ? <code className="break-all">{loc.length > 60 ? `…${loc.slice(-58)}` : loc}</code> : <span className="text-muted-foreground">{f.location_count ?? 1} location{(f.location_count ?? 1) > 1 ? 's' : ''}</span>}</TableCell>
                      <TableCell><Tag value={f.severity} /></TableCell>
                    </TableRow>
                  )
                })}
              </TableBody>
            </Table>
            <div className="flex flex-wrap items-center justify-between gap-3 border-t-2 border-foreground p-3">
              <div className="flex items-center gap-2">
                <span className="text-muted-foreground">Rows</span>
                <Select value={String(pageSize)} onValueChange={(v) => v && setPageSize(Number(v))} items={PAGE_SIZES.map((n) => ({ value: String(n), label: String(n) }))}>
                  <SelectTrigger size="sm" aria-label="Rows per page"><SelectValue /></SelectTrigger>
                  <SelectContent>{PAGE_SIZES.map((n) => <SelectItem key={n} value={String(n)}>{n}</SelectItem>)}</SelectContent>
                </Select>
              </div>
              <div className="flex items-center gap-2">
                <span className="num text-muted-foreground">Page {cur + 1} of {pages}</span>
                <Button variant="outline" size="icon-sm" disabled={cur === 0} onClick={() => setPage(cur - 1)} aria-label="Previous page"><ChevronLeftIcon /></Button>
                <Button variant="outline" size="icon-sm" disabled={cur >= pages - 1} onClick={() => setPage(cur + 1)} aria-label="Next page"><ChevronRightIcon /></Button>
              </div>
            </div>
          </div>
          <div className="min-w-0 xl:sticky xl:top-4">
            {selected && <FindingPanel key={selected.id} finding={selected} onRemediated={onChanged} />}
          </div>
        </div>
      )}
    </div>
  )
}
