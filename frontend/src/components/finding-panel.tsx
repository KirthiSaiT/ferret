import { useState } from 'react'
import { toast } from 'sonner'
import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle } from '@/components/ui/alert-dialog'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Tag, ScoreMeter } from '@/components/severity'
import { api, when, type Finding } from '@/lib/api'
import { useAsync } from '@/lib/useAsync'

/** The selected finding, shown beside the list instead of in a drawer. */
export function FindingPanel({ finding, onRemediated }: { finding: Finding; onRemediated: (id: number) => void }) {
  const [confirm, setConfirm] = useState(false)
  const [busy, setBusy] = useState(false)
  const detail = useAsync(() => api.finding(finding.id), [finding.id])
  const d = detail.data
  const locs = (finding.locations?.length ? finding.locations : d?.locations) ?? []

  async function remediate() {
    setBusy(true)
    try {
      await api.remediate(finding.id)
      toast.success('Marked as remediated', { description: `${finding.service} left the open list.` })
      setConfirm(false)
      onRemediated(finding.id)
    } catch (e) {
      toast.error('Could not update the finding', { description: e instanceof Error ? e.message : String(e) })
    } finally {
      setBusy(false)
    }
  }

  return (
    <section className="box rise" aria-label={`Details for ${finding.service}`}>
      <header className="box-head grid gap-1 p-4">
        <div className="flex flex-wrap items-center gap-2"><Tag value={finding.severity} /><span className="text-muted-foreground">{finding.rule_id}</span></div>
        <h2 className="text-2xl">{finding.service}</h2>
        <code className="bg-muted w-fit max-w-full px-2 py-1 text-base break-all">{finding.masked}</code>
      </header>
      <div className="grid gap-5 p-4">
        <dl className="grid grid-cols-3 gap-4">
          <div className="grid gap-1"><dt className="text-muted-foreground">Risk score</dt><dd><ScoreMeter score={finding.score} severity={finding.severity} /></dd></div>
          <div className="grid gap-1"><dt className="text-muted-foreground">Confidence</dt><dd className="num text-base font-bold">{Math.round(finding.confidence * 100)}%</dd></div>
          <div className="grid gap-1"><dt className="text-muted-foreground">Validation</dt><dd className="text-base font-bold capitalize">{finding.status ?? 'unknown'}</dd></div>
        </dl>

        <div className="grid gap-2 border-t-2 pt-4">
          <h3 className="text-lg">Where we found it</h3>
          {detail.loading && !locs.length ? <Skeleton className="h-6 w-full" /> : locs.length ? (
            <ul className="grid gap-1">{locs.map((l, i) => (
              <li key={i}><code className="break-all">{l.location}</code>{l.line ? <span className="text-muted-foreground"> line {l.line}</span> : null}</li>
            ))}</ul>
          ) : <p className="text-muted-foreground">No locations recorded.</p>}
        </div>

        <div className="grid gap-2 border-t-2 pt-4">
          <h3 className="text-lg">History</h3>
          {detail.error ? <Alert variant="destructive"><AlertDescription>Could not load details: {detail.error}</AlertDescription></Alert>
            : detail.loading ? <Skeleton className="h-16 w-full" />
            : d && d.timeline.length ? (
              <ol className="grid gap-3 border-l-2 border-foreground pl-4">{d.timeline.map((e, i) => (
                <li key={i} className="grid">
                  <span className="font-semibold capitalize">{e.type.replace(/_/g, ' ')}</span>
                  <span className="text-muted-foreground">{e.detail}</span>
                  <span className="num text-muted-foreground">{when(e.ts)}</span>
                </li>
              ))}</ol>
            ) : <p className="text-muted-foreground">No events yet.</p>}
        </div>

        <div className="border-t-2 pt-4"><Button onClick={() => setConfirm(true)}>Mark as remediated</Button></div>
      </div>

      <AlertDialog open={confirm} onOpenChange={setConfirm}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Mark this finding as remediated?</AlertDialogTitle>
            <AlertDialogDescription>It leaves your open list and the change is logged. Rotate the credential first if you haven’t already.</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={busy}>Cancel</AlertDialogCancel>
            <AlertDialogAction disabled={busy} onClick={(e) => { e.preventDefault(); void remediate() }}>Confirm</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </section>
  )
}
