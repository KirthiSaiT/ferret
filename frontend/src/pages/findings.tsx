import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { FindingsWorkspace } from '@/components/findings-workspace'
import { api } from '@/lib/api'
import { hrefFor } from '@/lib/route'
import { useAsync } from '@/lib/useAsync'

export function FindingsPage({ version, onChanged }: { version: number; onChanged: () => void }) {
  const list = useAsync(api.findings, [version], 15000)
  const stats = useAsync(api.stats, [version], 15000)

  if (list.error) return <Alert variant="destructive"><AlertDescription>Could not load findings: {list.error}</AlertDescription></Alert>
  if (list.loading && !list.data) return <div className="grid gap-4"><Skeleton className="h-14 w-full" /><Skeleton className="h-96 w-full" /></div>
  const data = list.data ?? []
  if (!data.length) {
    return (
      <div className="box grid justify-items-start gap-3 p-6">
        <h2 className="text-2xl">Nothing to fix</h2>
        <p className="max-w-prose text-lg">No open findings right now. Run a scan to check something new.</p>
        <Button render={<a href={hrefFor('scan')} />}>Start a scan</Button>
      </div>
    )
  }
  const active = stats.data?.open_active ?? 0
  return (
    <div className="grid gap-3">
      <p className="text-lg"><span className="num font-bold">{data.length}</span> open of <span className="num font-bold">{stats.data?.total ?? data.length}</span> tracked. {active ? `${active} confirmed active.` : 'None confirmed active yet.'}</p>
      <FindingsWorkspace findings={data} onChanged={onChanged} hashBase={{ view: 'findings' }} />
    </div>
  )
}
