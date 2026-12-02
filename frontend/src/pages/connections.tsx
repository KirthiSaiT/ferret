import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import {
  ContainerIcon, GitBranchIcon, MessagesSquareIcon, PlugIcon, RefreshCwIcon, Trash2Icon, PlusIcon,
} from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle, AlertDialogTrigger } from '@/components/ui/alert-dialog'
import { api, when, type Connection, type ConnType } from '@/lib/api'
import { useAsync } from '@/lib/useAsync'
import { cn } from '@/lib/utils'

const TYPES: { value: ConnType; label: string; icon: typeof PlugIcon; secretLabel: string; hint: string; host?: boolean }[] = [
  { value: 'slack', label: 'Slack workspace', icon: MessagesSquareIcon, secretLabel: 'Bot or user token',
    hint: 'A token starting xoxb- or xoxp- with channels:read and channels:history. Validated read-only with auth.test.' },
  { value: 'registry', label: 'Container registry', icon: ContainerIcon, secretLabel: 'Password or access token', host: true,
    hint: 'Host, username and a pull token (e.g. a Docker Hub or GHCR access token). Used only to pull image layers.' },
  { value: 'github', label: 'GitHub account', icon: GitBranchIcon, secretLabel: 'Personal access token',
    hint: 'A read-only PAT. Validated with GET /user; its scopes set the reach of findings.' },
]
const typeMeta = (t: ConnType) => TYPES.find((x) => x.value === t) ?? TYPES[0]

function StatusPill({ status }: { status: string }) {
  const tone = status === 'active' ? 'bg-ok-bg text-ok'
    : status === 'invalid' || status === 'revoked' ? 'bg-sev-critical-bg text-sev-critical'
      : 'bg-muted text-muted-foreground'
  const label = status === 'active' ? 'Active' : status === 'invalid' || status === 'revoked' ? 'Invalid' : 'Unknown'
  return <span className={cn('rounded-full px-2.5 py-0.5 text-sm font-medium', tone)}>{label}</span>
}

function AddConnection({ onAdded }: { onAdded: () => void }) {
  const [open, setOpen] = useState(false)
  const [type, setType] = useState<ConnType>('slack')
  const [label, setLabel] = useState('')
  const [host, setHost] = useState('')
  const [username, setUsername] = useState('')
  const [secret, setSecret] = useState('')
  const [busy, setBusy] = useState(false)
  const meta = typeMeta(type)

  function reset() { setLabel(''); setHost(''); setUsername(''); setSecret('') }

  async function submit(e: FormEvent) {
    e.preventDefault()
    if (!secret.trim()) return
    setBusy(true)
    try {
      const c = await api.addConnection({ type, label: label.trim(), secret: secret.trim(), host: host.trim(), username: username.trim() })
      toast.success(`Connected ${meta.label.toLowerCase()}`, { description: c.status === 'active' ? 'Validated — ready to scan.' : `Saved, but validation says: ${c.status}.` })
      reset(); setOpen(false); onAdded()
    } catch (err) {
      toast.error('Could not add the connection', { description: err instanceof Error ? err.message : String(err) })
    } finally { setBusy(false) }
  }

  if (!open) {
    return <Button onClick={() => setOpen(true)}><PlusIcon data-icon="inline-start" />Add a connection</Button>
  }
  return (
    <form onSubmit={submit} className="box grid gap-4 p-5" aria-label="Add a connection">
      <div className="grid items-end gap-3 sm:grid-cols-2">
        <div className="grid gap-1.5">
          <Label htmlFor="ctype" className="font-semibold">Account type</Label>
          <Select value={type} onValueChange={(v) => v && setType(v as ConnType)} items={TYPES.map((t) => ({ value: t.value, label: t.label }))}>
            <SelectTrigger id="ctype" className="w-full"><SelectValue /></SelectTrigger>
            <SelectContent>{TYPES.map((t) => <SelectItem key={t.value} value={t.value}>{t.label}</SelectItem>)}</SelectContent>
          </Select>
        </div>
        <div className="grid gap-1.5">
          <Label htmlFor="clabel" className="font-semibold">Label <span className="text-muted-foreground font-normal">(optional)</span></Label>
          <Input id="clabel" value={label} onChange={(e) => setLabel(e.target.value)} placeholder={`My ${meta.label.toLowerCase()}`} autoComplete="off" />
        </div>
      </div>
      {meta.host && (
        <div className="grid items-end gap-3 sm:grid-cols-2">
          <div className="grid gap-1.5">
            <Label htmlFor="chost" className="font-semibold">Registry host</Label>
            <Input id="chost" value={host} onChange={(e) => setHost(e.target.value)} placeholder="ghcr.io or registry-1.docker.io" autoComplete="off" autoCapitalize="off" spellCheck={false} />
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="cuser" className="font-semibold">Username</Label>
            <Input id="cuser" value={username} onChange={(e) => setUsername(e.target.value)} placeholder="registry username" autoComplete="off" autoCapitalize="off" spellCheck={false} />
          </div>
        </div>
      )}
      <div className="grid gap-1.5">
        <Label htmlFor="csecret" className="font-semibold">{meta.secretLabel}</Label>
        <Input id="csecret" type="password" value={secret} onChange={(e) => setSecret(e.target.value)} placeholder="Paste it here" autoComplete="off" autoCapitalize="off" spellCheck={false} required />
        <p className="text-muted-foreground">{meta.hint} Stored encrypted; we never show it again.</p>
      </div>
      <div className="flex gap-2">
        <Button type="submit" disabled={busy || !secret.trim()}>{busy ? 'Validating…' : 'Connect'}</Button>
        <Button type="button" variant="outline" onClick={() => { reset(); setOpen(false) }}>Cancel</Button>
      </div>
    </form>
  )
}

function Row({ c, onChanged }: { c: Connection; onChanged: () => void }) {
  const [busy, setBusy] = useState(false)
  const meta = typeMeta(c.type)
  async function test() {
    setBusy(true)
    try { const r = await api.testConnection(c.id); toast(r.status === 'active' ? 'Still active' : `Now reports: ${r.status}`); onChanged() }
    catch (e) { toast.error('Test failed', { description: e instanceof Error ? e.message : String(e) }) }
    finally { setBusy(false) }
  }
  async function remove() {
    try { await api.deleteConnection(c.id); toast('Connection removed'); onChanged() }
    catch (e) { toast.error('Could not remove', { description: e instanceof Error ? e.message : String(e) }) }
  }
  return (
    <li className="flex flex-wrap items-center gap-x-4 gap-y-2 px-4 py-3.5">
      <meta.icon className="text-muted-foreground size-5 shrink-0" aria-hidden="true" />
      <div className="min-w-0 grow">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-semibold">{c.label || meta.label}</span>
          <StatusPill status={c.status} />
        </div>
        <div className="text-muted-foreground num text-sm">
          {meta.label}{c.host ? ` · ${c.host}` : ''}{c.username ? ` · ${c.username}` : ''} · {c.masked} · added {when(c.created)}
        </div>
      </div>
      <Button type="button" variant="outline" size="sm" onClick={test} disabled={busy}><RefreshCwIcon data-icon="inline-start" />{busy ? 'Testing…' : 'Test'}</Button>
      <AlertDialog>
        <AlertDialogTrigger render={<Button type="button" variant="outline" size="sm" aria-label={`Remove ${c.label || meta.label}`}><Trash2Icon data-icon="inline-start" />Remove</Button>} />
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Remove this connection?</AlertDialogTitle>
            <AlertDialogDescription>SecretSentry will forget the stored credential. Past scan results stay. You can reconnect anytime.</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Keep it</AlertDialogCancel>
            <AlertDialogAction onClick={remove}>Remove</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </li>
  )
}

export function ConnectionsPage() {
  const [version, setVersion] = useState(0)
  const list = useAsync(api.connections, [version])
  const bump = () => setVersion((v) => v + 1)
  const conns = list.data ?? []

  return (
    <div className="grid max-w-5xl gap-4">
      {list.error && <Alert variant="destructive"><AlertDescription>Could not load connections: {list.error}</AlertDescription></Alert>}
      <AddConnection onAdded={bump} />
      <section className="box">
        <header className="box-head flex flex-wrap items-center justify-between gap-2 px-4 py-3">
          <div><h2 className="text-lg">Your connections</h2><p className="text-muted-foreground">Accounts SecretSentry can scan on your behalf.</p></div>
          <span className="text-muted-foreground num text-sm">{conns.length} connected</span>
        </header>
        {list.loading ? (
          <div className="p-4"><Skeleton className="h-24 w-full" /></div>
        ) : conns.length === 0 ? (
          <div className="grid justify-items-start gap-2 p-6">
            <PlugIcon className="text-muted-foreground size-7" aria-hidden="true" />
            <p className="text-lg">No connections yet.</p>
            <p className="text-muted-foreground max-w-prose">Add your Slack workspace or a container registry above, then pick it on the New scan page to scan your own account — the token is validated read-only and stored encrypted.</p>
          </div>
        ) : (
          <ul className="divide-border grid divide-y">{conns.map((c) => <Row key={c.id} c={c} onChanged={bump} />)}</ul>
        )}
      </section>
    </div>
  )
}
