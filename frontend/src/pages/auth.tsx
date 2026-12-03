import { useState, type FormEvent } from 'react'
import { ShieldCheckIcon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { api, type User } from '@/lib/api'

export function AuthPage({ onAuthed }: { onAuthed: (u: User) => void }) {
  const [mode, setMode] = useState<'login' | 'signup'>('login')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  async function submit(e: FormEvent) {
    e.preventDefault()
    setError(null); setBusy(true)
    try {
      const u = await (mode === 'login' ? api.login(email, password) : api.signup(email, password))
      onAuthed(u)
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err))
    } finally { setBusy(false) }
  }

  return (
    <div className="desk grid min-h-dvh place-items-center px-4 py-10">
      <div className="w-full max-w-md">
        <a href="#view=home" className="mb-6 flex items-center justify-center gap-2 text-xl font-semibold">
          <ShieldCheckIcon className="size-7" style={{ color: 'var(--coral)' }} aria-hidden="true" />SecretSentry
        </a>
        <form onSubmit={submit} className="stock grid gap-4 rounded-xl p-6 sm:p-8" aria-label={mode === 'login' ? 'Sign in' : 'Create account'}>
          <div>
            <h1 className="text-2xl">{mode === 'login' ? 'Sign in' : 'Create your account'}</h1>
            <p className="text-muted-foreground mt-1">{mode === 'login' ? 'Welcome back.' : 'Your connections and findings stay private to you.'}</p>
          </div>
          {error && <Alert variant="destructive"><AlertDescription>{error}</AlertDescription></Alert>}
          <div className="grid gap-1.5">
            <Label htmlFor="email" className="font-semibold">Email</Label>
            <Input id="email" type="email" value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="email" autoCapitalize="off" spellCheck={false} required />
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="password" className="font-semibold">Password</Label>
            <Input id="password" type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete={mode === 'login' ? 'current-password' : 'new-password'} minLength={8} required />
            {mode === 'signup' && <p className="text-muted-foreground text-sm">At least 8 characters.</p>}
          </div>
          <Button type="submit" disabled={busy} className="mt-1">{busy ? 'Please wait…' : mode === 'login' ? 'Sign in' : 'Create account'}</Button>
          <p className="text-muted-foreground text-center">
            {mode === 'login' ? 'No account yet? ' : 'Already have an account? '}
            <button type="button" className="text-foreground underline underline-offset-4" onClick={() => { setMode(mode === 'login' ? 'signup' : 'login'); setError(null) }}>
              {mode === 'login' ? 'Create one' : 'Sign in'}
            </button>
          </p>
        </form>
      </div>
    </div>
  )
}
