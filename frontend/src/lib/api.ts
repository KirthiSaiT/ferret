export type Severity = 'critical' | 'high' | 'medium' | 'low'
export const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low']
export const SEV_LABEL: Record<Severity, string> = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low' }

export interface Location { surface?: string; location: string; line?: number | null; in_history?: number }
export interface Finding {
  id: number
  score: number
  severity: Severity
  service: string
  rule_id: string
  masked: string
  confidence: number
  state: string
  status?: string
  first_seen?: number
  last_seen?: number
  location_count?: number
  locations?: Location[]
}
export interface Scan {
  id: number
  root: string
  kind: string
  status: 'running' | 'done' | 'failed' | string
  started: number
  finished?: number | null
  items: number
  new_findings: number
  error?: string | null
  detail?: string | null
  suppressed?: number | null
}
export interface Stats { total: number; open_active: number; open_by_severity: Record<string, number> }
export type ConnType = 'slack' | 'registry' | 'github'
export interface Connection {
  id: number
  type: ConnType
  label: string
  host: string
  username: string
  masked: string
  status: string
  detail: string
  created: number
  last_used: number
}
export interface NewConnection { type: ConnType; label: string; secret: string; host?: string; username?: string }
export interface User { id: number; email: string }
export interface FindingDetail extends Finding {
  locations: Location[]
  timeline: { ts: number; type: string; detail: string }[]
}

async function j<T>(url: string, init?: RequestInit): Promise<T> {
  const r = await fetch(url, init)
  const body = await r.json().catch(() => ({}))
  if (!r.ok) throw new Error((body as { detail?: string }).detail ?? String(r.status))
  return body as T
}

export const api = {
  scans: (limit = 100) => j<Scan[]>(`/scans?limit=${limit}`),
  scan: (id: number | string) => j<Scan>(`/scans/${id}`),
  scanFindings: (id: number | string) => j<Finding[]>(`/scans/${id}/findings`),
  findings: () => j<Finding[]>('/findings?state=open'),
  finding: (id: number) => j<FindingDetail>(`/findings/${id}`),
  stats: () => j<Stats>('/stats'),
  startScan: (path: string, kind: string, connectionId?: number | null) =>
    j<{ scan_id: number }>('/scans', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ path, kind, ...(connectionId ? { connection_id: connectionId } : {}) }) }),
  remediate: (id: number) => j<{ ok: boolean }>(`/findings/${id}/remediate`, { method: 'POST' }),
  me: () => j<User>('/auth/me'),
  login: (email: string, password: string) =>
    j<User>('/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email, password }) }),
  signup: (email: string, password: string) =>
    j<User>('/auth/signup', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email, password }) }),
  logout: () => j<unknown>('/auth/logout', { method: 'POST' }),
  connections: () => j<Connection[]>('/connections'),
  addConnection: (c: NewConnection) =>
    j<Connection>('/connections', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(c) }),
  testConnection: (id: number) => j<Connection>(`/connections/${id}/test`, { method: 'POST' }),
  deleteConnection: (id: number) => j<unknown>(`/connections/${id}`, { method: 'DELETE' }),
}

export const KINDS: { value: string; label: string; placeholder: string; hint: string }[] = [
  { value: 'registry', label: 'Container image (from registry)', placeholder: 'e.g. nginx:1.27 or ghcr.io/org/app:tag', hint: 'Any public image works, like alpine or ghcr.io/owner/app:latest. Private images need registry credentials on the server.' },
  { value: 'devops', label: 'DevOps repo folder (CI/CD, IaC, k8s, Docker)', placeholder: 'Path to a folder', hint: "Must be inside the server’s scan root. Checks pipelines, Dockerfiles, Terraform, Kubernetes manifests, .npmrc, .env files and git history." },
  { value: 'docker', label: 'Docker image file (docker save .tar)', placeholder: 'Path to an image .tar', hint: 'Path to a file made with docker save image -o image.tar.' },
  { value: 'filesystem', label: 'Code folder (+ git history)', placeholder: 'Path to a folder', hint: "A folder inside the server’s scan root. Git history is included." },
  { value: 'ci-logs', label: 'CI log folder', placeholder: 'Path to a folder', hint: "A folder of CI logs inside the server’s scan root." },
  { value: 'slack-live', label: 'Slack workspace (channels or *)', placeholder: '* or channel names', hint: 'Channel names separated by commas, or * for all. Needs SECRETSENTRY_SLACK_TOKEN on the server.' },
  { value: 'slack', label: 'Slack export folder', placeholder: 'Path to a folder', hint: "An unzipped Slack export inside the server’s scan root." },
  { value: 'jira', label: 'Jira export file', placeholder: 'Path to a file', hint: "A Jira export file inside the server’s scan root." },
  { value: 'archive', label: 'Package file (.tgz / .whl / .zip)', placeholder: 'Path to a package file', hint: 'Path to an npm or PyPI package file.' },
]
export const kindLabel = (k?: string) => KINDS.find((x) => x.value === k)?.label ?? k ?? ''

export function when(t?: number | null) {
  return t ? new Date(t * 1000).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }) : ''
}
