import { supabase, supabaseConfigured } from './supabase'
import type { Finding, Scan } from './api'

export { supabaseConfigured }
export const supabaseHost = (() => { try { return new URL(import.meta.env.VITE_SUPABASE_URL as string).host } catch { return '' } })()

export interface CloudScan {
  id: string
  local_id: number
  root: string
  kind: string
  status: string
  items: number
  new_findings: number
  started_at: string
  scan_findings: { count: number }[]
}
export interface CloudFinding {
  id: string
  service: string
  rule_id: string
  severity: 'critical' | 'high' | 'medium' | 'low'
  score: number
  confidence: number
  masked: string
  validation_status: string | null
  locations: { location: string; line?: number | null }[]
}

const SAVED_KEY = 'secretsentry.saved.v1'
export const scanKey = (s: Pick<Scan, 'root' | 'started'>) => `${s.root}|${new Date(s.started * 1000).toISOString()}`

function readSaved(): Set<string> {
  try { return new Set(JSON.parse(localStorage.getItem(SAVED_KEY) ?? '[]') as string[]) } catch { return new Set() }
}
function markSaved(key: string) {
  const s = readSaved(); s.add(key)
  try { localStorage.setItem(SAVED_KEY, JSON.stringify([...s].slice(-500))) } catch { /* storage unavailable */ }
}
export const isSaved = (s: Pick<Scan, 'root' | 'started'>) => readSaved().has(scanKey(s))

/** Copy a finished scan and its findings (masked values only) to Supabase. Safe to call twice. */
export async function saveScan(scan: Scan, findings: Finding[]): Promise<'saved' | 'exists'> {
  if (!supabaseConfigured) throw new Error('Supabase is not configured')
  const key = scanKey(scan)
  const { data, error } = await supabase.from('scans').insert({
    local_id: scan.id, root: scan.root, kind: scan.kind, status: scan.status, items: scan.items ?? 0,
    suppressed: scan.suppressed ?? 0, new_findings: scan.new_findings ?? 0,
    started_at: new Date(scan.started * 1000).toISOString(),
    finished_at: scan.finished ? new Date(scan.finished * 1000).toISOString() : null,
    error: scan.error ?? null,
  }).select('id').single()
  if (error) {
    if (error.code === '23505') { markSaved(key); return 'exists' }
    throw new Error(error.message)
  }
  const rows = findings.map((f) => ({
    scan_id: data.id, local_id: f.id, service: f.service, rule_id: f.rule_id, severity: f.severity, score: f.score,
    confidence: f.confidence, masked: f.masked, validation_status: f.status ?? null,
    locations: (f.locations ?? []).slice(0, 20).map((l) => ({ location: l.location, line: l.line ?? null })),
  }))
  for (let i = 0; i < rows.length; i += 200) {
    const { error: e2 } = await supabase.from('scan_findings').insert(rows.slice(i, i + 200))
    if (e2) throw new Error(e2.message)
  }
  markSaved(key)
  return 'saved'
}

export async function listCloudScans(): Promise<CloudScan[]> {
  const { data, error } = await supabase.from('scans')
    .select('id, local_id, root, kind, status, items, new_findings, started_at, scan_findings(count)')
    .order('started_at', { ascending: false }).limit(100)
  if (error) throw new Error(error.message)
  return (data ?? []) as CloudScan[]
}

export async function listCloudFindings(scanId: string): Promise<CloudFinding[]> {
  const { data, error } = await supabase.from('scan_findings')
    .select('id, service, rule_id, severity, score, confidence, masked, validation_status, locations')
    .eq('scan_id', scanId).order('score', { ascending: false })
  if (error) throw new Error(error.message)
  return (data ?? []) as CloudFinding[]
}

export async function pingCloud(): Promise<number> {
  const { count, error } = await supabase.from('scans').select('id', { count: 'exact', head: true })
  if (error) throw new Error(error.message)
  return count ?? 0
}
