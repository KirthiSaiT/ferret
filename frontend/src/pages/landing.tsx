import { useEffect, useRef, useState, type ReactNode } from 'react'
import {
  GitBranchIcon, ContainerIcon, WorkflowIcon, MessagesSquareIcon, TicketIcon, ScrollTextIcon,
  ShieldCheckIcon, ArrowRightIcon, TerminalIcon, DatabaseIcon, GaugeIcon, ScanSearchIcon,
} from 'lucide-react'
import { hrefFor } from '@/lib/route'

/* The landing homepage. Coral theme, Bento Grid shape, Stage hero.
   Signature: the scan catching a live AWS key in a config file and pressing its
   blast-radius score into the stock, played once. */

function useInView<T extends HTMLElement>() {
  const ref = useRef<T>(null)
  const [seen, setSeen] = useState(false)
  useEffect(() => {
    const el = ref.current
    if (!el || seen) return
    const io = new IntersectionObserver(([e]) => { if (e.isIntersecting) { setSeen(true); io.disconnect() } }, { threshold: 0.2 })
    io.observe(el)
    return () => io.disconnect()
  }, [seen])
  return { ref, seen }
}

function Nav() {
  return (
    <nav aria-label="Primary" className="fixed inset-x-0 top-4 z-50 flex justify-center px-4">
      <div className="stock flex w-full max-w-4xl items-center gap-3 rounded-full px-3 py-2 pl-5">
        <a href="#top" className="flex items-center gap-2 font-semibold tracking-tight" aria-label="SecretSentry home">
          <ShieldCheckIcon className="size-5 text-[var(--coral)]" aria-hidden="true" />SecretSentry
        </a>
        <div className="text-muted-foreground mx-auto hidden items-center gap-6 text-[0.95rem] sm:flex">
          <a href="#surfaces" className="hover:text-foreground underline-offset-4 hover:underline">Surfaces</a>
          <a href="#score" className="hover:text-foreground underline-offset-4 hover:underline">Blast radius</a>
          <a href="#how" className="hover:text-foreground underline-offset-4 hover:underline">How it works</a>
        </div>
        <a href={hrefFor('scan')} className="btn-ink ml-auto inline-flex h-11 items-center px-4 font-medium sm:ml-0">Start scanning</a>
      </div>
    </nav>
  )
}

/* the animated desk scene — the one move the page is remembered by */
function HeroScene() {
  const lines = [
    { k: 'AWS_REGION', v: 'us-east-1' },
    { k: 'DATABASE_URL', v: 'postgres://app:…@db' },
    { k: 'AWS_SECRET_ACCESS_KEY', v: 'wJalrXUtnFEMI/K7MD…', hit: true },
    { k: 'LOG_LEVEL', v: 'info' },
  ]
  return (
    <div className="desk play relative mx-auto grid aspect-[4/3] w-full max-w-xl place-items-center overflow-hidden rounded-2xl p-6 sm:p-10">
      {/* the config file on the desk */}
      <div className="a-sheet stock relative w-full max-w-sm rounded-lg p-5">
        <div className="text-muted-foreground mb-3 flex items-center gap-2 text-sm">
          <ScrollTextIcon className="size-4" aria-hidden="true" /><span className="fig">deploy/.env</span>
        </div>
        <div className="grid gap-1.5 text-[0.82rem]">
          {lines.map((l) => (
            <div key={l.k} className={`fig flex gap-2 rounded px-1.5 py-1 ${l.hit ? 'a-hit' : ''}`}>
              <span className="text-muted-foreground">{l.k}</span>
              <span className="truncate" style={l.hit ? { color: 'var(--sev-critical)' } : undefined}>={l.v}</span>
            </div>
          ))}
        </div>
        {/* scan sweep */}
        <div className="a-scan pointer-events-none absolute inset-x-4 top-14 h-9 rounded"
             style={{ background: 'linear-gradient(var(--coral-ink), transparent)', opacity: 0.35 }} aria-hidden="true" />
      </div>
      {/* the finding it produces, risk pressed in */}
      <div className="a-card stock absolute right-4 bottom-4 w-60 rounded-lg p-4 sm:right-8 sm:bottom-8">
        <div className="flex items-start justify-between">
          <div>
            <div className="font-semibold">AWS</div>
            <div className="text-muted-foreground fig text-sm">live · admin</div>
          </div>
          <div className="press text-2xl">Critical</div>
        </div>
        <div className="mt-3 flex items-end gap-2">
          <span className="fig text-5xl leading-none font-semibold" style={{ color: 'var(--sev-critical)' }}>92</span>
          <span className="text-muted-foreground mb-1 text-sm">blast radius</span>
        </div>
      </div>
    </div>
  )
}

function Hero() {
  return (
    <header id="top" className="desk relative isolate">
      <Nav />
      <div className="mx-auto grid max-w-[1200px] items-center gap-10 px-6 pt-32 pb-16 lg:grid-cols-2 lg:gap-8 lg:pt-40 lg:pb-24">
        <div className="max-w-xl">
          <h1 className="text-[clamp(2.6rem,5.5vw+1rem,4.5rem)] leading-[1.02]">Find the keys you've already leaked.</h1>
          <p className="text-muted-foreground mt-5 max-w-md text-lg">
            SecretSentry scans your code, images and chat, then ranks every live credential by blast radius — riskiest first.
          </p>
          <div className="mt-8 flex flex-wrap items-center gap-3">
            <a href={hrefFor('scan')} className="btn-ink inline-flex h-12 items-center gap-2 px-6 text-base font-medium">
              <ScanSearchIcon className="size-5" aria-hidden="true" />Start scanning
            </a>
            <a href={hrefFor('findings')} className="btn-card inline-flex h-12 items-center px-6 text-base font-medium">See a finding</a>
          </div>
          <p className="text-muted-foreground fig mt-6 text-sm">Read-only validation · open source · 96 tests pass</p>
        </div>
        <HeroScene />
      </div>
    </header>
  )
}

function Section({ id, children }: { id?: string; children: ReactNode }) {
  const { ref, seen } = useInView<HTMLElement>()
  return <section id={id} ref={ref} className={`mx-auto max-w-[1200px] px-6 py-16 sm:py-24 ${seen ? 'reveal' : ''}`}>{children}</section>
}

const SURFACES = [
  { icon: GitBranchIcon, t: 'Repos & git history', d: 'Deleted from HEAD still lives in an old commit. We read the whole history.' },
  { icon: ContainerIcon, t: 'Docker images & layers', d: 'Every layer scanned apart, so a secret removed in a later layer is still caught.' },
  { icon: WorkflowIcon, t: 'CI/CD & IaC', d: 'GitHub Actions, GitLab CI, Terraform, Helm, k8s Secrets, .npmrc, kubeconfig.' },
  { icon: MessagesSquareIcon, t: 'Slack', d: 'Channel history, live over the API or from an export. Collaboration is a blind spot.' },
  { icon: TicketIcon, t: 'Jira', d: 'Summaries, descriptions and comments where credentials get pasted for a teammate.' },
  { icon: ScrollTextIcon, t: 'CI logs & archives', d: 'Build logs, npm and PyPI tarballs, wheels and jars.' },
]

function Surfaces() {
  return (
    <Section id="surfaces">
      <div className="max-w-2xl">
        <h2 className="text-[clamp(2rem,3vw+1rem,3rem)]">One scanner, every place a secret leaks.</h2>
        <p className="text-muted-foreground mt-4 text-lg">Most scanners read code only. Secrets don't stay there.</p>
      </div>
      <div className="mt-12 grid gap-5 sm:grid-cols-2 lg:grid-cols-3">
        {SURFACES.map((s) => (
          <div key={s.t} className="stock rounded-xl p-6">
            <s.icon className="size-6 text-[var(--coral)]" aria-hidden="true" />
            <h3 className="mt-4 text-lg font-semibold">{s.t}</h3>
            <p className="text-muted-foreground mt-2 text-[0.95rem]">{s.d}</p>
          </div>
        ))}
      </div>
    </Section>
  )
}

function BeforeAfter() {
  return (
    <Section>
      <div className="grid items-stretch gap-6 lg:grid-cols-2">
        <div className="max-w-md self-center">
          <h2 className="text-[clamp(2rem,3vw+1rem,3rem)]">“Found” is not an answer.</h2>
          <p className="text-muted-foreground mt-4 text-lg">
            A match tells you a string looks like a key. It doesn't tell you if the key still works, or what it can reach.
            SecretSentry checks — read-only — and scores the blast radius, so a revoked test key and a live admin key never raise the same alert.
          </p>
        </div>
        <div className="grid gap-4">
          <div className="stock rounded-xl p-5">
            <div className="text-muted-foreground text-sm">A plain scanner</div>
            <div className="fig mt-2 text-lg">AWS key found · deploy/.env:14</div>
            <div className="text-muted-foreground mt-1 text-sm">One of 340 alerts. No idea which matter.</div>
          </div>
          <div className="stock rounded-xl p-5">
            <div className="text-muted-foreground text-sm">SecretSentry</div>
            <div className="mt-2 flex items-center gap-3">
              <span className="fig text-3xl font-semibold" style={{ color: 'var(--sev-critical)' }}>92</span>
              <span className="press text-xl">Critical</span>
              <span className="text-muted-foreground fig text-sm">live · admin · on 3 surfaces</span>
            </div>
            <div className="text-muted-foreground mt-2 text-sm">Fix this one first.</div>
          </div>
        </div>
      </div>
    </Section>
  )
}

function Score() {
  const parts = [
    ['Criticality', 'what kind of key it is'],
    ['Status', 'live, unknown or revoked'],
    ['Scope', 'how much it can reach'],
    ['Spread', 'how many places it leaked'],
  ]
  return (
    <Section id="score">
      <div className="board grid items-center gap-10 rounded-2xl p-8 sm:p-14 lg:grid-cols-[auto_1fr]">
        <div className="text-center">
          <div className="fig text-[clamp(5rem,12vw,9rem)] leading-none font-semibold" style={{ color: 'var(--coral-ink)' }}>92</div>
          <div className="mt-2 text-[var(--board-type)]/70">out of 100</div>
        </div>
        <div>
          <h2 className="text-[clamp(1.8rem,2.5vw+1rem,2.75rem)] text-[var(--board-type)]">Blast radius, not just “found”.</h2>
          <p className="mt-4 max-w-lg text-[var(--board-type)]/75 text-lg">One number that answers: if this key is real, how bad is it?</p>
          <dl className="mt-8 grid gap-x-8 gap-y-4 sm:grid-cols-2">
            {parts.map(([t, d]) => (
              <div key={t} className="border-t border-[var(--board-type)]/20 pt-3">
                <dt className="font-medium text-[var(--board-type)]">{t}</dt>
                <dd className="text-[var(--board-type)]/65 text-sm">{d}</dd>
              </div>
            ))}
          </dl>
        </div>
      </div>
    </Section>
  )
}

const STEPS = [
  { n: '01', t: 'Scan', d: 'Connectors pull repos, images, chat and logs into one stream.' },
  { n: '02', t: 'Classify', d: 'Regex rules find candidates; a small ML model drops the false positives.' },
  { n: '03', t: 'Validate', d: 'A read-only probe says whether the key still works, and its reach.' },
  { n: '04', t: 'Rank', d: 'The blast-radius score sorts what to fix, and alerts on the worst.' },
]

function How() {
  return (
    <Section id="how">
      <div className="max-w-2xl">
        <h2 className="text-[clamp(2rem,3vw+1rem,3rem)]">From a raw string to a ranked risk.</h2>
      </div>
      <ol className="mt-12 grid gap-5 sm:grid-cols-2 lg:grid-cols-4">
        {STEPS.map((s) => (
          <li key={s.n} className="stock rounded-xl p-6">
            <div className="fig text-muted-foreground text-sm">{s.n}</div>
            <h3 className="mt-3 text-lg font-semibold">{s.t}</h3>
            <p className="text-muted-foreground mt-2 text-[0.95rem]">{s.d}</p>
          </li>
        ))}
      </ol>
    </Section>
  )
}

const RUNS = [
  { icon: TerminalIcon, t: 'CLI, API and dashboard', d: 'Gate a build with one exit code, or scan from the browser.' },
  { icon: DatabaseIcon, t: 'SQLite or PostgreSQL', d: 'Zero-setup by default; point at a Postgres URL for a shared server.' },
  { icon: GaugeIcon, t: 'Safe by design', d: 'Raw secrets never stored — only a fingerprint and a masked preview.' },
]

function Platforms() {
  return (
    <Section>
      <div className="grid gap-6 lg:grid-cols-3">
        {RUNS.map((r) => (
          <div key={r.t} className="stock rounded-xl p-6">
            <r.icon className="size-6 text-[var(--coral)]" aria-hidden="true" />
            <h3 className="mt-4 text-lg font-semibold">{r.t}</h3>
            <p className="text-muted-foreground mt-2 text-[0.95rem]">{r.d}</p>
          </div>
        ))}
      </div>
    </Section>
  )
}

function Cta() {
  return (
    <Section>
      <div className="desk grid items-center gap-8 rounded-2xl p-8 sm:p-14 lg:grid-cols-[1fr_auto]">
        <div>
          <h2 className="text-[clamp(2rem,3.5vw+1rem,3.25rem)]">See what you've already shipped.</h2>
          <p className="text-muted-foreground mt-4 max-w-md text-lg">Point SecretSentry at a repo or an image and get a ranked list in seconds.</p>
        </div>
        <a href={hrefFor('scan')} className="btn-ink inline-flex h-12 items-center gap-2 self-start px-7 text-base font-medium lg:self-center">
          Start scanning<ArrowRightIcon className="size-5" aria-hidden="true" />
        </a>
      </div>
    </Section>
  )
}

function Footer() {
  return (
    <footer className="border-border mt-8 border-t">
      <div className="text-muted-foreground mx-auto flex max-w-[1200px] flex-col gap-4 px-6 py-10 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex items-center gap-2 font-semibold text-foreground">
          <ShieldCheckIcon className="size-5 text-[var(--coral)]" aria-hidden="true" />SecretSentry
        </div>
        <p className="fig text-sm">Detection and risk prioritization of leaked credentials in DevOps environments.</p>
        <div className="flex gap-6 text-sm">
          <a href={hrefFor('overview')} className="hover:text-foreground underline-offset-4 hover:underline">Dashboard</a>
          <a href={hrefFor('scan')} className="hover:text-foreground underline-offset-4 hover:underline">Scan</a>
        </div>
      </div>
    </footer>
  )
}

export function Landing() {
  return (
    <div className="min-h-dvh">
      <a href="#surfaces" className="btn-ink sr-only focus:not-sr-only focus:absolute focus:top-2 focus:left-2 focus:z-50 focus:px-3 focus:py-2">Skip to content</a>
      <Hero />
      <main>
        <Surfaces />
        <BeforeAfter />
        <Score />
        <How />
        <Platforms />
        <Cta />
      </main>
      <Footer />
    </div>
  )
}
