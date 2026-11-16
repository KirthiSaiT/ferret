# SecretSentry: project handoff

Final-year project (R.M.K. College of Engineering and Technology, CSE Cyber Security; team Dilip Kumar V, Kirthi Sai T,
Sharkesh M; supervisor Dr. Dharini N). Title: **Detection and Risk Prioritization of Leaked Credentials in DevOps
Environments**. Target TRL 6. Source docs: the proposal .doc (finalyearprojectkirthi.doc in Downloads) and a Canva deck
(canva.link/onczq658xq6mid3). The deck's architecture / workflow / tech-stack slides had titles only. There is no separate
"approach document".

**The user's priority is Docker and the DevOps environment (the proposal's main surface), then Slack.** The user wants a
dynamic tool: type any image name and get a correct answer. They prefer complete, working, tested features and honest
status (what is verified vs only tested against a fake).

## Run
```
pip install -r requirements.txt
python -m pytest                                  # 66 tests (git must be on PATH or 1 test skips)
python -m secretsentry serve                      # dashboard http://127.0.0.1:8000
python -m secretsentry scan <path-or-image> --kind devops|registry|docker|filesystem|slack-live|slack|archive|jira|ci-logs [--fail-on high]
```
On this Windows machine git is at `C:\Program Files\Git\cmd` (add to PATH in the shell: `$env:Path += ";C:\Program Files\Git\cmd"`).

## Architecture (package `secretsentry/`)
- `detector.py`: stage 1 rules (+ DevOps rules: docker login -p, curl -u, npm _authToken, credentialed URLs, bearer,
  unquoted generic) -> stage 2 classifier. Modes none/heuristic/ml/auto. Provider-prefixed rules use the heuristic; only
  ambiguous rules (`ML_RULES`) go to ML. `$VAR`/`{{x}}`/`<x>`/email values are never secrets.
- `classifier.py` + `model.json` + `train.py`: dependency-free logistic regression, 28 features. **Retrain whenever RULES or
  FEATURES change** (stale model silently falls back to the heuristic):
  `python -m secretsentry.train --meta <CredData/meta> --repos <checkouts>`.
- `connectors.py`: filesystem, git history, devops (labels ci-cd / container-build / iac / devops-config, decodes k8s
  Secret base64 and docker config.json auth), docker (tarball, or image name via daemon), **registry** (Docker Registry v2
  HTTP API, no daemon, in-memory streaming, token auth, CDN redirects without credentials), archive, slack export, slack-live,
  jira export. `KINDS` maps kind -> (fn, mode).
- `pipeline.py`: scan -> dedupe (SHA-256 fingerprint; raw secrets never stored) -> validate -> score -> store -> lifecycle
  events -> alerts. Records scans + per-scan locations (`scan_locations`). In container layers, third-party paths
  (node_modules, site-packages, share/doc...) keep only provider-key rules; the count is stored in `scans.suppressed`.
- `validator.py` (read-only; registry file or opt-in live GitHub check), `scorer.py` (Blast Radius score), `alerts.py`
  (Slack-compatible webhook, masked only), `storage.py` (SQLite), `api.py` (FastAPI) + `dashboard.html` (image-first UI),
  `__main__.py` (CLI), `evaluate.py` (synthetic + held-out), `benchmark.py` (CredData).

## Env vars
SECRETSENTRY_DB, _SCAN_ROOTS, _REGISTRY, _LIVE_VALIDATION, _WEBHOOK_URL, _ALERT_MIN, _SLACK_TOKEN, _SLACK_API,
_ALLOW_DOCKER_DAEMON, _ALLOW_REGISTRY_PULL (auto-on when serving on localhost), _REGISTRY_USER/_PASSWORD, _REGISTRY_PLATFORM,
_MAX_LAYER_MB.

## Verification status (be honest about this)
- Real-data benchmark (Samsung CredData, 12 held-out repos, split by repo): ML precision 0.88, recall 0.25, MCC 0.33.
  Recall is low mainly because CredData counts UUIDs/nonces as secrets. Synthetic numbers are a harness check only.
- juice-shop (real image, OWASP training app, `bkimminich/juice-shop`): the first version reported 82 findings, ~17 real,
  and missed 2 real secrets (an HMAC key and a cookie secret). After the 2026-11-16 rule changes it reports 19, all real,
  including those 2 and the private key (now "high"). CredData held-out (ml): precision 0.878 -> 0.910, recall 0.251 -> 0.238,
  MCC 0.335 -> 0.341, FPR 0.0275 -> 0.0186. Changes: `is_noise()` in detector.py drops generic matches in translation files
  (i18n/locales), unit-test files, non-English text, public URLs/addresses, bare identifiers/member chains and placeholders
  (`authToken: 'authToken'`); `CALL_RULES` adds hmac-literal-key, cookie-signing-secret, jwt-literal-secret (kept out of
  RULES so model.json stays valid, no retrain needed); private keys use criticality 1.0 and default scope 1.0
  (`scorer.DEFAULT_SCOPE`). Provider-prefixed keys (AWS, GitHub...) are never filtered. Regression tests: tests/test_noise_filters.py.
  Still weak: UUID/nonce policy, generic hits inside test files that really are leaks, recall overall.
- Registry scan: tested vs a local fake registry and real Docker Hub for busybox, alpine, nginx:alpine, redis:alpine,
  python:3-alpine, node:alpine (all clean). **Never tested on an image with a real leak.**
- slack-live: **only tested against a fake local Slack server**, never real Slack.
- docker by image name (daemon): **only tested with a stub `docker` program**; Docker is not installed here.
- DevOps connector: fixtures plus real repos (oracle/docker-images, lego, docker-py, falcon-plus).

## Data on this machine (outside the project)
`C:\Users\n4r3n\Downloads\creddata_dl\` has CredData (`CredData\meta`) and 32 fetched repos (`repos\`, ~900 MB). Used by
`train.py` / `benchmark.py`. Safe to delete when finished.

## Not built / next steps
1. PostgreSQL + Kafka: not built. Nothing is installed (no Docker/Java/Postgres). Testing needs real servers
   (~700 MB: PostgreSQL via winget, OpenJDK, Apache Kafka). The user declined that prompt once; ask again before downloading.
2. Real Slack test: needs the user's bot token (scopes channels:read, channels:history) set by THEM via
   `$env:SECRETSENTRY_SLACK_TOKEN`; never ask for it in chat.
3. Test with a leaky image / a real `docker save` tarball; improve recall (UUID policy, binaries, zstd layers).
4. DONE (2026-11-16): dashboard rebuilt as a React + shadcn/ui app in `frontend/` (Vite, TypeScript, Tailwind v4, shadcn
   base-nova, recharts, sonner, cmdk), Hallmark Wayfind look (cool grey paper, 2px ink borders, cobalt accent, square corners, light only) set in the system font Segoe UI at 16px+ for readability (no web fonts). Layout: top bar of joined cells, command bar on New scan, master-detail split (list + selected finding open beside it) on Scan and Findings. The older Refract/sidebar/drawer design was replaced (user found text too small and pages too empty).
   Views via hash: `#view=overview|scan|findings|history|settings`; `#scan=ID` opens a scan. Overview charts use /stats and
   /scans; finding side panel, Ctrl+K palette, sortable/paged tables. Prefs in localStorage `secretsentry.prefs.v2`.
   Build: `cd frontend && npm install && npm run build` (dev: `npm run dev`, proxies the API to :8000). FastAPI serves
   `frontend/dist` when it exists and falls back to the old single-file `secretsentry/dashboard.html` otherwise.
   `frontend/node_modules` is a junction to `%LOCALAPPDATA%\secretsentry-node_modules` so OneDrive does not sync it.
   The Dockerfile does not build the frontend yet (the image uses the fallback page). Local test scans of `demo/` are in
   `secretsentry.db` in the project root (safe to delete). Not done: Hallmark render tier (needs puppeteer-core).
   Supabase (project "secret sentry", ref pydyahqzaytwwpnmebbc): the React app saves finished scans to tables `scans` and
   `scan_findings` (masked values only) with the publishable key, no login (RLS lets anon select and insert, never update or
   delete). Config in `frontend/.env.local` as VITE_SUPABASE_URL / VITE_SUPABASE_PUBLISHABLE_KEY (Vite, not NEXT_PUBLIC_;
   @supabase/ssr is not used because this is a Vite SPA). UI: History > "Saved in Supabase", Preferences > Supabase.
   Anyone with the site and key can read those rows, so add Supabase Auth + per-user RLS before sharing the dashboard.
   The advisor flags a pre-existing `public.rls_auto_enable()` function (not ours).
5. DONE: dropdown now includes ci-logs, slack export and jira export.
6. Possible: live CI/CD APIs (GitHub Actions logs), attack-graph blast radius, LLM detector.

## Working rules the user has set or implied
Ask before downloads (state size and source). Never take tokens/passwords in chat. Report failures plainly.
