# SecretSentry

[![CI](https://github.com/KirthiSaiT/ferret/actions/workflows/ci.yml/badge.svg)](https://github.com/KirthiSaiT/ferret/actions/workflows/ci.yml)

Detection and risk prioritization of leaked credentials in DevOps environments.

```
connectors -> stage-1 rules -> stage-2 classifier (ML) -> dedupe (SHA-256) -> read-only validation
           -> Blast Radius score -> SQLite -> lifecycle events -> alerts -> dashboard / API / CLI
```

## Quick start
```
pip install -r requirements.txt
python -m pytest                                      # 99 tests
python -m secretsentry scan ./repo --kind devops      # CI/CD + IaC + k8s + Docker files
python -m secretsentry scan ./myrepo --fail-on medium # CLI, exit 1 = CI gate
python -m secretsentry serve                          # dashboard at http://127.0.0.1:8000
```
Docker: `docker build -t secretsentry .` (not tested on this machine; the image does not build the React dashboard, so it serves the simple fallback page).

## Stop leaks before they merge (CI gate + pre-commit)
Detection finds leaks after the fact; a gate blocks them at the source. The CLI exits 1 when a finding is at or
above `--fail-on` (an unknown leaked key scores **medium**, so `medium` is the useful threshold).

**GitHub Action** — add to a repo's workflow; the build fails if a credential is found:
```yaml
jobs:
  secret-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: KirthiSaiT/ferret@main        # this repo is a composite Action (action.yml)
        with:
          path: .
          fail-on: medium
```

**pre-commit** — block the commit on the developer's machine, before it is ever pushed:
```yaml
# .pre-commit-config.yaml in the target repo
repos:
  - repo: https://github.com/KirthiSaiT/ferret
    rev: main
    hooks:
      - id: secretsentry
```
Then `pre-commit install`. Install the package directly with `pip install .` (adds the `secretsentry` command).

## Dashboard (React + shadcn/ui)
The dashboard lives in `frontend/` (Vite, React, TypeScript, Tailwind, shadcn/ui). Build it once and `serve` shows it;
without a build the server falls back to the single-file `secretsentry/dashboard.html`.
```
cd frontend
npm install
npm run build            # output in frontend/dist, served by `python -m secretsentry serve`
npm run dev              # live reload; proxies API calls to http://127.0.0.1:8000
```
Optional Supabase copy of finished scans (masked values only): copy `frontend/.env.example` to `frontend/.env.local`
and fill in `VITE_SUPABASE_URL` and `VITE_SUPABASE_PUBLISHABLE_KEY`. Without it the dashboard works the same and
simply does not save to Supabase.

## Surfaces (`--kind`)
| kind | input | notes |
|---|---|---|
| **devops** | repo / config directory | the main surface. Labels each file as `ci-cd` (GitHub Actions, GitLab CI, Jenkinsfile, Azure, CircleCI), `container-build` (Dockerfile, compose), `iac` (Terraform, tfstate, Helm, k8s, Ansible) or `devops-config` (.npmrc, .pypirc, .netrc, .env, .aws/credentials, kubeconfig). Decodes base64 Kubernetes Secret `data:` and Docker `config.json` registry auth. Knows DevOps formats: `docker login -p`, `curl -u`, `_authToken=`, credentialed git URLs. Ignores `${{ secrets.X }}`, `${VAR}` and `.env.example`. Also scans git history. |
| docker | `docker save` tarball **or** image name | every layer scanned separately, so secrets deleted in later layers are found; image ENV and build history too. Image names go through the local Docker daemon (`docker save`); the API needs `SECRETSENTRY_ALLOW_DOCKER_DAEMON=1` |
| registry | image reference (`nginx:1.27`, `ghcr.io/org/app:tag`, `host:5000/x:y`) | reads config + layers straight from a registry over the v2 HTTP API, **no Docker daemon needed**; picks `linux/amd64` (`SECRETSENTRY_REGISTRY_PLATFORM`), skips layers over `SECRETSENTRY_MAX_LAYER_MB` (default 200) and zstd layers; private registries via `SECRETSENTRY_REGISTRY_USER/PASSWORD`; registry credentials are never forwarded to blob CDN redirects. API needs `SECRETSENTRY_ALLOW_REGISTRY_PULL=1` |
| slack-live | channel filter (`*` or `deploys,ops`) | reads channel history through the Slack API with `SECRETSENTRY_SLACK_TOKEN` (scopes `channels:read`, `channels:history`; add `groups:*` for private channels). Handles pagination and 429 rate limits |
| slack | Slack export dir | offline alternative |
| archive | .tgz / .whl / .zip / .jar | npm and PyPI artifacts |
| jira | Jira JSON export | summary, description, comments |
| ci-logs | directory of log files | |

Verification status:
- devops: run on real public repos (oracle/docker-images, lego, docker-py, falcon-plus) in addition to fixtures.
- registry: tested against a local fake registry (token auth, multi-arch index, CDN redirect, deleted-in-later-layer
  secret) and run against the real Docker Hub with `busybox:latest` (protocol works; no secrets in that image).
- slack-live: tested only against a local fake Slack server, not the real Slack API.
- docker with an image *name* (daemon): tested only with a stub `docker` program, not a real daemon.
  Use `registry`, or a `docker save` tarball, which are verified.

## Scanning any image
`python -m secretsentry serve`, open the dashboard, type an image name (`nginx:1.27`, `ghcr.io/org/app:tag`, a
digest) and press Scan. You get live progress and only that scan's results, ranked, with confidence, layer and
path. When bound to localhost, registry pulls are enabled automatically; otherwise set `SECRETSENTRY_ALLOW_REGISTRY_PULL=1`.
Private images: set `SECRETSENTRY_REGISTRY_USER` / `SECRETSENTRY_REGISTRY_PASSWORD` on the server.

How "correct" it is: official images checked so far (alpine, busybox, nginx:alpine, redis:alpine, python:3-alpine,
node:alpine) report no secrets. Inside installed packages and docs (`node_modules`, `site-packages`, `share/doc`)
only provider-key formats (AWS, GitHub, Slack, Stripe, Google) are reported; keyword/generic matches there are
counted as "third-party matches ignored" so you can see what was filtered. Everywhere else all rules apply.
No scanner is exact: expect some false positives (check the confidence column) and misses (secrets in
binaries, compressed or zstd layers, or formats without a rule). Layers over `SECRETSENTRY_MAX_LAYER_MB` (200) are skipped.

## Accounts (multi-user)
The dashboard requires an account: sign up with an email and password, and your connections, scans and findings are
private to you. Passwords are hashed with scrypt; a session is an httponly cookie backed by a server-side token.
The first account created on an existing database inherits the data already in it. Connection credentials are
encrypted with `SECRETSENTRY_SECRET_KEY` (see Storage below).

## Safety
Raw secrets are never stored (fingerprint + masked preview only, in alerts too). Validation is read-only and off
by default. The API only scans under `SECRETSENTRY_SCAN_ROOTS`.

## Storage (SQLite or PostgreSQL)
SQLite is the zero-setup default. For a shared server, point `SECRETSENTRY_DB` at a `postgresql://` URL and the
Postgres backend (`secretsentry/pgstore.py`) is used instead, with no other change — it speaks the same Store API.
It needs the driver: `pip install "psycopg[binary]"`. SQLite is the backend the test suite runs against; the
Postgres round-trip test runs only when `SECRETSENTRY_TEST_PG` is set to a DSN.

## Live validation (read-only)
With `SECRETSENTRY_LIVE_VALIDATION=1`, confirmed credentials are probed with a single read-only call that only
identifies the key and its reach: **GitHub** `GET /user` (scopes), **Stripe** `GET /v1/balance` (sk_live/rk_live;
401 = rolled), **Slack** `POST /api/auth.test` (xox\* tokens). No call mutates the account, and only credentials
you are authorised to test should be enabled. AWS `GetCallerIdentity` is not included: it needs the access-key
*and* secret-key pair, which the one-secret-at-a-time validator cannot supply.

## Config (env vars)
`SECRETSENTRY_DB` (SQLite path or `postgresql://` URL), `SECRETSENTRY_SCAN_ROOTS`,
`SECRETSENTRY_REGISTRY` (simulated credentials for controlled tests),
`SECRETSENTRY_LIVE_VALIDATION=1` (live read-only GitHub/Stripe/Slack checks, authorised credentials only),
`SECRETSENTRY_WEBHOOK_URL` (Slack-compatible alert webhook), `SECRETSENTRY_ALERT_MIN` (low|medium|high|critical, default high).
Alerts fire for new findings and on severity escalation, not on every rescan.

## Evaluation
Synthetic (seeded, plus a held-out set of unseen shapes):
`python -m secretsentry.evaluate --n 2000 --seed 1 --json eval_results.json`

Real data (Samsung CredData, Apache-2.0; labels + public repos at pinned commits), split by repo:
```
python -m secretsentry.train     --meta <CredData/meta> --repos <checkouts>   # synthetic + real train repos
python -m secretsentry.benchmark --meta <CredData/meta> --repos <checkouts> --json bench_real.json
```
Latest real-data result (12 held-out repos, 4,223 labelled lines, 1,860 true):

| detector | precision | recall | FPR | F1 | MCC |
|---|---|---|---|---|---|
| rules only | 0.64 | 0.31 | 0.14 | 0.42 | 0.21 |
| heuristic | 0.80 | 0.24 | 0.05 | 0.37 | 0.28 |
| ML | 0.91 | 0.26 | 0.02 | 0.40 | 0.35 |

Recall is low because CredData counts 734 of those 1,860 positives as UUIDs, plus nonces and PASERK keys, that
the rules deliberately don't flag. Excluding UUIDs, ML recall is about 42%. Treat the synthetic numbers as a
harness check, not as accuracy.

## Not built
Kafka streaming (an in-process pipeline is used), live Jira/registry/CI-API connectors, an LLM/transformer
detector, AWS/Stripe live validation beyond what is listed above (AWS needs a key pair; a BERT detector is
planned), attack-graph-based blast radius.
