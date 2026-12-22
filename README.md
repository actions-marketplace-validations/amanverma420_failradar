# FailRadar

**Deterministic CI/CD Failure Intelligence, Flaky Test Tracking & Safe Auto-Triage**

- **Live Hosted App & In-Memory Sandbox:** https://failradar-saas.onrender.com
- **Security Architecture:** https://failradar-saas.onrender.com/security
- **Interactive OpenAPI Docs:** https://failradar-saas.onrender.com/docs
- **GitHub Repository:** https://github.com/amanverma420/failradar
- **PyPI Package:** `pip install failradar`

FailRadar sits between your existing CI/CD pipelines (**GitHub Actions, GitLab CI, Jenkins, CircleCI, Azure DevOps, Bitbucket Pipelines, Buildkite, AWS CodeBuild**) and your engineering team. Instead of scrolling through thousands of raw console lines after every red build, FailRadar fingerprints the failure, classifies the root cause in under 1ms, extracts a root-cause event timeline, highlights exact evidence lines, detects multi-error builds, tracks statistical flakiness across JUnit XML pass/fail runs, predicts high-risk jobs, and tells developers whether retrying is safe.

---

## Architecture

```text
  GitHub Actions / GitLab CI / Jenkins / CircleCI / Azure DevOps / CLI
                                  |
                                  v
  +-------------------------------------------------------------------+
  |  FailRadar API & Webhook Control Plane (FastAPI + Rate Limiter)   |
  |  HMAC-SHA256 Fail-Closed Webhooks + Idempotency + Replay Guard    |
  +-------------------------------------------------------------------+
         |                        |                        |
         v                        v                        v
  +--------------+       +----------------+       +-------------------+
  | Core Engine  |       | JUnit & Flaky  |       | Multi-Tenant SaaS |
  | (Apache-2.0) |       | Pass/Fail DB   |       | Auth, RBAC, Keys  |
  | Normalizer   |       | Same-SHA Flips |       | Custom Rules      |
  | Fingerprint  |       | First-Failing  |       | Billing Webhooks  |
  | 30+ Rules    |       | Commit Finder  |       | Audit & GDPR      |
  | Multi-Error  |       +----------------+       +-------------------+
  +--------------+                                         |
         |                                                 v
         +---------> PR Comments / GitHub Check Runs / Slack / Auto-Retry
                     (Guardrails: confidence >= 0.85, max retries, cooldown)
```

---

## Quick Start

### 1. Local Open-Source CLI (Free Forever, Offline)

```bash
pip install failradar

# Analyze any build log file or piped output
failradar analyze path/to/build.log --job docker-build
cat ci.log | failradar analyze --format json
cat ci.log | failradar analyze --ai-prompt
cat ci.log | failradar analyze --format prompt   # copy-ready prompt for Cursor/Claude/Copilot

# Watch your current branch's GitHub Actions run and diagnose failures in your terminal
failradar watch
failradar watch --repo owner/repo --branch main --once

# Automation exit codes: 0 = retry-safe, 2 = fix required, 3 = security block
failradar analyze build.log --strict-exit

# Parse JUnit XML locally or upload pass/fail results to SaaS
failradar junit reports/junit.xml --repo owner/repo --sha $GITHUB_SHA

# Replay a local directory of CI logs or validate .failradar.yml rules
failradar replay ./ci-logs --format json
failradar validate-config
```

### SDKs & Pre-Commit
- **Python SDK:** [`sdks/python/failradar_sdk.py`](sdks/python/failradar_sdk.py)
- **TypeScript SDK:** [`sdks/typescript/index.ts`](sdks/typescript/index.ts)
- **Pre-commit Hook:** [`.pre-commit-hooks.yaml`](.pre-commit-hooks.yaml) (`failradar-validate-config`)

### 2. Sample Input & Output

Input:
```text
#4 ERROR: unexpected status code https://registry-1.docker.io/v2/library/python/manifests: 429 Too Many Requests
##[error]toomanyrequests: You have reached your pull rate limit.
Process completed with exit code 1.
```

Output:
```text
Classification : INFRASTRUCTURE / docker_registry_rate_limit (97% confidence)
Root Cause     : Docker Hub pull rate limit exceeded (429 Too Many Requests)
Retry Safe?    : YES (safe to retry) -- Transient registry throttle
Owner Team     : Platform / SRE
Fingerprint    : fp_...
```

### 3. Repository-Local Rules (`.failradar.yml`)

Commit custom rules right inside any repository:
```yaml
default_job: backend-ci
provider: github_actions
rules:
  - name: Internal Artifactory 503
    pattern: "artifactory\\.corp.*503"
    category: infrastructure
    root_cause: Internal Artifactory proxy returned 503
    retry_safe: true
    owner_team: Platform / SRE
    suggested_action: Retry job or check internal registry health.
```

---

## CI/CD Integration Examples

### GitHub Actions (Zero-Config Drop-In Action — Auto-Fetches Failed Job Logs)
```yaml
failradar-triage:
  needs: [test]
  if: failure()
  runs-on: ubuntu-latest
  permissions:
    contents: read
    actions: read
    pull-requests: write
  steps:
    - name: Triage CI Failure with FailRadar
      uses: amanverma420/failradar@main
      with:
        api-url: https://failradar-saas.onrender.com
        api-key: ${{ secrets.FAILRADAR_API_KEY }}
        post-pr-comment: "true"
```
*(No `log-file` needed and zero `pip install` overhead — runs on Python stdlib and auto-fetches failed job logs via `GITHUB_TOKEN`, posting a PR comment with root cause, retry advice, and a copy-ready AI Fix Prompt.)*

### GitLab CI / Jenkins / CircleCI / Azure DevOps / Bitbucket / Buildkite / AWS CodeBuild
Configure inbound webhooks under **Integrations & Alerts** in your FailRadar workspace:
- GitHub Actions: `POST /api/v1/webhooks/github/{org_slug}` (`X-Hub-Signature-256`)
- Hosted GitHub App (RS256 zero-PAT): `POST /api/v1/webhooks/github-app`
- GitLab CI: `POST /api/v1/webhooks/gitlab/{org_slug}` (`X-Gitlab-Token`)
- Jenkins: `POST /api/v1/webhooks/jenkins/{org_slug}` (`X-Jenkins-Token`)
- CircleCI: `POST /api/v1/webhooks/circleci/{org_slug}` (`Circleci-Signature`)
- Azure DevOps: `POST /api/v1/webhooks/azure/{org_slug}` (`X-Azure-DevOps-Token`)
- Bitbucket Pipelines: `POST /api/v1/webhooks/bitbucket/{org_slug}` (`X-Hub-Signature`)
- Buildkite: `POST /api/v1/webhooks/buildkite/{org_slug}` (`X-Buildkite-Signature`)
- AWS CodeBuild: `POST /api/v1/webhooks/codebuild/{org_slug}` (`X-FailRadar-Token`)

### Enterprise OIDC SSO
Set `FAILRADAR_OIDC_ISSUER_URL`, `FAILRADAR_OIDC_CLIENT_ID`, and `FAILRADAR_OIDC_CLIENT_SECRET` (Okta, Google Workspace, Microsoft Entra ID, Auth0, Keycloak) to enable `/api/v1/auth/oidc`.

### Load Testing & Benchmarks
```bash
python benchmarks/run_benchmark.py
python benchmarks/load_test.py --workers 8 --iterations 200
k6 run -e BASE_URL=http://127.0.0.1:8000 benchmarks/k6_load.js
```

---

## Self-Hosting & Production Deployment

### Local / Server
```bash
failradar server --port 8000
```

### Docker Compose (PostgreSQL + Redis)
```bash
cp .env.example .env
docker compose up --build -d
```

### Kubernetes Helm Chart
```bash
helm install failradar ./charts/failradar \
  --set secrets.secretKey="$(openssl rand -hex 32)" \
  --set secrets.databaseUrl="postgresql+psycopg://user:pass@postgres:5432/failradar"
```

### Database Migrations (Alembic)
```bash
alembic upgrade head
```

---

## Security Model

Full details at `/security` ([web/security.html](web/security.html)):
- **Auth:** Salted `scrypt` password hashing, constant-time login mitigation, short-lived revocable JWTs (`token_version`, `iss`, `aud`, `jti`), and one-time 60s GitHub OAuth code exchange.
- **API Keys:** SHA-256 hashed at rest with least-privilege `service` vs `admin` scope enforcement.
- **Webhooks:** Fail-closed HMAC verification, 5-minute replay window protection, and idempotency ledger (`ProcessedWebhookEvent`).
- **Defenses:** Automatic secret scrubbing on logs/evidence/exports/LLM calls, strict HTTPS + non-private IP SSRF blocking, ReDoS regex guard, XXE XML rejection, CSV formula escaping, OWASP security headers, strict CORS, and Redis/in-memory rate limiting.
- **Billing Safety:** Sandbox instant plan upgrades are automatically disabled when `FAILRADAR_ENV=production`.

---

## Plans & Open-Core Boundaries

| Plan | Price | Monthly Analyses | Repos | Retention | Features |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Community Free** | $0/mo | 100 | 2 | 7 days | Apache-2.0 CLI, GitHub Action, PR triage |
| **Pro** | $49/mo | 2,500 | 15 | 90 days | PR Bot, Slack alerts, JUnit flaky intelligence |
| **Team** | $199/mo | 15,000 | 100 | 365 days | Guardrailed auto-retry, Custom Rules, Team RBAC, Audit Logs |
| **Enterprise** | $999/mo | Unlimited | Unlimited | 3 years | Self-hosted Helm/Docker VPC, Prometheus `/metrics`, SLA |

---

## Testing & Benchmark

```bash
# Run full automated test suite (engine, API, security, enterprise, production hardening)
pytest -v

# Run 50-case deterministic accuracy & large-log latency benchmark
python benchmarks/run_benchmark.py
```

## License

Open-source core engine, CLI, and GitHub Action are licensed under **Apache-2.0** ([LICENSE](LICENSE)).
