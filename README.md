# FailRadar — Universal CI/CD Failure Intelligence & Auto-Triage

**Live SaaS & No-Signup Sandbox:** https://failradar-saas.onrender.com  
**Interactive API Docs:** https://failradar-saas.onrender.com/docs  
**GitHub Repository:** https://github.com/amanverma420/failradar

**FailRadar** is an open-core developer infrastructure product and multi-tenant SaaS control plane that sits between CI/CD pipelines (**GitHub Actions, GitLab CI, Jenkins**) and engineering teams.

Instead of forcing developers to dig through thousands of raw log lines after every red build, FailRadar deterministically:
- **Fingerprints & clusters** identical failures across branches and repositories.
- **Classifies root causes** (`infrastructure`, `flaky_test`, `dependency`, `configuration`, `code_defect`, `security`) in under 50ms.
- **Answers "Is it safe to retry?"** with evidence snippets, likely owner team, and concrete next steps.
- **Tracks flaky tests** using historical occurrence & oscillation signals.
- **Posts clean PR triage comments** and triggers **automated safe retries** (Team/Enterprise).
- **Quantifies engineering ROI** (hours and USD saved per month) for engineering leadership.

---

## Quick Start (Local Development — 60 Seconds)

```bash
# 1. Install in editable mode
pip install -e .

# 2. Launch the FailRadar SaaS Web Dashboard & API
failradar server --port 8000
```

Open **http://localhost:8000** in your browser:
- Try the **Live Sandbox** right on the landing page (no login needed).
- Click **"Launch Pre-Seeded Demo Dashboard"** (or sign in with `demo@failradar.dev` / `demo123456`) to explore the pre-seeded **Acme Cloud Corp** workspace.
- Interactive OpenAPI docs are available at **http://localhost:8000/docs**.

### Production Deployment (Docker + PostgreSQL + Redis)

```bash
cp .env.example .env
docker compose up --build -d
```

---

## Open-Source CLI Usage

Analyze any CI log completely offline (free forever):

```bash
failradar analyze path/to/build.log --job unit-tests
cat ci.log | failradar analyze --format json
cat ci.log | failradar analyze --format markdown
```

Or persist analyses into your FailRadar SaaS workspace for historical clustering, flakiness scoring, Slack alerts, and ROI tracking:

```bash
export FAILRADAR_API_URL=http://localhost:8000
export FAILRADAR_API_KEY=fr_live_demo_failradar_key_2026_acme
failradar analyze path/to/build.log --repo acme/payments-api --job integration-tests
```

Generate a drop-in GitHub Actions workflow in any repository:

```bash
failradar init-action
```

---

## Architecture (Core Engine + Adapter Layer + SaaS Control Plane)

```
failradar/
├── core/          # Apache-2.0 Open-Source Engine (zero SaaS lock-in)
│   ├── normalizer.py     # ANSI stripping & volatile token scrubbing
│   ├── fingerprint.py    # Deterministic SHA-256 signatures & stack/test extraction
│   ├── rules.py          # 20+ high-precision CI/CD failure rules
│   ├── flakiness.py      # Historical flakiness & oscillation scorer
│   └── analyzer.py       # AnalysisEngine + GitHub PR Markdown generator
├── adapters/      # CI-Agnostic Provider Layer
│   ├── base.py           # CIProvider ABC
│   ├── github_actions.py # HMAC webhook, log fetcher, idempotent PR bot, safe retry
│   ├── gitlab_ci.py      # Job webhook, trace fetcher, MR notes, retry
│   ├── jenkins.py        # Webhook & consoleText log fetcher
│   └── notifications.py  # Slack Block Kit & generic webhook alerts
├── saas/          # Commercial Multi-Tenant Control Plane
│   ├── models.py         # Org, User, Membership, ApiKey, Repo, Cluster, Failure, Alert, Audit
│   ├── security.py       # Scrypt password hashing, JWT auth, fr_live_ API keys
│   ├── billing.py        # Free / Pro / Team / Enterprise quotas & Stripe Checkout + Webhooks
│   └── service.py        # Historical correlation, clustering & executive ROI analytics
├── api/           # FastAPI REST & Webhook API
└── cli/           # `failradar` Developer CLI
action/            # Reusable GitHub Action (composite action + PR comment + Job Summary)
web/               # SaaS Landing Page, Live Sandbox, ROI Calculator & Dashboard SPA
```

---

## Monetization & Pricing Tiers Built In

| Plan | Price | Monthly Analyses | Repos | Commercial Features |
| :--- | :--- | :--- | :--- | :--- |
| **Community Free** | $0/mo | 100 | 2 | Open-source CLI, GitHub Action, 7-day history |
| **Pro** | $49/mo | 2,500 | 15 | PR Auto-Triage Bot, Slack Alerts, 90-day flaky history |
| **Team** | $199/mo | 15,000 | 100 | Auto Safe-Retry, cross-repo clusters, RBAC & Audit Logs |
| **Enterprise** | $999/mo+ | Unlimited | Unlimited | Self-hosted Docker/K8s, custom rules, SAML SSO, SLA |

### Turning On Real Stripe Revenue
1. Create recurring Price IDs in Stripe Dashboard for Pro ($49), Team ($199), and Enterprise ($999).
2. Set `FAILRADAR_STRIPE_SECRET_KEY`, `FAILRADAR_STRIPE_WEBHOOK_SECRET`, and the three `FAILRADAR_STRIPE_PRICE_*` env vars in `.env`.
3. Point Stripe's webhook to `https://your-domain.com/api/v1/webhooks/stripe` listening for `checkout.session.completed` and `customer.subscription.deleted`.

---

## Running Tests

```bash
pytest -v
```
