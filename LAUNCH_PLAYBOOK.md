# FailRadar Commercial Launch & Monetization Playbook

Everything in this repository is wired for immediate open-source adoption and SaaS revenue. Follow these exact steps to go live.

---

## Step 1 — Publish the Open-Source CLI to PyPI (`pip install failradar`)

1. Make sure **Two-Factor Authentication (2FA)** is enabled on your PyPI account (`https://pypi.org/manage/account/`) — PyPI requires 2FA before publishing.
2. Push this repo to GitHub.
3. Go to `https://pypi.org/manage/account/publishing/` and scroll to **"Add a new pending publisher"** (under the **GitHub** tab):
   - **PyPI Project Name**: `failradar`
   - **Owner**: `<your-github-username>`
   - **Repository name**: `failradar`
   - **Workflow name**: `publish-pypi.yml`
   - **Environment name**: `pypi`
4. Click **Add**, then create a GitHub Release tagged `v1.0.0`. The included `.github/workflows/publish-pypi.yml` automatically builds and publishes `failradar` to PyPI.

*(Alternative 10-second direct upload: create an API token at `https://pypi.org/manage/account/token/`, run `pip install twine`, and run `twine upload dist/*`.)*

---

## Step 2 — List the Reusable GitHub Action on GitHub Marketplace

Because `action/action.yml` is already configured with `name`, `description`, `branding`, `inputs`, and `outputs`:
1. Copy `action/action.yml` to the root (or publish a dedicated `failradar-action` repo pointing to `action/`).
2. When drafting your GitHub Release `v1.0.0`, check **"Publish this Action to the GitHub Marketplace"** under **Continuous Integration**.
3. Developers can now install FailRadar in 30 seconds:
   ```yaml
   - uses: your-org/failradar-action@v1
     if: failure()
     with:
       log-file: build.log
   ```

---

## Step 3 — Host the SaaS Control Plane (Choose One)

### Option A: Render (Fastest — 1-Click Blueprint)
1. Push repo to GitHub.
2. In Render Dashboard -> **New -> Blueprint**, select your repo.
3. Render reads `render.yaml`, automatically provisions **FailRadar Web + PostgreSQL**, and generates `FAILRADAR_SECRET_KEY`.
4. Set `FAILRADAR_BASE_URL=https://your-service.onrender.com`.

### Option B: Railway
1. New Project -> Deploy from GitHub Repo (uses `railway.json` + `Dockerfile`).
2. Add a **PostgreSQL** plugin and map `FAILRADAR_DATABASE_URL=${{Postgres.DATABASE_URL}}` (replace `postgresql://` with `postgresql+psycopg://`).

### Option C: Fly.io
```bash
fly launch --copy-config --name failradar-saas
fly postgres create --name failradar-db
fly postgres attach failradar-db
fly secrets set FAILRADAR_SECRET_KEY="$(openssl rand -hex 32)" FAILRADAR_BASE_URL="https://failradar-saas.fly.dev"
fly deploy
```

---

## Step 4 — Activate Live Revenue (Dodo Payments — Recommended, or Stripe)

### Option A: Dodo Payments (Global Merchant of Record — India + Global USD/INR/VAT/GST)
1. In **Dodo Payments Dashboard** (switch to **Live mode** at bottom-left) → **Products**, create 3 recurring monthly subscriptions:
   - **FailRadar Pro**: `$49/month` → copy Live Product ID (`pdt_...`)
   - **FailRadar Team**: `$199/month` → copy Live Product ID (`pdt_...`)
   - **FailRadar Enterprise**: `$999/month` → copy Live Product ID (`pdt_...`)
2. In **Developer → Webhooks** (Live mode), add endpoint:
   - URL: `https://your-domain.com/api/v1/webhooks/dodo`
   - Events: `subscription.active`, `subscription.renewed`, `payment.succeeded`, `subscription.cancelled`, `subscription.expired`, `subscription.failed`
   - Copy the Live Signing Secret (`whsec_...`).
3. In **Developer → API Keys** (Live mode), create a live API key and set these env vars on Render:
   ```env
   FAILRADAR_BILLING_PROVIDER=dodo
   FAILRADAR_DODO_TEST_MODE=false
   FAILRADAR_DODO_API_KEY=...
   FAILRADAR_DODO_WEBHOOK_SECRET=whsec_...
   FAILRADAR_DODO_PRODUCT_PRO=pdt_...
   FAILRADAR_DODO_PRODUCT_TEAM=pdt_...
   FAILRADAR_DODO_PRODUCT_ENTERPRISE=pdt_...
   ```

### Option B: Stripe Billing
1. In **Stripe Dashboard -> Products**, create 3 recurring monthly prices:
   - **FailRadar Pro**: `$49/month` -> copy `price_...`
   - **FailRadar Team**: `$199/month` -> copy `price_...`
   - **FailRadar Enterprise**: `$999/month` -> copy `price_...`
2. In **Stripe -> Developers -> Webhooks**, add endpoint:
   - URL: `https://your-domain.com/api/v1/webhooks/stripe`
   - Events: `checkout.session.completed`, `customer.subscription.deleted`
3. Set these env vars on your hosted server:
   ```env
   FAILRADAR_STRIPE_SECRET_KEY=sk_live_...
   FAILRADAR_STRIPE_WEBHOOK_SECRET=whsec_...
   FAILRADAR_STRIPE_PRICE_PRO=price_...
   FAILRADAR_STRIPE_PRICE_TEAM=price_...
   FAILRADAR_STRIPE_PRICE_ENTERPRISE=price_...
   ```

---

## Step 5 — Enable 1-Click Public GitHub App, GitHub OAuth & Optional LLM Fallback

### Hosted Public GitHub App (Zero-YAML Install for Customers)
1. Go to GitHub → **Settings → Developer settings → GitHub Apps → New GitHub App** (or click **1-Click Create GitHub App** inside FailRadar → Integrations):
   - **Webhook URL:** `https://your-domain.com/api/v1/webhooks/github-app`
   - **Webhook Secret:** generate a random secret (`FAILRADAR_GITHUB_WEBHOOK_SECRET`)
   - **Permissions:** Actions (`Read & write`), Checks (`Read & write`), Issues (`Read & write`), Pull requests (`Read & write`), Metadata (`Read-only`)
   - **Subscribe to events:** `Workflow job`, `Workflow run`, `Installation`
   - **Where can this GitHub App be installed?** Select **Any account** (public).
2. Generate a **Private Key** (`.pem`), base64-encode it (or paste with `\n`), and set on Render:
   ```env
   FAILRADAR_GITHUB_APP_SLUG=failradar
   FAILRADAR_GITHUB_APP_ID=<numeric-app-id>
   FAILRADAR_GITHUB_APP_PRIVATE_KEY=<base64-or-pem>
   FAILRADAR_GITHUB_WEBHOOK_SECRET=<webhook-secret>
   ```
   Once set, FailRadar automatically displays the **Install FailRadar GitHub App** button in Guided Onboarding and Integrations.

### GitHub OAuth ("Continue with GitHub")
1. GitHub -> Settings -> Developer Settings -> OAuth Apps -> **New OAuth App**:
   - Homepage URL: `https://your-domain.com`
   - Callback URL: `https://your-domain.com/api/v1/auth/github/callback`
2. Set `FAILRADAR_GITHUB_CLIENT_ID` and `FAILRADAR_GITHUB_CLIENT_SECRET`.

### Optional LLM Fallback (for rare `unknown` logs)
Deterministic rules handle ~90%+ of CI failures at `$0` cost. To classify novel/custom logs automatically with an LLM (with built-in secret redaction):
```env
FAILRADAR_LLM_PROVIDER=openai        # or anthropic | gemini | openai_compatible
FAILRADAR_LLM_API_KEY=sk-...
FAILRADAR_LLM_MODEL=gpt-4o-mini      # optional
```

---

## Step 6 — Converting Free Teams Into Paid Customers

1. Launch on Hacker News (`Show HN`), Reddit (`r/devops`, `r/Python`, `r/webdev`), and Product Hunt highlighting the **Live No-Signup Sandbox** at `/`.
2. After a team runs on the Free tier for 14 days, open their workspace (or let them click **"Export Executive ROI Digest"** on the Overview screen) to generate their real 30-day savings report (`GET /api/v1/analytics/roi-report`).
3. Send the Engineering Manager / VP of Engineering their exact numbers:
   > *"Your team triaged 148 CI failures this month — 64% were Docker rate limits & flaky Playwright tests, costing ~42 eng hours ($4,200). FailRadar Team ($199/mo) auto-retries those safe builds and alerts Slack."*
