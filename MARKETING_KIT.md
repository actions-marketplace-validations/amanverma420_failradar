# FailRadar Launch Notes (Plain & Direct Copy)

Factual, no-hype posts for Hacker News, Reddit, LinkedIn, Product Hunt, and direct outreach.

---

## 1. Hacker News — `Show HN`

**Title:**
`Show HN: FailRadar – Deterministic CI/CD failure triage and fingerprinting (Apache-2.0)`

**Body:**
Hi HN,

I built FailRadar to cut down the time spent digging through raw CI logs when builds fail on GitHub Actions, GitLab CI, or Jenkins.

Instead of sending every log to an LLM, the core engine is deterministic and open source (Apache-2.0):
- Strips ANSI codes, timestamps, UUIDs, IPs, ports, and commit hashes to compute a stable SHA-256 error fingerprint.
- Matches against 30+ rules covering Docker Hub 429s, OOMKilled (exit 137), Playwright/Cypress timeouts, Postgres/Redis readiness races, npm/pip/Maven/Go/Cargo dependency errors, Terraform locks, compiler/test failures, and Trivy/Gitleaks security gates.
- Outputs root cause, extracted log lines, and whether retrying is safe—either locally via `pip install failradar` or as a PR comment via the GitHub Action.
- Supports an opt-in LLM fallback only when deterministic rules return `unknown` (with secret redaction).

There's also a self-hostable / hosted control plane for cross-repo failure clusters, flaky-test quarantine issue generation, custom org regex rules, and Slack/webhook alerts.

In-memory sandbox (no signup, nothing stored): https://failradar-saas.onrender.com
Source: https://github.com/amanverma420/failradar

Curious what failure modes your CI pipelines hit most that aren't covered yet—happy to add rules for them.

---

## 2. Reddit (`r/devops`, `r/Python`, `r/github`)

**Title:**
`I built an open-source CI/CD failure triage engine (GitHub Actions / GitLab / Jenkins) that separates infra & flaky failures from code bugs`

**Body:**
When CI fails, a lot of time goes into opening thousands of log lines just to find out it was a Docker rate limit, a runner OOM (exit 137), a sidecar race, or a Playwright timeout rather than a bug in the PR.

I built **FailRadar** (Apache-2.0 core + CLI + GitHub Action):
- Runs offline via `pip install failradar` or as a GitHub Action step.
- Normalizes volatile tokens and fingerprints recurring errors across branches/repos.
- Reports root cause, highlighted log evidence, and whether retrying is safe directly in a PR comment.
- Optional LLM fallback only for unclassified logs (redacts common tokens/secrets first).

You can paste a log into the in-memory sandbox (no signup, nothing saved): https://failradar-saas.onrender.com
GitHub: https://github.com/amanverma420/failradar

If your team hits recurring CI errors not in `failradar/core/rules.py`, drop an anonymized snippet and I'll add a rule for it.

---

## 3. Product Hunt

- **Tagline:** `Deterministic CI/CD failure triage for GitHub, GitLab & Jenkins`
- **Description:**
  `Open-core failure analysis engine for CI/CD logs. Fingerprints recurring errors, separates infra outages and flaky tests from code regressions, and posts root-cause summaries directly on Pull Requests.`
- **Topics:** `Developer Tools`, `DevOps`, `Open Source`, `GitHub`

---

## 4. LinkedIn

When a CI build turns red, half the work is just figuring out whether your commit broke something or whether Docker Hub, a test runner, or a flaky E2E selector failed.

I built **FailRadar** (open-source Apache-2.0 CLI & GitHub Action + hosted dashboard) to handle that first step automatically:
- Fingerprints logs across GitHub Actions, GitLab CI, and Jenkins.
- Classifies 30+ common infra, flaky-test, dependency, config, compiler, and security failures deterministically.
- Comments on the PR with the extracted error lines and whether it's safe to retry.

Live in-memory sandbox (no signup): https://failradar-saas.onrender.com
Source & CLI (`pip install failradar`): https://github.com/amanverma420/failradar

Feedback welcome—especially if there are specific build failures your team runs into often.

---

## 5. Direct Outreach (Honest, Low-Pressure)

**Subject:** `Open-source GitHub Action for triaging failed CI logs`

Hi <Name>,

I built an open-source tool called **FailRadar** (`pip install failradar` / GitHub Action) that parses failed CI logs and comments on PRs whether a failure is an infra issue/flaky test (safe to retry) or a real code error.

If your team deals with noisy CI builds on GitHub Actions, you're welcome to try the free CLI/Action or test a log in the no-signup sandbox at https://failradar-saas.onrender.com. Happy to add custom rules for any failure patterns your repos hit.

Best,
Aman
