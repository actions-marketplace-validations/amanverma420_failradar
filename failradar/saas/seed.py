"""Seed a realistic enterprise demo organization and historical CI failures on first boot."""

from __future__ import annotations

import asyncio
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from failradar.saas.models import (
    AlertRule,
    ApiKey,
    Membership,
    Organization,
    User,
    utcnow,
)
from failradar.saas.security import hash_api_key, hash_password
from failradar.saas.service import ingest_failure, record_audit

DEMO_EMAIL = "demo@failradar.dev"
DEMO_PASSWORD = "demo123456"
DEMO_API_KEY = "fr_live_demo_failradar_key_2026_acme"

SAMPLE_LOGS: dict[str, dict[str, str]] = {
    "docker_rate_limit": {
        "title": "Docker Hub Rate Limit (Infra)",
        "provider": "github_actions",
        "repo": "acme/payments-api",
        "job": "build-docker-image",
        "log": """2026-12-18T05:11:02.104Z ##[group]Run docker/build-push-action@v6
2026-12-18T05:11:04.221Z #4 [internal] load metadata for docker.io/library/python:3.12-slim
2026-12-18T05:11:05.844Z #4 ERROR: failed to copy: httpReadSeeker: failed open: unexpected status code https://registry-1.docker.io/v2/library/python/manifests/sha256:9f82a: 429 Too Many Requests
2026-12-18T05:11:05.845Z ##[error]toomanyrequests: You have reached your pull rate limit. You may increase the limit by authenticating and upgrading: https://www.docker.com/increase-rate-limit
2026-12-18T05:11:05.901Z ##[error]Process completed with exit code 1.""",
    },
    "flaky_playwright": {
        "title": "Playwright E2E Selector Timeout (Flaky)",
        "provider": "github_actions",
        "repo": "acme/web-checkout",
        "job": "e2e-chromium",
        "log": """2026-12-18T04:42:11.001Z Running 42 tests using 4 workers
2026-12-18T04:42:49.312Z   1) [chromium] › checkout.spec.ts:84:5 › Checkout Flow › submits stripe card payment
2026-12-18T04:42:49.313Z   FAIL src/e2e/checkout.spec.ts
2026-12-18T04:42:49.314Z   Error: locator.click: Timeout 30000ms exceeded.
2026-12-18T04:42:49.315Z   Call log:
2026-12-18T04:42:49.316Z     - waiting for locator('[data-testid="confirm-payment-btn"]')
2026-12-18T04:42:49.400Z ##[error]Process completed with exit code 1.""",
    },
    "oom_killed": {
        "title": "Node Webpack OOMKilled (Exit 137)",
        "provider": "gitlab_ci",
        "repo": "acme/analytics-dashboard",
        "job": "build-frontend-prod",
        "log": """$ npm run build
> vite build --mode production
transforming (4821) node_modules/recharts/es6/index.js
<--- Last few GCs --->
[412:0x55a93c0] 84210 ms: Mark-sweep 1984.2 (2048.0) -> 1979.1 (2048.0) MB
FATAL ERROR: Reached heap limit Allocation failed - JavaScript heap out of memory
Process completed with exit code 137""",
    },
    "ts_compile_error": {
        "title": "TypeScript Type Mismatch (Code Defect)",
        "provider": "github_actions",
        "repo": "acme/web-checkout",
        "job": "typecheck",
        "log": """2026-12-18T03:15:20.111Z > tsc --noEmit
2026-12-18T03:15:24.892Z src/services/billing.ts(47,12): error TS2322: Type 'string' is not assignable to type 'number'.
2026-12-18T03:15:24.893Z src/services/billing.ts(52,29): error TS2339: Property 'currencyCode' does not exist on type 'InvoiceDTO'.
2026-12-18T03:15:24.910Z ##[error]Process completed with exit code 2.""",
    },
    "pytest_db_race": {
        "title": "Postgres Sidecar Connection Refused (Flaky)",
        "provider": "github_actions",
        "repo": "acme/payments-api",
        "job": "integration-tests",
        "log": """2026-12-18T02:10:04.402Z ============================= test session starts ==============================
2026-12-18T02:10:06.112Z FAILED tests/integration/test_ledger.py::test_create_settlement_batch - psycopg.OperationalError: connection to server at "127.0.0.1", port 5432 failed: Connection refused
2026-12-18T02:10:06.115Z E   psycopg.OperationalError: connection to server at "127.0.0.1", port 5432 failed: Connection refused
2026-12-18T02:10:06.200Z ##[error]Process completed with exit code 1.""",
    },
    "npm_eresolve": {
        "title": "npm Peer Dependency Conflict (Dependency)",
        "provider": "jenkins",
        "repo": "acme/design-system",
        "job": "ci-publish-storybook",
        "log": """[01:22:10] + npm ci
[01:22:18] npm error code ERESOLVE
[01:22:18] npm error ERESOLVE could not resolve
[01:22:18] npm error Conflicting peer dependency: react@19.0.0
[01:22:18] npm error Could not resolve dependency: peer react@"^18.0.0" from @acme/ui-charts@2.4.1
[01:22:19] Process completed with exit code 1""",
    },
    "expired_token": {
        "title": "Expired Registry Token 401 (Configuration)",
        "provider": "github_actions",
        "repo": "acme/payments-api",
        "job": "deploy-staging",
        "log": """2026-12-18T01:05:11.002Z Pushing package @acme/payments-sdk@4.12.0
2026-12-18T01:05:12.400Z npm error code E401
2026-12-18T01:05:12.401Z npm error 401 Unauthorized - PUT https://npm.pkg.github.com/@acme%2fpayments-sdk - Bad credentials
2026-12-18T01:05:12.501Z ##[error]Process completed with exit code 1.""",
    },
    "security_trivy": {
        "title": "Trivy Critical CVE Gate (Security)",
        "provider": "gitlab_ci",
        "repo": "acme/auth-gateway",
        "job": "container-security-scan",
        "log": """2026-12-17T22:18:01Z trivy image --exit-code 1 --severity CRITICAL acme/auth-gateway:sha-8812ae
2026-12-17T22:18:14Z acme/auth-gateway:sha-8812ae (debian 12.5)
2026-12-17T22:18:14Z Total: 2 (HIGH: 0, CRITICAL: 2)
2026-12-17T22:18:14Z CVE-2026-1192 openssl 3.0.11 -> fixed in 3.0.15
2026-12-17T22:18:15Z Process completed with exit code 1""",
    },
    "pytest_assertion": {
        "title": "Pytest Unit Test Regression (Code Defect)",
        "provider": "github_actions",
        "repo": "acme/payments-api",
        "job": "unit-tests",
        "log": """2026-12-17T20:44:12Z FAILED tests/unit/test_pricing.py::test_prorated_upgrade_discount - AssertionError: assert Decimal('39.20') == Decimal('49.00')
2026-12-17T20:44:12Z     def test_prorated_upgrade_discount():
2026-12-17T20:44:12Z >       assert calc_upgrade_charge(49, days_left=24) == Decimal('49.00')
2026-12-17T20:44:12Z E       AssertionError: assert Decimal('39.20') == Decimal('49.00')
2026-12-17T20:44:13Z Process completed with exit code 1""",
    },
}


async def _seed_async(db: Session) -> bool:
    existing = db.scalar(select(User).where(User.email == DEMO_EMAIL))
    if existing is not None:
        return False

    org = Organization(
        name="Acme Cloud Corp",
        slug="acme-cloud",
        plan_tier="pro",
        engineer_hourly_rate=105.0,
    )
    db.add(org)
    db.flush()

    user = User(
        email=DEMO_EMAIL,
        full_name="Alex Rivera (VP Eng Demo)",
        password_hash=hash_password(DEMO_PASSWORD),
    )
    db.add(user)
    db.flush()

    db.add(Membership(user_id=user.id, org_id=org.id, role="owner"))
    db.add(
        ApiKey(
            org_id=org.id,
            name="GitHub Actions Production Key",
            key_prefix=DEMO_API_KEY[:16],
            key_hash=hash_api_key(DEMO_API_KEY),
            scopes="analyze,ingest,read",
        )
    )
    db.add(
        AlertRule(
            org_id=org.id,
            name="Platform SRE Slack Alerts",
            channel_type="slack",
            webhook_url="https://hooks.slack.com/services/T00000000/B00000000/DEMO_PLACEHOLDER",
            categories_json='["infrastructure","security"]',
            min_confidence=0.85,
            enabled=False,
        )
    )
    record_audit(
        db,
        org_id=org.id,
        actor_email=DEMO_EMAIL,
        action="org.initialized",
        resource_type="organization",
        resource_id=org.id,
        detail={"plan": "pro", "seeded": True},
    )
    db.commit()

    # Seed realistic 12-day history with recurring clusters (to show real clustering + flakiness!)
    now = utcnow()
    schedule = [
        ("docker_rate_limit", 10, "main", "a1b2c3d", 412, "maya-dev"),
        ("flaky_playwright", 9, "feat/one-click-pay", "b2c3d4e", 415, "liam-fe"),
        ("pytest_db_race", 8, "fix/ledger-rounding", "c3d4e5f", 419, "priya-be"),
        ("docker_rate_limit", 7, "main", "d4e5f6a", 422, "carlos-sre"),
        ("oom_killed", 6, "feat/new-charts", "e5f6a7b", 425, "liam-fe"),
        ("ts_compile_error", 6, "feat/invoice-currency", "f6a7b8c", 428, "liam-fe"),
        ("flaky_playwright", 5, "feat/coupon-ui", "1122334", 431, "sofia-qa"),
        ("npm_eresolve", 4, "chore/react-19", "2233445", 434, "dependabot"),
        ("docker_rate_limit", 3, "main", "3344556", 439, "carlos-sre"),
        ("pytest_db_race", 3, "feat/webhooks-v2", "4455667", 441, "priya-be"),
        ("expired_token", 2, "release/v4.12", "5566778", 444, "release-bot"),
        ("flaky_playwright", 2, "fix/cart-qty", "6677889", 447, "maya-dev"),
        ("security_trivy", 1, "main", "7788990", 450, "sec-scanner"),
        ("pytest_assertion", 1, "feat/proration-tier", "8899001", 452, "priya-be"),
        ("docker_rate_limit", 0, "main", "9900112", 455, "maya-dev"),
        ("flaky_playwright", 0, "feat/apple-pay", "aa11bb2", 458, "liam-fe"),
    ]

    for idx, (sample_key, days_ago, branch, sha, pr_num, actor) in enumerate(schedule, 1):
        sample = SAMPLE_LOGS[sample_key]
        ts = now - timedelta(days=days_ago, hours=(idx % 7))
        await ingest_failure(
            db,
            org,
            raw_log=sample["log"],
            repo_name=sample["repo"],
            provider=sample["provider"],
            run_id=f"gh-{1290 + idx}",
            job_id=f"job-{9900 + idx}",
            job_name=sample["job"],
            branch=branch,
            commit_sha=sha,
            pr_number=pr_num,
            actor=actor,
            run_url=f"https://github.com/{sample['repo']}/actions/runs/{1290 + idx}",
            created_at=ts,
            dispatch_alerts=False,
            enforce_quota=False,
        )

    return True


def seed_demo_data(db: Session) -> bool:
    """Synchronous entrypoint for CLI or startup lifecycle."""
    return asyncio.run(_seed_async(db))


async def seed_demo_data_async(db: Session) -> bool:
    """Async entrypoint for FastAPI lifespan."""
    return await _seed_async(db)
