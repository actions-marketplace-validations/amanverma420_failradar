"""Sample CI log snippets used exclusively for testing the public in-memory log parser."""

from __future__ import annotations

SAMPLE_LOGS: dict[str, dict[str, str]] = {
    "docker_rate_limit": {
        "title": "Docker Hub 429 Rate Limit",
        "provider": "github_actions",
        "job": "build-docker-image",
        "log": """2026-12-18T05:11:02.104Z ##[group]Run docker/build-push-action@v6
2026-12-18T05:11:04.221Z #4 [internal] load metadata for docker.io/library/python:3.12-slim
2026-12-18T05:11:05.844Z #4 ERROR: failed to copy: httpReadSeeker: failed open: unexpected status code https://registry-1.docker.io/v2/library/python/manifests/sha256:9f82a: 429 Too Many Requests
2026-12-18T05:11:05.845Z ##[error]toomanyrequests: You have reached your pull rate limit. You may increase the limit by authenticating and upgrading: https://www.docker.com/increase-rate-limit
2026-12-18T05:11:05.901Z ##[error]Process completed with exit code 1.""",
    },
    "flaky_playwright": {
        "title": "Playwright Selector Timeout",
        "provider": "github_actions",
        "job": "e2e-chromium",
        "log": """2026-12-18T04:42:11.001Z Running 42 tests using 4 workers
2026-12-18T04:42:49.312Z   1) [chromium] > checkout.spec.ts:84:5 > Checkout Flow > submits card payment
2026-12-18T04:42:49.313Z   FAIL src/e2e/checkout.spec.ts
2026-12-18T04:42:49.314Z   Error: locator.click: Timeout 30000ms exceeded.
2026-12-18T04:42:49.315Z   Call log:
2026-12-18T04:42:49.316Z     - waiting for locator('[data-testid="confirm-payment-btn"]')
2026-12-18T04:42:49.400Z ##[error]Process completed with exit code 1.""",
    },
    "oom_killed": {
        "title": "Node Heap OOM (Exit 137)",
        "provider": "gitlab_ci",
        "job": "build-frontend",
        "log": """$ npm run build
> vite build --mode production
transforming (4821) node_modules/recharts/es6/index.js
<--- Last few GCs --->
[412:0x55a93c0] 84210 ms: Mark-sweep 1984.2 (2048.0) -> 1979.1 (2048.0) MB
FATAL ERROR: Reached heap limit Allocation failed - JavaScript heap out of memory
Process completed with exit code 137""",
    },
    "ts_compile_error": {
        "title": "TypeScript Type Error",
        "provider": "github_actions",
        "job": "typecheck",
        "log": """2026-12-18T03:15:20.111Z > tsc --noEmit
2026-12-18T03:15:24.892Z src/services/billing.ts(47,12): error TS2322: Type 'string' is not assignable to type 'number'.
2026-12-18T03:15:24.893Z src/services/billing.ts(52,29): error TS2339: Property 'currencyCode' does not exist on type 'InvoiceDTO'.
2026-12-18T03:15:24.910Z ##[error]Process completed with exit code 2.""",
    },
    "pytest_db_race": {
        "title": "Postgres Connection Refused",
        "provider": "github_actions",
        "job": "integration-tests",
        "log": """2026-12-18T02:10:04.402Z ============================= test session starts ==============================
2026-12-18T02:10:06.112Z FAILED tests/integration/test_ledger.py::test_create_settlement_batch - psycopg.OperationalError: connection to server at "127.0.0.1", port 5432 failed: Connection refused
2026-12-18T02:10:06.115Z E   psycopg.OperationalError: connection to server at "127.0.0.1", port 5432 failed: Connection refused
2026-12-18T02:10:06.200Z ##[error]Process completed with exit code 1.""",
    },
    "npm_eresolve": {
        "title": "npm Peer Dependency Conflict",
        "provider": "jenkins",
        "job": "ci-install",
        "log": """[01:22:10] + npm ci
[01:22:18] npm error code ERESOLVE
[01:22:18] npm error ERESOLVE could not resolve
[01:22:18] npm error Conflicting peer dependency: react@19.0.0
[01:22:18] npm error Could not resolve dependency: peer react@"^18.0.0" from @ui/charts@2.4.1
[01:22:19] Process completed with exit code 1""",
    },
}
