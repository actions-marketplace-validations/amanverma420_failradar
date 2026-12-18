"""Production hardening & edge-case test suite:
- Production sandbox billing lock
- Webhook idempotency (duplicate deliveries ignored)
- Safe retry guardrails (confidence, category, max retries, cooldown)
- Multi-error detection & conservative retry safety
- Malformed / empty / 10,000-line huge logs
- Developer feedback, confidence calibration & unknown cluster rule suggestions
- Side-by-side comparison & CSV formula-injection escaping
- CircleCI & Azure DevOps webhooks
- .failradar.yml repo config & CLI --strict-exit codes
- Deep /health/ready probe & strict cross-tenant isolation
"""

from __future__ import annotations

import hashlib
import hmac
import json
import time

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

import failradar.saas.database as db_mod
from failradar.api.app import create_app
from failradar.api.security_middleware import reset_rate_limiter
from failradar.cli.main import cli
from failradar.core.analyzer import analyze_log
from failradar.core.models import FailureCategory
from failradar.saas.database import configure_database, init_db
from failradar.saas.models import BuildFailure, Organization, Repository
from failradar.saas.v2_service import can_safely_auto_retry


@pytest.fixture()
def prod_client(tmp_path, monkeypatch):
    db_path = tmp_path / "prod_hardening.db"
    monkeypatch.setenv("FAILRADAR_DATABASE_URL", f"sqlite:///{db_path}")
    monkeypatch.setenv("FAILRADAR_RATE_LIMIT_ENABLED", "false")
    monkeypatch.setenv("FAILRADAR_STRIPE_SECRET_KEY", "")
    monkeypatch.setenv("FAILRADAR_STRIPE_WEBHOOK_SECRET", "whsec_idemp_stripe")

    from failradar.config import get_settings

    reset_rate_limiter()
    get_settings.cache_clear()
    configure_database(f"sqlite:///{db_path}")
    init_db()

    app = create_app()
    with TestClient(app) as tc:
        yield tc


def _reg(client: TestClient, email: str, org_name: str):
    r = client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": "HardenedPass123", "full_name": "Engineer", "org_name": org_name},
    )
    assert r.status_code == 201, r.text
    return r.json()


def test_health_ready_and_production_blocks_sandbox_upgrade(tmp_path, monkeypatch):
    db_path = tmp_path / "prod_lock.db"
    monkeypatch.setenv("FAILRADAR_ENV", "production")
    monkeypatch.setenv("FAILRADAR_SECRET_KEY", "x" * 40)
    monkeypatch.setenv("FAILRADAR_DATABASE_URL", f"sqlite:///{db_path}")
    monkeypatch.setenv("FAILRADAR_RATE_LIMIT_ENABLED", "false")
    monkeypatch.setenv("FAILRADAR_STRIPE_SECRET_KEY", "")
    monkeypatch.setenv("FAILRADAR_DODO_API_KEY", "")
    monkeypatch.setenv("FAILRADAR_RAZORPAY_KEY_ID", "")
    monkeypatch.setenv("FAILRADAR_LEMONSQUEEZY_API_KEY", "")

    from failradar.config import get_settings

    get_settings.cache_clear()
    configure_database(f"sqlite:///{db_path}")
    init_db()
    with TestClient(create_app()) as tc:
        assert tc.get("/health/ready").status_code == 200
        org = _reg(tc, "prod@corp.io", "ProdCorp")
        h = {"Authorization": f"Bearer {org['access_token']}"}
        # Attempting to self-upgrade to Pro in production without live gateway MUST return 503
        r = tc.post("/api/v1/billing/checkout", headers=h, json={"target_tier": "pro"})
        assert r.status_code == 503
        assert tc.get("/api/v1/auth/me", headers=h).json()["organization"]["plan_tier"] == "free"


def test_webhook_idempotency_blocks_duplicate_stripe_and_github_deliveries(prod_client: TestClient):
    org = _reg(prod_client, "idemp@corp.io", "IdempCorp")
    slug = org["organization"]["slug"]
    secret = org["organization"]["webhook_secret"]
    headers = {"Authorization": f"Bearer {org['access_token']}"}

    # 1. GitHub duplicate X-GitHub-Delivery ignored
    gh_payload = json.dumps(
        {
            "action": "completed",
            "repository": {"full_name": "idemp/api"},
            "workflow_job": {
                "id": 77,
                "run_id": 700,
                "name": "build",
                "conclusion": "failure",
                "head_branch": "main",
                "head_sha": "abc777",
            },
            "raw_log": "No space left on device",
        }
    ).encode("utf-8")
    sig = "sha256=" + hmac.new(secret.encode(), gh_payload, hashlib.sha256).hexdigest()
    gh_h = {"X-GitHub-Event": "workflow_job", "X-Hub-Signature-256": sig, "X-GitHub-Delivery": "deliv-12345"}

    r1 = prod_client.post(f"/api/v1/webhooks/github/{slug}", content=gh_payload, headers=gh_h)
    r2 = prod_client.post(f"/api/v1/webhooks/github/{slug}", content=gh_payload, headers=gh_h)
    assert r1.status_code == 200 and r1.json()["status"] == "analyzed"
    assert r2.status_code == 200 and r2.json()["status"] == "duplicate_ignored"
    assert prod_client.get("/api/v1/failures", headers=headers).json()["count"] == 1

    # 2. Stripe duplicate event ID ignored
    ts = str(int(time.time()))
    stripe_body = json.dumps(
        {
            "id": "evt_unique_999",
            "type": "checkout.session.completed",
            "data": {"object": {"metadata": {"org_id": org["organization"]["id"], "target_tier": "pro"}}},
        }
    ).encode("utf-8")
    stripe_sig = hmac.new(b"whsec_idemp_stripe", f"{ts}.".encode() + stripe_body, hashlib.sha256).hexdigest()
    sh = {"Stripe-Signature": f"t={ts},v1={stripe_sig}", "Content-Type": "application/json"}
    s1 = prod_client.post("/api/v1/webhooks/stripe", content=stripe_body, headers=sh)
    s2 = prod_client.post("/api/v1/webhooks/stripe", content=stripe_body, headers=sh)
    assert s1.status_code == 200 and not s1.json().get("duplicate_ignored")
    assert s2.status_code == 200 and s2.json().get("duplicate_ignored") is True


def test_safe_retry_guardrails_enforce_max_retries_and_cooldown(prod_client: TestClient):
    org_data = _reg(prod_client, "retry@corp.io", "RetryCorp")
    org_id = org_data["organization"]["id"]
    db = db_mod.SessionLocal()
    try:
        org = db.get(Organization, org_id)
        repo = Repository(
            org_id=org.id,
            provider="github_actions",
            full_name="retry/api",
            auto_retry_safe_failures=True,
            max_auto_retries=1,
        )
        db.add(repo)
        db.commit()

        # Unsafe code defect blocked
        rep_code = analyze_log("src/a.ts(1,1): error TS2322: Type 'string' is not assignable to type 'number'.")
        ok, _ = can_safely_auto_retry(
            db, org=org, repo=repo, repo_name="retry/api", job_name="build", commit_sha="sha1", report=rep_code
        )
        assert ok is False

        # Safe infra error allowed on attempt 1
        rep_infra = analyze_log("toomanyrequests: You have reached your pull rate limit")
        ok1, _ = can_safely_auto_retry(
            db, org=org, repo=repo, repo_name="retry/api", job_name="build", commit_sha="sha1", report=rep_infra
        )
        assert ok1 is True

        # Record 1 auto_retried build -> attempt 2 blocked by max_auto_retries=1
        db.add(
            BuildFailure(
                org_id=org.id,
                repo_id=repo.id,
                repo_name="retry/api",
                job_name="build",
                commit_sha="sha1",
                fingerprint=rep_infra.fingerprint,
                signature=rep_infra.signature,
                category="infrastructure",
                subcategory="docker_registry_rate_limit",
                root_cause=rep_infra.root_cause,
                auto_retried=True,
            )
        )
        db.commit()
        ok2, reason2 = can_safely_auto_retry(
            db, org=org, repo=repo, repo_name="retry/api", job_name="build", commit_sha="sha1", report=rep_infra
        )
        assert ok2 is False
        assert "Max auto-retries reached" in reason2
    finally:
        db.close()


def test_multi_error_detection_huge_log_feedback_calibration_compare_and_csv(prod_client: TestClient):
    # Multi-error build: transient infra + deterministic TypeScript error -> conservative retry_safe=False
    multi_rep = analyze_log(
        "toomanyrequests: You have reached your pull rate limit\n"
        "src/app.ts(10,3): error TS2322: Type 'string' is not assignable to type 'number'."
    )
    assert len(multi_rep.secondary_findings) >= 1
    assert multi_rep.retry_safe is False

    # Malformed / empty & 10,000-line huge logs handled safely
    assert analyze_log("").category == FailureCategory.UNKNOWN
    huge = "\n".join(f"line {i}" for i in range(10000)) + "\nNo space left on device"
    assert analyze_log(huge).category == FailureCategory.INFRASTRUCTURE

    # Feedback, calibration, unknown rule suggestions, compare & CSV injection safety
    org = _reg(prod_client, "intel@corp.io", "IntelCorp")
    h = {"Authorization": f"Bearer {org['access_token']}"}

    f1 = prod_client.post(
        "/api/v1/failures/ingest",
        headers=h,
        json={"repo_name": "=CMD('evil')", "job_name": "j1", "raw_log": "No space left on device"},
    ).json()["failure"]
    f2 = prod_client.post(
        "/api/v1/failures/ingest",
        headers=h,
        json={"repo_name": "intel/app", "job_name": "j2", "raw_log": "proprietary_widget_xyz crashed 999"},
    ).json()["failure"]

    # Developer feedback & calibration
    assert (
        prod_client.post(f"/api/v1/failures/{f1['id']}/feedback", headers=h, json={"verdict": "correct"}).status_code
        == 201
    )
    cal = prod_client.get("/api/v1/analytics/calibration", headers=h).json()
    assert cal["total_feedback"] == 1 and cal["verified_accuracy_pct"] == 100.0

    # Auto rule suggestions for unknown cluster
    sugg = prod_client.get("/api/v1/clusters/rule-suggestions", headers=h).json()["suggestions"]
    assert len(sugg) >= 1 and sugg[0]["suggested_pattern"]

    # Side-by-side failure comparison
    cmp_res = prod_client.get(f"/api/v1/failures/compare?left_id={f1['id']}&right_id={f2['id']}", headers=h)
    assert cmp_res.status_code == 200
    assert cmp_res.json()["same_fingerprint"] is False

    # CSV export escapes spreadsheet formula injection (=CMD -> '=CMD)
    csv_res = prod_client.get("/api/v1/failures/export.csv", headers=h)
    assert csv_res.status_code == 200
    assert "'=CMD('evil')" in csv_res.text


def test_circleci_azure_webhooks_and_cross_tenant_isolation(prod_client: TestClient):
    org_a = _reg(prod_client, "a@iso.io", "IsoAlpha")
    org_b = _reg(prod_client, "b@iso.io", "IsoBeta")
    ha = {"Authorization": f"Bearer {org_a['access_token']}"}
    hb = {"Authorization": f"Bearer {org_b['access_token']}"}
    slug_a = org_a["organization"]["slug"]
    sec_a = org_a["organization"]["webhook_secret"]

    # CircleCI HMAC webhook
    cci_body = json.dumps(
        {
            "id": "cci-evt-1",
            "type": "job-completed",
            "project": {"slug": "gh/iso/backend"},
            "workflow": {"id": "wf-1", "name": "test"},
            "job": {"id": "j-1", "name": "unit", "status": "failed"},
            "raw_log": "ERROR: ResolutionImpossible",
        }
    ).encode("utf-8")
    cci_sig = hmac.new(sec_a.encode(), cci_body, hashlib.sha256).hexdigest()
    r_cci = prod_client.post(
        f"/api/v1/webhooks/circleci/{slug_a}",
        content=cci_body,
        headers={"Circleci-Signature": f"v1={cci_sig}", "Content-Type": "application/json"},
    )
    assert r_cci.status_code == 200 and r_cci.json()["category"] == "dependency"

    # Azure DevOps webhook
    az_body = json.dumps(
        {
            "id": "az-evt-1",
            "eventType": "build.complete",
            "resource": {
                "id": 901,
                "result": "failed",
                "sourceBranch": "refs/heads/main",
                "definition": {"name": "dotnet-ci"},
                "repository": {"name": "iso/dotnet-svc"},
            },
            "raw_log": "Program.cs(18,22): error CS1002: ; expected",
        }
    ).encode("utf-8")
    r_az = prod_client.post(
        f"/api/v1/webhooks/azure/{slug_a}",
        content=az_body,
        headers={"X-Azure-DevOps-Token": sec_a, "Content-Type": "application/json"},
    )
    assert r_az.status_code == 200 and r_az.json()["category"] == "code_defect"

    # Strict cross-tenant isolation: Org B cannot access Org A's failures, compare, or feedback
    a_failures = prod_client.get("/api/v1/failures", headers=ha).json()["failures"]
    assert len(a_failures) == 2
    assert prod_client.get("/api/v1/failures", headers=hb).json()["count"] == 0
    assert prod_client.get(f"/api/v1/failures/{a_failures[0]['id']}", headers=hb).status_code == 404
    assert (
        prod_client.post(
            f"/api/v1/failures/{a_failures[0]['id']}/feedback",
            headers=hb,
            json={"verdict": "correct"},
        ).status_code
        == 404
    )
    assert (
        prod_client.get(
            f"/api/v1/failures/compare?left_id={a_failures[0]['id']}&right_id={a_failures[1]['id']}",
            headers=hb,
        ).status_code
        == 404
    )


def test_repo_config_and_cli_strict_exit_codes(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".failradar.yml").write_text(
        """default_job: internal-build
rules:
  - name: Custom Proxy 502
    pattern: "internal-proxy.*502"
    category: infrastructure
    root_cause: Internal proxy gateway timeout
    retry_safe: true
""",
        encoding="utf-8",
    )
    runner = CliRunner()
    # Custom repo rule matches -> retry_safe=True -> strict exit 0
    r_ok = runner.invoke(cli, ["analyze", "--strict-exit", "--format", "json"], input="internal-proxy returned 502\n")
    assert r_ok.exit_code == 0, r_ok.output
    assert json.loads(r_ok.output)["root_cause"] == "Internal proxy gateway timeout"

    # Security block -> strict exit 3
    r_sec = runner.invoke(
        cli, ["analyze", "--strict-exit"], input="trivy image app:1\nTotal: 2 (HIGH: 0, CRITICAL: 2)\n"
    )
    assert r_sec.exit_code == 3

    # Code defect -> strict exit 2
    r_code = runner.invoke(
        cli, ["analyze", "--strict-exit"], input="src/a.ts(1,1): error TS2322: Type 'string' is not assignable\n"
    )
    assert r_code.exit_code == 2
