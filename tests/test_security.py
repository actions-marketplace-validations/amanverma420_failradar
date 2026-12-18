"""Security hardening tests: JWT revocation, OAuth exchange, SSRF, ReDoS, webhooks, scopes, rate limiting."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time

import pytest
from fastapi.testclient import TestClient

from failradar.api.app import create_app
from failradar.api.security_middleware import reset_rate_limiter
from failradar.saas.database import configure_database, init_db
from failradar.saas.security import issue_oauth_exchange_code


@pytest.fixture()
def sec_client(tmp_path, monkeypatch):
    db_path = tmp_path / "sec_failradar.db"
    monkeypatch.setenv("FAILRADAR_DATABASE_URL", f"sqlite:///{db_path}")
    monkeypatch.setenv("FAILRADAR_RATE_LIMIT_ENABLED", "true")
    monkeypatch.setenv("FAILRADAR_STRIPE_WEBHOOK_SECRET", "")
    monkeypatch.setenv("FAILRADAR_DODO_WEBHOOK_SECRET", "whsec_" + base64.b64encode(b"dodo_key_32_bytes").decode())

    from failradar.config import get_settings

    reset_rate_limiter()
    get_settings.cache_clear()
    configure_database(f"sqlite:///{db_path}")
    init_db()

    app = create_app()
    with TestClient(app) as tc:
        yield tc


def _register(client: TestClient, email: str, password: str = "ValidPass1234", org: str = "SecOrg"):
    return client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": password, "full_name": "Sec User", "org_name": org},
    )


def test_security_headers_present(sec_client: TestClient):
    res = sec_client.get("/health")
    assert res.status_code == 200
    assert res.headers["x-content-type-options"] == "nosniff"
    assert res.headers["x-frame-options"] == "DENY"
    assert "frame-ancestors 'none'" in res.headers["content-security-policy"]
    assert res.headers["referrer-policy"] == "strict-origin-when-cross-origin"


def test_password_strength_and_jwt_revocation_on_logout_and_password_change(sec_client: TestClient):
    # Weak password rejected
    r_weak = _register(sec_client, "weak@sec.io", password="short")
    assert r_weak.status_code in (400, 422)
    r_nodigit = _register(sec_client, "nodigit@sec.io", password="onlyletterslongpass")
    assert r_nodigit.status_code == 400

    # Valid registration succeeds
    reg = _register(sec_client, "alice@sec.io", password="StrongPassword99")
    assert reg.status_code == 201
    token_1 = reg.json()["access_token"]
    h1 = {"Authorization": f"Bearer {token_1}"}
    assert sec_client.get("/api/v1/auth/me", headers=h1).status_code == 200

    # Change password -> old token immediately revoked, new token works
    chg = sec_client.post(
        "/api/v1/auth/change-password",
        headers=h1,
        json={"current_password": "StrongPassword99", "new_password": "NewerPassword88"},
    )
    assert chg.status_code == 200
    token_2 = chg.json()["access_token"]
    assert sec_client.get("/api/v1/auth/me", headers=h1).status_code == 401
    assert sec_client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token_2}"}).status_code == 200

    # Logout -> token_2 immediately revoked server-side
    assert sec_client.post("/api/v1/auth/logout", headers={"Authorization": f"Bearer {token_2}"}).status_code == 200
    assert sec_client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token_2}"}).status_code == 401


def test_one_time_oauth_exchange_code_cannot_be_replayed(sec_client: TestClient):
    code = issue_oauth_exchange_code({"access_token": "tok_test_123", "token_type": "bearer"})
    first = sec_client.post("/api/v1/auth/oauth/exchange", json={"code": code})
    assert first.status_code == 200
    assert first.json()["access_token"] == "tok_test_123"
    # Second use must fail
    second = sec_client.post("/api/v1/auth/oauth/exchange", json={"code": code})
    assert second.status_code == 401


def test_api_key_least_privilege_cannot_access_admin_endpoints(sec_client: TestClient):
    reg = _register(sec_client, "ci@sec.io").json()
    ci_key_headers = {"X-API-Key": reg["initial_api_key"]}

    # CI key CAN ingest failures & read analytics
    ing = sec_client.post(
        "/api/v1/failures/ingest",
        headers=ci_key_headers,
        json={"repo_name": "sec/app", "job_name": "test", "raw_log": "No space left on device"},
    )
    assert ing.status_code == 200

    # CI key CANNOT create new API keys, upgrade billing, or rotate webhook secrets
    assert sec_client.post("/api/v1/api-keys", headers=ci_key_headers, json={"name": "escalated"}).status_code == 403
    assert sec_client.post("/api/v1/billing/checkout", headers=ci_key_headers, json={"target_tier": "pro"}).status_code == 403
    assert sec_client.post("/api/v1/org/rotate-webhook-secret", headers=ci_key_headers).status_code == 403


def test_ssrf_and_redos_protections_and_log_secret_redaction(sec_client: TestClient):
    reg = _register(sec_client, "admin@sec.io").json()
    headers = {"Authorization": f"Bearer {reg['access_token']}"}
    # Upgrade to Team in sandbox mode to test alerts & custom rules
    assert sec_client.post("/api/v1/billing/checkout", headers=headers, json={"target_tier": "team"}).status_code == 200

    # SSRF targets blocked on alert rules
    for bad_url in (
        "http://hooks.slack.com/services/a/b/c",
        "https://127.0.0.1/admin",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.5/internal",
        "https://localhost/hook",
    ):
        r = sec_client.post(
            "/api/v1/alerts",
            headers=headers,
            json={"name": "SSRF", "channel_type": "webhook", "webhook_url": bad_url},
        )
        assert r.status_code == 400, f"Expected 400 for {bad_url}, got {r.status_code}"

    # ReDoS nested quantifier blocked on custom rules
    r_redos = sec_client.post(
        "/api/v1/custom-rules",
        headers=headers,
        json={
            "name": "Evil Regex",
            "pattern": "(a+)+$",
            "category": "infrastructure",
            "root_cause": "Backtracking",
        },
    )
    assert r_redos.status_code == 400

    # Secrets in CI logs are automatically scrubbed before DB persistence
    ing = sec_client.post(
        "/api/v1/failures/ingest",
        headers=headers,
        json={
            "repo_name": "sec/backend",
            "job_name": "deploy",
            "raw_log": "Error deploying with ghp_1234567890abcdefghijklmno and AKIAIOSFODNN7EXAMPLE password=mySecretValue99",
        },
    ).json()
    detail = sec_client.get(f"/api/v1/failures/{ing['failure']['id']}", headers=headers).json()
    assert "ghp_1234567890" not in detail["raw_log_excerpt"]
    assert "AKIAIOSFODNN7EXAMPLE" not in detail["raw_log_excerpt"]
    assert "mySecretValue99" not in detail["raw_log_excerpt"]


def test_fail_closed_webhooks_and_replay_protection(sec_client: TestClient):
    reg = _register(sec_client, "hooks@sec.io").json()
    slug = reg["organization"]["slug"]

    # GitHub webhook with NO signature header must be rejected (fail-closed)
    r_gh = sec_client.post(
        f"/api/v1/webhooks/github/{slug}",
        json={"action": "completed", "repository": {"full_name": "a/b"}},
        headers={"X-GitHub-Event": "workflow_job"},
    )
    assert r_gh.status_code == 401

    # Unconfigured Stripe webhook secret must refuse unsigned payloads (503)
    r_stripe = sec_client.post("/api/v1/webhooks/stripe", json={"type": "checkout.session.completed"})
    assert r_stripe.status_code == 503

    # Stale Dodo webhook timestamp (>5 min old) must be rejected (replay protection)
    stale_ts = str(int(time.time()) - 900)
    payload = json.dumps({"type": "subscription.active", "data": {}}).encode("utf-8")
    sig = base64.b64encode(
        hmac.new(b"dodo_key_32_bytes", f"msg_old.{stale_ts}.".encode() + payload, hashlib.sha256).digest()
    ).decode("utf-8")
    r_stale = sec_client.post(
        "/api/v1/webhooks/dodo",
        content=payload,
        headers={
            "webhook-id": "msg_old",
            "webhook-timestamp": stale_ts,
            "webhook-signature": f"v1,{sig}",
            "Content-Type": "application/json",
        },
    )
    assert r_stale.status_code == 400


def test_auth_rate_limiter_blocks_brute_force(sec_client: TestClient):
    reset_rate_limiter()
    statuses = []
    for _ in range(17):
        r = sec_client.post("/api/v1/auth/login", json={"email": "nobody@sec.io", "password": "wrongpassword1"})
        statuses.append(r.status_code)
    assert 429 in statuses
