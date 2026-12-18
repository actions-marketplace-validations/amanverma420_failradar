"""End-to-end tests for FailRadar multi-tenant SaaS API, webhooks, quotas, and billing."""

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
from failradar.saas.database import Base, configure_database, init_db


@pytest.fixture()
def client(tmp_path, monkeypatch):
    db_path = tmp_path / "test_failradar.db"
    monkeypatch.setenv("FAILRADAR_DATABASE_URL", f"sqlite:///{db_path}")
    monkeypatch.setenv("FAILRADAR_RATE_LIMIT_ENABLED", "false")
    monkeypatch.setenv("FAILRADAR_STRIPE_SECRET_KEY", "")
    monkeypatch.setenv("FAILRADAR_STRIPE_WEBHOOK_SECRET", "whsec_test_stripe")
    monkeypatch.setenv("FAILRADAR_RAZORPAY_WEBHOOK_SECRET", "rzp_test_secret")
    monkeypatch.setenv("FAILRADAR_LEMONSQUEEZY_WEBHOOK_SECRET", "ls_test_secret")
    monkeypatch.setenv("FAILRADAR_DODO_WEBHOOK_SECRET", "whsec_" + base64.b64encode(b"dodo_secret_bytes_32").decode())

    from failradar.config import get_settings

    reset_rate_limiter()
    get_settings.cache_clear()
    configure_database(f"sqlite:///{db_path}")
    init_db()

    app = create_app()
    with TestClient(app) as tc:
        yield tc

    Base.metadata.drop_all(bind=None) if False else None


def _register_org(client: TestClient, email: str, org_name: str):
    r = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": "strongpassword123",
            "full_name": "Founder Test",
            "org_name": org_name,
        },
    )
    assert r.status_code == 201, r.text
    return r.json()


def test_health_and_public_sandbox(client: TestClient):
    assert client.get("/health").status_code == 200
    for legal_path in ("/terms", "/privacy", "/refund"):
        res = client.get(legal_path)
        assert res.status_code == 200
        assert "amanv2225@gmail.com" in res.text
    r = client.post(
        "/api/v1/public/analyze",
        json={"raw_log": "No space left on device\nProcess completed with exit code 1", "job_name": "build"},
    )
    assert r.status_code == 200
    body = r.json()
    assert body["analysis"]["category"] == "infrastructure"
    assert body["analysis"]["retry_safe"] is True
    assert "FailRadar CI Triage" in body["pr_markdown"]


def test_auth_multi_tenancy_and_api_key_flow(client: TestClient):
    org_a = _register_org(client, "alice@alpha.io", "Alpha Corp")
    org_b = _register_org(client, "bob@beta.io", "Beta Corp")

    headers_a = {"Authorization": f"Bearer {org_a['access_token']}"}
    headers_b = {"Authorization": f"Bearer {org_b['access_token']}"}
    apikey_a = {"X-API-Key": org_a["initial_api_key"]}

    # Ingest failure into Org A using API Key (just like CLI / GitHub Action)
    ing = client.post(
        "/api/v1/failures/ingest",
        headers=apikey_a,
        json={
            "repo_name": "alpha/core-api",
            "job_name": "pytest",
            "branch": "main",
            "raw_log": "FAILED tests/test_auth.py::test_login - AssertionError: assert 401 == 200",
        },
    )
    assert ing.status_code == 200
    failure_id = ing.json()["failure"]["id"]

    # Org A sees its failure; Org B sees 0 failures (strict multi-tenant isolation)
    list_a = client.get("/api/v1/failures", headers=headers_a).json()
    list_b = client.get("/api/v1/failures", headers=headers_b).json()
    assert list_a["count"] == 1
    assert list_b["count"] == 0
    assert client.get(f"/api/v1/failures/{failure_id}", headers=headers_b).status_code == 404

    # Analytics reflects factual failure metrics
    analytics = client.get("/api/v1/analytics", headers=headers_a).json()
    assert analytics["summary"]["total_failures"] == 1
    assert analytics["summary"]["distinct_clusters"] == 1


def test_plan_gating_and_sandbox_upgrade_and_stripe_webhook(client: TestClient):
    org = _register_org(client, "founder@startup.io", "Startup Inc")
    headers = {"Authorization": f"Bearer {org['access_token']}"}

    # Free plan allows 2 repositories max
    assert client.post("/api/v1/repositories", headers=headers, json={"full_name": "startup/api"}).status_code == 201
    assert client.post("/api/v1/repositories", headers=headers, json={"full_name": "startup/web"}).status_code == 201
    # 3rd repo blocked with 402 Payment Required
    r3 = client.post("/api/v1/repositories", headers=headers, json={"full_name": "startup/mobile"})
    assert r3.status_code == 402

    # Free plan cannot add Slack alerts
    r_alert = client.post(
        "/api/v1/alerts",
        headers=headers,
        json={"name": "SRE Slack", "channel_type": "slack", "webhook_url": "https://hooks.slack.com/services/a/b/c"},
    )
    assert r_alert.status_code == 402

    # Upgrade to Pro via sandbox checkout
    up = client.post("/api/v1/billing/checkout", headers=headers, json={"target_tier": "pro"})
    assert up.status_code == 200
    assert up.json()["active_plan_tier"] == "pro"

    # Now 3rd repo AND Slack alert succeed!
    assert client.post("/api/v1/repositories", headers=headers, json={"full_name": "startup/mobile"}).status_code == 201
    assert (
        client.post(
            "/api/v1/alerts",
            headers=headers,
            json={"name": "SRE Slack", "channel_type": "slack", "webhook_url": "https://hooks.slack.com/services/a/b/c"},
        ).status_code
        == 201
    )

    # Verify Stripe webhook signature & plan upgrade to Team
    stripe_event = {
        "type": "checkout.session.completed",
        "data": {
            "object": {
                "customer": "cus_123",
                "subscription": "sub_123",
                "metadata": {"org_id": org["organization"]["id"], "target_tier": "team"},
            }
        },
    }
    raw_body = json.dumps(stripe_event).encode("utf-8")
    ts = str(int(time.time()))
    sig = hmac.new(b"whsec_test_stripe", f"{ts}.".encode() + raw_body, hashlib.sha256).hexdigest()
    w = client.post(
        "/api/v1/webhooks/stripe",
        content=raw_body,
        headers={"Stripe-Signature": f"t={ts},v1={sig}", "Content-Type": "application/json"},
    )
    assert w.status_code == 200
    me = client.get("/api/v1/auth/me", headers=headers).json()
    assert me["organization"]["plan_tier"] == "team"


def test_github_webhook_hmac_verification_and_clustering(client: TestClient):
    org = _register_org(client, "ci@acme.dev", "Acme Webhook Co")
    slug = org["organization"]["slug"]
    secret = org["organization"]["webhook_secret"]
    headers_jwt = {"Authorization": f"Bearer {org['access_token']}"}

    payload = {
        "action": "completed",
        "repository": {"full_name": "acme/billing"},
        "workflow_job": {
            "id": 9001,
            "run_id": 5001,
            "name": "build-container",
            "conclusion": "failure",
            "head_branch": "main",
            "head_sha": "abc1234",
            "html_url": "https://github.com/acme/billing/actions/runs/5001",
        },
        "raw_log": "toomanyrequests: You have reached your pull rate limit",
    }
    body = json.dumps(payload).encode("utf-8")
    good_sig = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()

    # Bad signature rejected
    bad = client.post(
        f"/api/v1/webhooks/github/{slug}",
        content=body,
        headers={"X-GitHub-Event": "workflow_job", "X-Hub-Signature-256": "sha256=deadbeef"},
    )
    assert bad.status_code == 401

    # Valid signature accepted twice -> deduplicated into 1 FailureCluster with occurrence_count=2
    for run_num in (5001, 5002):
        payload["workflow_job"]["run_id"] = run_num
        b = json.dumps(payload).encode("utf-8")
        s = "sha256=" + hmac.new(secret.encode(), b, hashlib.sha256).hexdigest()
        res = client.post(
            f"/api/v1/webhooks/github/{slug}",
            content=b,
            headers={"X-GitHub-Event": "workflow_job", "X-Hub-Signature-256": s},
        )
        assert res.status_code == 200
        assert res.json()["category"] == "infrastructure"
        assert res.json()["retry_safe"] is True

    clusters = client.get("/api/v1/clusters", headers=headers_jwt).json()["clusters"]
    assert len(clusters) == 1
    assert clusters[0]["occurrence_count"] == 2


def test_auth_providers_github_oauth_guard_and_roi_report(client: TestClient):
    providers = client.get("/api/v1/auth/providers").json()
    assert providers["github_oauth_enabled"] is False
    assert providers["llm_fallback_enabled"] is False

    # Without env vars configured, /auth/github cleanly returns 501 with setup hint
    r_gh = client.get("/api/v1/auth/github", follow_redirects=False)
    assert r_gh.status_code == 501

    # Executive ROI Digest report works end-to-end
    org = _register_org(client, "vp@scaleup.io", "ScaleUp Eng")
    headers = {"Authorization": f"Bearer {org['access_token']}"}
    client.post(
        "/api/v1/failures/ingest",
        headers=headers,
        json={
            "repo_name": "scaleup/api",
            "job_name": "docker",
            "raw_log": "toomanyrequests: You have reached your pull rate limit",
        },
    )
    rep = client.get("/api/v1/analytics/roi-report?days=30", headers=headers)
    assert rep.status_code == 200
    body = rep.json()
    assert "ScaleUp Eng" in body["subject"]
    assert "FailRadar CI/CD Reliability Summary" in body["markdown"]
    assert body["summary"]["retry_safe_count"] == 1


def test_v11_custom_rules_github_app_manifest_quarantine_and_digest(client: TestClient):
    org = _register_org(client, "lead@enterprise.io", "Enterprise Labs")
    headers = {"Authorization": f"Bearer {org['access_token']}"}

    # Free plan blocked from custom rules (402)
    r_block = client.post(
        "/api/v1/custom-rules",
        headers=headers,
        json={
            "name": "Internal Nexus 503",
            "pattern": r"nexus\.internal.*503",
            "category": "infrastructure",
            "root_cause": "Internal Nexus artifact proxy returned 503",
            "retry_safe": True,
        },
    )
    assert r_block.status_code == 402

    # Upgrade to Team plan -> Custom Rules unlocked!
    assert client.post("/api/v1/billing/checkout", headers=headers, json={"target_tier": "team"}).status_code == 200

    r_rule = client.post(
        "/api/v1/custom-rules",
        headers=headers,
        json={
            "name": "Internal Nexus 503",
            "pattern": r"nexus\.internal.*503",
            "category": "infrastructure",
            "root_cause": "Internal Nexus artifact proxy returned 503",
            "retry_safe": True,
            "owner_team": "Build Infra",
            "suggested_action": "Retry build or ping #build-infra",
        },
    )
    assert r_rule.status_code == 201

    # Ingest a log matching the custom rule -> classified by custom org rule!
    ing = client.post(
        "/api/v1/failures/ingest",
        headers=headers,
        json={
            "repo_name": "enterprise/monorepo",
            "job_name": "maven-build",
            "raw_log": "Failed to fetch artifact from https://nexus.internal.corp/repo: HTTP 503",
        },
    )
    assert ing.status_code == 200
    assert ing.json()["analysis"]["root_cause"] == "Internal Nexus artifact proxy returned 503"
    assert ing.json()["analysis"]["retry_safe"] is True
    assert ing.json()["analysis"]["rule_id"].startswith("custom_")

    # Quarantine issue generation from created cluster
    clusters = client.get("/api/v1/clusters", headers=headers).json()["clusters"]
    assert len(clusters) == 1
    q = client.post(f"/api/v1/clusters/{clusters[0]['id']}/quarantine-issue", headers=headers, json={})
    assert q.status_code == 200
    assert "[FailRadar Quarantine]" in q.json()["title"]

    # 1-Click GitHub App Manifest
    m = client.get("/api/v1/integrations/github-app/manifest", headers=headers)
    assert m.status_code == 200
    assert "webhooks/github/" in m.json()["manifest"]["hook_attributes"]["url"]

    # Dispatch weekly ROI digest (0 targets since no active webhooks configured)
    d = client.post("/api/v1/analytics/roi-report/send", headers=headers, json={"days": 7})
    assert d.status_code == 200
    assert d.json()["targets_attempted"] == 0


def test_razorpay_lemonsqueezy_and_dodo_webhooks(client: TestClient):
    org = _register_org(client, "billing@global.dev", "Global SaaS Co")
    org_id = org["organization"]["id"]
    headers = {"Authorization": f"Bearer {org['access_token']}"}

    # 1. Razorpay webhook: invalid signature rejected, valid upgrades to pro
    rzp_payload = json.dumps(
        {
            "event": "subscription.activated",
            "payload": {
                "subscription": {
                    "entity": {
                        "id": "sub_rzp_001",
                        "customer_id": "cust_rzp_001",
                        "notes": {"org_id": org_id, "target_tier": "pro"},
                    }
                }
            },
        }
    ).encode("utf-8")
    assert (
        client.post(
            "/api/v1/webhooks/razorpay",
            content=rzp_payload,
            headers={"X-Razorpay-Signature": "bad", "Content-Type": "application/json"},
        ).status_code
        == 400
    )
    rzp_sig = hmac.new(b"rzp_test_secret", rzp_payload, hashlib.sha256).hexdigest()
    assert (
        client.post(
            "/api/v1/webhooks/razorpay",
            content=rzp_payload,
            headers={"X-Razorpay-Signature": rzp_sig, "Content-Type": "application/json"},
        ).status_code
        == 200
    )
    assert client.get("/api/v1/auth/me", headers=headers).json()["organization"]["plan_tier"] == "pro"

    # 2. Lemon Squeezy webhook: upgrades to team
    ls_payload = json.dumps(
        {
            "meta": {
                "event_name": "subscription_created",
                "custom_data": {"org_id": org_id, "target_tier": "team"},
            },
            "data": {"id": "sub_ls_002", "attributes": {"status": "active", "customer_id": 7711}},
        }
    ).encode("utf-8")
    ls_sig = hmac.new(b"ls_test_secret", ls_payload, hashlib.sha256).hexdigest()
    assert (
        client.post(
            "/api/v1/webhooks/lemonsqueezy",
            content=ls_payload,
            headers={"X-Signature": ls_sig, "Content-Type": "application/json"},
        ).status_code
        == 200
    )
    assert client.get("/api/v1/auth/me", headers=headers).json()["organization"]["plan_tier"] == "team"

    # 3. Dodo Payments Standard Webhooks: upgrades to enterprise, then cancels back to free
    dodo_payload = json.dumps(
        {
            "type": "subscription.active",
            "data": {
                "subscription_id": "sub_dodo_003",
                "customer": {"customer_id": "cus_dodo_003"},
                "metadata": {"org_id": org_id, "target_tier": "enterprise"},
            },
        }
    ).encode("utf-8")
    msg_id = "msg_001"
    ts = str(int(time.time()))
    dodo_sig = base64.b64encode(
        hmac.new(b"dodo_secret_bytes_32", f"{msg_id}.{ts}.".encode() + dodo_payload, hashlib.sha256).digest()
    ).decode("utf-8")
    assert (
        client.post(
            "/api/v1/webhooks/dodo",
            content=dodo_payload,
            headers={
                "webhook-id": msg_id,
                "webhook-timestamp": ts,
                "webhook-signature": f"v1,{dodo_sig}",
                "Content-Type": "application/json",
            },
        ).status_code
        == 200
    )
    assert client.get("/api/v1/auth/me", headers=headers).json()["organization"]["plan_tier"] == "enterprise"

    # Cancel via Dodo -> back to free (distinct webhook-id for idempotency)
    cancel_msg_id = "msg_002"
    dodo_cancel = json.dumps(
        {
            "type": "subscription.cancelled",
            "data": {"subscription_id": "sub_dodo_003", "metadata": {"org_id": org_id}},
        }
    ).encode("utf-8")
    cancel_sig = base64.b64encode(
        hmac.new(b"dodo_secret_bytes_32", f"{cancel_msg_id}.{ts}.".encode() + dodo_cancel, hashlib.sha256).digest()
    ).decode("utf-8")
    assert (
        client.post(
            "/api/v1/webhooks/dodo",
            content=dodo_cancel,
            headers={
                "webhook-id": cancel_msg_id,
                "webhook-timestamp": ts,
                "webhook-signature": f"v1,{cancel_sig}",
                "Content-Type": "application/json",
            },
        ).status_code
        == 200
    )
    assert client.get("/api/v1/auth/me", headers=headers).json()["organization"]["plan_tier"] == "free"
