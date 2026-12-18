"""v2.0 Enterprise tests: JUnit XML flakiness & regression pinpointing, Team RBAC, GDPR, GitHub App RS256, Prometheus."""

from __future__ import annotations

from datetime import timedelta

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from failradar.adapters.github_app import extract_check_annotations, mint_github_app_jwt
from failradar.api.app import create_app
from failradar.api.security_middleware import reset_rate_limiter
from failradar.core.analyzer import analyze_log
import failradar.saas.database as db_mod
from failradar.saas.database import configure_database, init_db
from failradar.saas.models import BuildFailure, utcnow


@pytest.fixture()
def v2_client(tmp_path, monkeypatch):
    db_path = tmp_path / "v2_failradar.db"
    monkeypatch.setenv("FAILRADAR_DATABASE_URL", f"sqlite:///{db_path}")
    monkeypatch.setenv("FAILRADAR_RATE_LIMIT_ENABLED", "false")
    monkeypatch.setenv("FAILRADAR_METRICS_TOKEN", "prom_secret_token")

    from failradar.config import get_settings

    reset_rate_limiter()
    get_settings.cache_clear()
    configure_database(f"sqlite:///{db_path}")
    init_db()

    app = create_app()
    with TestClient(app) as tc:
        yield tc


def _register(client: TestClient, email: str, org_name: str = "Enterprise Co"):
    r = client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": "EnterprisePass123", "full_name": "Org Owner", "org_name": org_name},
    )
    assert r.status_code == 201, r.text
    return r.json()


def test_junit_xml_xxe_blocked_and_true_flaky_and_regression_detection(v2_client: TestClient):
    owner = _register(v2_client, "qa@acme.io", "QA Labs")
    headers = {"Authorization": f"Bearer {owner['access_token']}"}

    # XXE attack payload must be rejected
    xxe = '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><testsuite><testcase name="&xxe;"/></testsuite>'
    assert (
        v2_client.post(
            "/api/v1/reports/junit",
            headers=headers,
            json={"repo_name": "qa/api", "xml_content": xxe},
        ).status_code
        == 400
    )

    # Run 1 on commit aaa111: test_flaky FAILS, test_reg PASSES
    xml_1 = """<testsuite name="pytest">
      <testcase classname="tests.test_checkout" name="test_flaky_stripe" time="1.2"><failure message="Timeout">Timeout 30000ms exceeded</failure></testcase>
      <testcase classname="tests.test_tax" name="test_vat_calc" time="0.1"/>
    </testsuite>"""
    r1 = v2_client.post(
        "/api/v1/reports/junit",
        headers=headers,
        json={"repo_name": "qa/api", "commit_sha": "aaa111", "xml_content": xml_1},
    )
    assert r1.status_code == 200
    assert r1.json()["passed"] == 1 and r1.json()["failed"] == 1

    # Run 2 on SAME commit aaa111: test_flaky PASSES (proves same-SHA flakiness!), test_reg PASSES
    xml_2 = """<testsuite name="pytest">
      <testcase classname="tests.test_checkout" name="test_flaky_stripe" time="0.8"/>
      <testcase classname="tests.test_tax" name="test_vat_calc" time="0.1"/>
    </testsuite>"""
    assert (
        v2_client.post(
            "/api/v1/reports/junit",
            headers=headers,
            json={"repo_name": "qa/api", "commit_sha": "aaa111", "xml_content": xml_2},
        ).status_code
        == 200
    )

    # Run 3 on NEW commit bbb222: test_reg FAILS (true regression pinpointed to bbb222!)
    xml_3 = """<testsuite name="pytest">
      <testcase classname="tests.test_checkout" name="test_flaky_stripe" time="0.9"/>
      <testcase classname="tests.test_tax" name="test_vat_calc" time="0.2"><failure message="AssertionError">assert 10 == 12</failure></testcase>
    </testsuite>"""
    assert (
        v2_client.post(
            "/api/v1/reports/junit",
            headers=headers,
            json={"repo_name": "qa/api", "commit_sha": "bbb222", "xml_content": xml_3},
        ).status_code
        == 200
    )

    intel = v2_client.get("/api/v1/tests/flaky?days=30", headers=headers).json()
    assert intel["total_executions_recorded"] == 6
    assert len(intel["flaky_tests"]) == 1
    assert intel["flaky_tests"][0]["test_id"] == "tests.test_checkout::test_flaky_stripe"
    assert intel["flaky_tests"][0]["same_sha_flips"] == 1

    assert len(intel["suspected_regressions"]) == 1
    assert intel["suspected_regressions"][0]["test_id"] == "tests.test_tax::test_vat_calc"
    assert intel["suspected_regressions"][0]["first_failing_commit"] == "bbb222"
    assert intel["suspected_regressions"][0]["last_passing_commit"] == "aaa111"


def test_team_invites_rbac_and_last_owner_protection(v2_client: TestClient):
    owner = _register(v2_client, "boss@team.io", "TeamWorks")
    owner_h = {"Authorization": f"Bearer {owner['access_token']}"}

    # Create invite for new engineer as 'member'
    inv = v2_client.post(
        "/api/v1/team/invites",
        headers=owner_h,
        json={"email": "dev@team.io", "role": "member"},
    )
    assert inv.status_code == 201
    raw_token = inv.json()["invite_token"]

    # Teammate accepts invite
    acc = v2_client.post(
        "/api/v1/auth/accept-invite",
        json={"token": raw_token, "full_name": "Dev Engineer", "password": "DevPassword123"},
    )
    assert acc.status_code == 200
    member_h = {"Authorization": f"Bearer {acc.json()['access_token']}"}

    # Member can read failures/team, but CANNOT invite others or access billing checkout (403)
    assert v2_client.get("/api/v1/team/members", headers=member_h).status_code == 200
    assert (
        v2_client.post("/api/v1/team/invites", headers=member_h, json={"email": "x@team.io", "role": "member"}).status_code
        == 403
    )

    # Owner promotes member to admin, and cannot demote/delete themselves as last owner
    members = v2_client.get("/api/v1/team/members", headers=owner_h).json()["members"]
    owner_mem = next(m for m in members if m["email"] == "boss@team.io")
    dev_mem = next(m for m in members if m["email"] == "dev@team.io")
    assert (
        v2_client.patch(f"/api/v1/team/members/{owner_mem['membership_id']}", headers=owner_h, json={"role": "admin"}).status_code
        == 400
    )
    assert (
        v2_client.patch(f"/api/v1/team/members/{dev_mem['membership_id']}", headers=owner_h, json={"role": "admin"}).status_code
        == 200
    )


def test_retention_purge_gdpr_export_and_org_deletion(v2_client: TestClient):
    owner = _register(v2_client, "dpo@gdpr.io", "GDPR Corp")
    headers = {"Authorization": f"Bearer {owner['access_token']}"}
    slug = owner["organization"]["slug"]

    # Ingest 2 failures, backdate one beyond Free tier 7-day retention
    r1 = v2_client.post(
        "/api/v1/failures/ingest",
        headers=headers,
        json={"repo_name": "gdpr/app", "job_name": "old", "raw_log": "No space left on device"},
    ).json()
    v2_client.post(
        "/api/v1/failures/ingest",
        headers=headers,
        json={"repo_name": "gdpr/app", "job_name": "recent", "raw_log": "No space left on device"},
    )
    db = db_mod.SessionLocal()
    try:
        old_row = db.get(BuildFailure, r1["failure"]["id"])
        old_row.created_at = utcnow() - timedelta(days=20)
        db.commit()
    finally:
        db.close()

    # Purge retention removes ONLY the 20-day-old failure
    purged = v2_client.post("/api/v1/org/purge-retention", headers=headers)
    assert purged.status_code == 200
    assert purged.json()["failures_deleted"] == 1
    assert v2_client.get("/api/v1/failures", headers=headers).json()["count"] == 1

    # GDPR JSON export works and never contains secrets/hashes
    exp = v2_client.get("/api/v1/org/export", headers=headers)
    assert exp.status_code == 200
    assert exp.json()["organization"]["slug"] == slug
    assert "password_hash" not in exp.text
    assert "key_hash" not in exp.text

    # Delete organization permanently requires exact slug match
    assert v2_client.request("DELETE", "/api/v1/org", headers=headers, json={"confirm_slug": "wrong"}).status_code == 400
    assert v2_client.request("DELETE", "/api/v1/org", headers=headers, json={"confirm_slug": slug}).status_code == 200
    assert v2_client.get("/api/v1/auth/me", headers=headers).status_code == 401


def test_github_app_rs256_jwt_annotations_prometheus_and_security_page(v2_client: TestClient):
    # /security public trust page returns 200
    sec_page = v2_client.get("/security")
    assert sec_page.status_code == 200
    assert "Security at FailRadar" in sec_page.text

    # Prometheus /metrics honors bearer token
    assert v2_client.get("/metrics").status_code == 401
    m = v2_client.get("/metrics", headers={"Authorization": "Bearer prom_secret_token"})
    assert m.status_code == 200
    assert "failradar_organizations_total" in m.text
    assert "failradar_http_requests_total" in m.text

    # RS256 GitHub App JWT minting with real RSA keypair
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem_priv = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("utf-8")
    pem_pub = priv.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")

    token = mint_github_app_jwt("123456", pem_priv)
    decoded = jwt.decode(token, pem_pub, algorithms=["RS256"])
    assert decoded["iss"] == "123456"

    # Native GitHub Check Run inline annotations extraction
    rep = analyze_log("src/services/billing.ts(47,12): error TS2322: Type 'string' is not assignable to type 'number'.")
    anns = extract_check_annotations(rep)
    assert len(anns) >= 1
    assert anns[0]["path"] == "src/services/billing.ts"
    assert anns[0]["start_line"] == 47
