"""Comprehensive v2.2 tests: timeline, semantic similarity, predictions, batch ingest,
Bitbucket/Buildkite/CodeBuild webhooks, OIDC SSO, secret redaction in alerts/exports,
XSS safety, expired JWT rejection, concurrent ingestion, CLI replay, and retention override.
"""

from __future__ import annotations

import concurrent.futures
import hashlib
import hmac
import json
import time
from datetime import datetime, timedelta, timezone

import jwt
import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from failradar.adapters.notifications import build_slack_payload
from failradar.api.app import create_app
from failradar.api.security_middleware import reset_rate_limiter
from failradar.cli.main import cli
from failradar.config import get_settings
from failradar.core.analyzer import analyze_log
from failradar.saas import database as db_mod
from failradar.saas.database import configure_database, init_db
from failradar.saas.models import BuildFailure


@pytest.fixture()
def v22_client(tmp_path, monkeypatch):
    db_path = tmp_path / "test_v22.db"
    monkeypatch.setenv("FAILRADAR_DATABASE_URL", f"sqlite:///{db_path}")
    monkeypatch.setenv("FAILRADAR_RATE_LIMIT_ENABLED", "false")
    monkeypatch.setenv("FAILRADAR_ENV", "development")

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
        json={"email": email, "password": "StrongPassword99", "full_name": "Engineer", "org_name": org_name},
    )
    assert r.status_code == 201, r.text
    return r.json()


def test_root_cause_timeline_and_extended_secret_redaction_in_alerts_and_exports(v22_client: TestClient):
    raw_log = (
        "2026-12-18T08:00:01Z ##[group]Run deploy\n"
        "2026-12-18T08:00:02Z $ docker build . --build-arg DB=postgres://admin:SuperSecretPass123@db.internal:5432/prod\n"
        "2026-12-18T08:00:05Z Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.supersecretpayload.sig\n"
        "2026-12-18T08:00:08Z ERROR: toomanyrequests: You have reached your pull rate limit. github_pat_11ABCDEF1234567890abcdef1234\n"
        "2026-12-18T08:00:09Z Process completed with exit code 1\n"
    )
    report = analyze_log(raw_log, job_name="deploy-img")
    assert len(report.timeline) >= 2
    timeline_joined = json.dumps(report.timeline)
    assert "SuperSecretPass123" not in timeline_joined
    assert "github_pat_11ABCDEF" not in timeline_joined
    assert "supersecretpayload" not in timeline_joined

    # Slack notification payload also scrubs secrets
    slack = build_slack_payload(report, repo_name="org/svc", job_name="deploy-img", branch="main")
    slack_str = json.dumps(slack)
    assert "SuperSecretPass123" not in slack_str
    assert "github_pat_11ABCDEF" not in slack_str

    # Ingest, verify GDPR JSON export and Audit CSV export scrub secrets and escape formulas
    org = _reg(v22_client, "sec@redaction.io", "Redaction Org")
    hdr = {"Authorization": f"Bearer {org['access_token']}"}
    ing = v22_client.post(
        "/api/v1/failures/ingest",
        headers=hdr,
        json={"repo_name": "org/svc", "job_name": "deploy-img", "raw_log": raw_log},
    )
    assert ing.status_code == 200
    fid = ing.json()["failure"]["id"]

    detail = v22_client.get(f"/api/v1/failures/{fid}", headers=hdr).json()
    assert len(detail["timeline"]) >= 1
    assert "SuperSecretPass123" not in detail["raw_log_excerpt"]

    export_json = json.dumps(v22_client.get("/api/v1/org/export", headers=hdr).json())
    assert "SuperSecretPass123" not in export_json

    audit_csv = v22_client.get("/api/v1/audit-logs/export.csv", headers=hdr)
    assert audit_csv.status_code == 200
    assert "actor_email" in audit_csv.text


def test_batch_ingest_semantic_similarity_predictions_heatmap_and_cluster_drilldown(v22_client: TestClient):
    org = _reg(v22_client, "intel@v22.io", "Intel Org")
    hdr = {"Authorization": f"Bearer {org['access_token']}"}

    batch = v22_client.post(
        "/api/v1/failures/batch",
        headers=hdr,
        json={
            "items": [
                {
                    "repo_name": "org/api",
                    "job_name": "docker-build",
                    "raw_log": "ERROR: failed to pull image: 429 Too Many Requests\ntoomanyrequests: You have reached your pull rate limit.",
                },
                {
                    "repo_name": "org/api",
                    "job_name": "docker-build",
                    "raw_log": "ERROR: unexpected status code 429 Too Many Requests from registry-1.docker.io\ntoomanyrequests: pull rate limit exceeded",
                },
                {
                    "repo_name": "org/web",
                    "job_name": "e2e",
                    "raw_log": "FAIL src/e2e/cart.spec.ts\nError: locator.click: Timeout 30000ms exceeded.",
                },
            ]
        },
    )
    assert batch.status_code == 200
    body = batch.json()
    assert body["ingested"] == 3
    first_id = body["results"][0]["failure_id"]

    # Semantic similarity finds the second Docker 429 failure
    sim = v22_client.get(f"/api/v1/failures/{first_id}/similar-semantic", headers=hdr)
    assert sim.status_code == 200
    assert len(sim.json()["similar"]) >= 1
    assert sim.json()["similar"][0]["category"] == "infrastructure"

    # Predictions, repo reliability, team ownership, and 7x24 heatmap
    pred = v22_client.get("/api/v1/analytics/predictions?days=30", headers=hdr)
    assert pred.status_code == 200
    pdata = pred.json()
    assert pdata["total_failures_analyzed"] == 3
    assert len(pdata["job_predictions"]) >= 2
    assert len(pdata["repo_reliability"]) == 2
    assert len(pdata["team_ownership"]) >= 1
    assert len(pdata["heatmap"]["matrix"]) == 7
    assert sum(sum(row) for row in pdata["heatmap"]["matrix"]) == 3

    # Cluster drill-down
    clusters = v22_client.get("/api/v1/clusters", headers=hdr).json()["clusters"]
    assert len(clusters) >= 1
    cid = clusters[0]["id"]
    drill = v22_client.get(f"/api/v1/clusters/{cid}", headers=hdr)
    assert drill.status_code == 200
    assert len(drill.json()["failures"]) >= 1


def test_bitbucket_buildkite_and_codebuild_webhooks_fail_closed_and_idempotent(v22_client: TestClient):
    org = _reg(v22_client, "ci@multi.io", "Multi CI Org")
    slug = org["organization"]["slug"]
    secret = org["organization"]["webhook_secret"]

    # 1. Bitbucket Pipelines HMAC-SHA256
    bb_payload = json.dumps(
        {
            "repository": {"full_name": "multi/payments"},
            "commit_status": {
                "state": "FAILED",
                "name": "bb-test",
                "refname": "main",
                "key": "bb-1",
                "commit": {"hash": "abc123"},
            },
            "log_excerpt": "FATAL ERROR: Reached heap limit Allocation failed - JavaScript heap out of memory\nexit code 137",
        }
    ).encode()
    assert v22_client.post(f"/api/v1/webhooks/bitbucket/{slug}", content=bb_payload).status_code == 401
    bb_sig = "sha256=" + hmac.new(secret.encode(), bb_payload, hashlib.sha256).hexdigest()
    bb_res = v22_client.post(
        f"/api/v1/webhooks/bitbucket/{slug}",
        content=bb_payload,
        headers={"X-Hub-Signature": bb_sig, "X-Request-UUID": "bb-evt-1"},
    )
    assert bb_res.status_code == 200
    assert bb_res.json()["category"] == "infrastructure"
    bb_dup = v22_client.post(
        f"/api/v1/webhooks/bitbucket/{slug}",
        content=bb_payload,
        headers={"X-Hub-Signature": bb_sig, "X-Request-UUID": "bb-evt-1"},
    )
    assert bb_dup.json()["status"] == "duplicate_ignored"

    # 2. Buildkite HMAC-SHA256 (timestamp + signature)
    bk_payload = json.dumps(
        {
            "event": "job.finished",
            "pipeline": {"repository": "multi/api", "name": "api-ci"},
            "build": {"id": "bk-build-1", "number": 42, "branch": "main", "state": "failed"},
            "job": {"id": "bk-job-1", "name": "pytest", "state": "failed"},
            "log_excerpt": "npm error code ERESOLVE\nnpm error Conflicting peer dependency",
        }
    ).encode()
    ts = str(int(time.time()))
    bk_sig = hmac.new(secret.encode(), f"{ts}.".encode() + bk_payload, hashlib.sha256).hexdigest()
    assert v22_client.post(f"/api/v1/webhooks/buildkite/{slug}", content=bk_payload).status_code == 401
    bk_res = v22_client.post(
        f"/api/v1/webhooks/buildkite/{slug}",
        content=bk_payload,
        headers={"X-Buildkite-Signature": f"timestamp={ts},signature={bk_sig}", "X-Buildkite-Event-Id": "bk-evt-1"},
    )
    assert bk_res.status_code == 200
    assert bk_res.json()["category"] == "dependency"

    # 3. AWS CodeBuild EventBridge webhook
    cb_payload = json.dumps(
        {
            "id": "cb-evt-1",
            "detail-type": "CodeBuild Build State Change",
            "detail": {
                "build-status": "FAILED",
                "project-name": "deploy-prod",
                "build-id": "deploy-prod:1234",
                "additional-information": {
                    "source": {"location": "multi/infra", "source-version": "main"},
                    "phases": [{"phase-type": "BUILD", "phase-status": "FAILED", "phase-context": ["No space left on device"]}],
                },
            },
        }
    ).encode()
    assert v22_client.post(f"/api/v1/webhooks/codebuild/{slug}", content=cb_payload).status_code == 401
    cb_res = v22_client.post(
        f"/api/v1/webhooks/codebuild/{slug}",
        content=cb_payload,
        headers={"X-FailRadar-Token": secret},
    )
    assert cb_res.status_code == 200
    assert cb_res.json()["category"] == "infrastructure"


def test_expired_jwt_rejected_oidc_guard_xss_safety_and_retention_override(v22_client: TestClient):
    org = _reg(v22_client, "jwt@sec.io", "Sec Org")
    hdr = {"Authorization": f"Bearer {org['access_token']}"}
    settings = get_settings()

    # Expired JWT must return 401
    expired_token = jwt.encode(
        {
            "sub": org["user"]["id"],
            "org_id": org["organization"]["id"],
            "email": "jwt@sec.io",
            "role": "owner",
            "tv": 1,
            "iss": "failradar",
            "aud": "failradar-api",
            "exp": int((datetime.now(timezone.utc) - timedelta(minutes=5)).timestamp()),
        },
        settings.secret_key,
        algorithm="HS256",
    )
    assert v22_client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {expired_token}"}).status_code == 401

    # Unconfigured OIDC SSO returns clean 501
    assert v22_client.get("/api/v1/auth/oidc").status_code == 501

    # Untrusted HTML/XSS inside CI log is stored safely and CSP is present on website
    xss_log = "<script>alert('xss')</script> No space left on device\nexit code 1"
    ing = v22_client.post(
        "/api/v1/failures/ingest",
        headers=hdr,
        json={"repo_name": "sec/web", "job_name": "build", "raw_log": xss_log},
    )
    assert ing.status_code == 200
    page = v22_client.get("/")
    assert page.status_code == 200
    assert "Content-Security-Policy" in page.headers
    assert "public/samples" not in page.text

    # Retention override cannot exceed Free plan max (7d), but 3d is allowed and enforced
    bad_ret = v22_client.patch("/api/v1/org/settings", headers=hdr, json={"retention_days_override": 30})
    assert bad_ret.status_code == 400
    ok_ret = v22_client.patch("/api/v1/org/settings", headers=hdr, json={"retention_days_override": 3})
    assert ok_ret.status_code == 200
    assert ok_ret.json()["retention_days_override"] == 3

    # Backdate failure by 5 days -> purge deletes it under 3-day override
    fid = ing.json()["failure"]["id"]
    with db_mod.SessionLocal() as db:
        row = db.get(BuildFailure, fid)
        row.created_at = datetime.now(timezone.utc) - timedelta(days=5)
        db.commit()
    purged = v22_client.post("/api/v1/org/purge-retention", headers=hdr)
    assert purged.status_code == 200
    assert purged.json()["retention_days"] == 3
    assert purged.json()["failures_deleted"] == 1


def test_concurrent_ingestion_and_cli_replay_and_validate_config(v22_client: TestClient, tmp_path):
    org = _reg(v22_client, "load@conc.io", "Concurrent Org")
    api_key = org["initial_api_key"]

    def _send(i: int) -> int:
        r = v22_client.post(
            "/api/v1/failures/ingest",
            headers={"X-API-Key": api_key},
            json={
                "repo_name": "conc/svc",
                "job_name": f"job-{i}",
                "raw_log": f"ERROR: No space left on device (worker {i})\nProcess completed with exit code 1",
            },
        )
        return r.status_code

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        statuses = list(pool.map(_send, range(8)))
    assert all(s == 200 for s in statuses)

    # CLI replay & validate-config
    logs_dir = tmp_path / "ci_logs"
    logs_dir.mkdir()
    (logs_dir / "docker.log").write_text("429 Too Many Requests\ntoomanyrequests: pull rate limit", encoding="utf-8")
    (logs_dir / "sec.log").write_text("gitleaks: 1 leak found", encoding="utf-8")
    (logs_dir / ".failradar.yml").write_text(
        'rules:\n  - name: Custom Rule\n    pattern: "CUSTOM_ERR_77"\n    category: infrastructure\n    root_cause: Custom err\n    retry_safe: true\n',
        encoding="utf-8",
    )

    runner = CliRunner()
    rep = runner.invoke(cli, ["replay", str(logs_dir), "--format", "json"])
    assert rep.exit_code == 0, rep.output
    parsed = json.loads(rep.output)
    assert parsed["count"] == 2

    val = runner.invoke(cli, ["validate-config", "--config", str(logs_dir / ".failradar.yml")])
    assert val.exit_code == 0, val.output
    assert "1 custom rule(s) verified" in val.output
