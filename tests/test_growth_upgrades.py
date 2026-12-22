"""Tests for growth & industry-readiness upgrades:
- Zero-dependency, zero-config GitHub Action (auto-fetch logs + AI fix prompt + PR upsert)
- `failradar watch` & `failradar analyze --ai-prompt` / `--format prompt` CLI
- Guided onboarding status API (`/api/v1/onboarding/status`)
- Flaky test GitHub Issue creation & deduplication (`/api/v1/tests/flaky/create-issue`, cluster quarantine)
- Rich Block Kit Weekly Slack Digest including statistical JUnit flaky tests
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from failradar.adapters.notifications import build_weekly_slack_digest_payload
from failradar.cli.main import cli
from failradar.core.analyzer import analyze_log


def _register_and_auth(client: TestClient, email: str = "growth@acme.dev", org: str = "Growth Labs") -> dict[str, str]:
    r = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": "Password123!",
            "full_name": "Growth Lead",
            "org_name": org,
        },
    )
    assert r.status_code == 201, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_ai_fix_prompt_in_report_and_pr_markdown():
    raw_log = (
        "Run pytest\n"
        "FAILED tests/test_checkout.py::test_charge - AssertionError: expected 200 got 500\n"
        "Process completed with exit code 1.\n"
    )
    rep = analyze_log(raw_log, job_name="unit-tests", provider="github_actions")
    d = rep.to_dict()
    assert "ai_fix_prompt" in d
    assert "unit-tests" in d["ai_fix_prompt"]
    assert "Key CI log evidence:" in d["ai_fix_prompt"]

    md = rep.to_pr_markdown(provider="GitHub Actions", job_name="unit-tests")
    assert "Copy AI Fix Prompt (Cursor / Claude / Copilot)" in md
    assert "Key CI log evidence:" in md


def test_zero_dep_github_action_auto_fetches_logs_and_upserts_pr_comment(tmp_path: Path, monkeypatch):
    entry_path = Path(__file__).resolve().parent.parent / "action" / "entrypoint.py"
    spec = importlib.util.spec_from_file_location("failradar_action_entry", entry_path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    event_file = tmp_path / "event.json"
    event_file.write_text(json.dumps({"pull_request": {"number": 42}}), encoding="utf-8")
    summary_file = tmp_path / "summary.md"
    output_file = tmp_path / "output.txt"

    calls: list[tuple[str, str]] = []

    def fake_http(method, url, *, headers=None, json_body=None, timeout=20.0):
        calls.append((method, url))
        if url.endswith("/actions/runs/999/jobs?per_page=100"):
            return 200, json.dumps(
                {
                    "jobs": [
                        {
                            "id": 777,
                            "name": "docker-build",
                            "conclusion": "failure",
                            "steps": [{"name": "Build image", "conclusion": "failure"}],
                        }
                    ]
                }
            )
        if url.endswith("/actions/jobs/777/logs"):
            return 200, "#4 ERROR: 429 Too Many Requests\ntoomanyrequests: You have reached your pull rate limit.\n"
        if "/issues/42/comments" in url and method == "GET":
            return 200, json.dumps([{"id": 555, "body": "<!-- failradar-triage-comment -->\nold"}])
        if "/issues/comments/555" in url and method == "PATCH":
            assert "Copy AI Fix Prompt" in (json_body or {}).get("body", "")
            return 200, "{}"
        return 404, ""

    monkeypatch.setattr(mod, "_http_request", fake_http)
    monkeypatch.setenv("INPUT_LOG_FILE", "")
    monkeypatch.setenv("INPUT_API_URL", "")
    monkeypatch.setenv("INPUT_API_KEY", "")
    monkeypatch.setenv("INPUT_POST_PR_COMMENT", "true")
    monkeypatch.setenv("INPUT_INCLUDE_AI_PROMPT", "true")
    monkeypatch.setenv("INPUT_FAIL_ON_FIX_REQUIRED", "false")
    monkeypatch.setenv("GITHUB_TOKEN", "ghs_testtoken1234567890")
    monkeypatch.setenv("GITHUB_REPOSITORY", "acme/web")
    monkeypatch.setenv("GITHUB_RUN_ID", "999")
    monkeypatch.setenv("GITHUB_JOB", "failradar-triage")
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event_file))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary_file))
    monkeypatch.setenv("GITHUB_OUTPUT", str(output_file))

    rc = mod.main()
    assert rc == 0
    assert ("PATCH", "https://api.github.com/repos/acme/web/issues/comments/555") in calls
    summary_text = summary_file.read_text(encoding="utf-8")
    assert "Docker Hub" in summary_text or "rate limit" in summary_text.lower()
    assert "Copy AI Fix Prompt" in summary_text
    out_text = output_file.read_text(encoding="utf-8")
    assert "category=infrastructure" in out_text
    assert "retry_safe=true" in out_text
    assert "root_cause=" in out_text


def test_cli_prompt_format_init_action_and_watch(tmp_path: Path, monkeypatch):
    runner = CliRunner()
    log_path = tmp_path / "build.log"
    log_path.write_text(
        "FATAL ERROR: Reached heap limit Allocation failed - JavaScript heap out of memory\n",
        encoding="utf-8",
    )

    res_prompt = runner.invoke(cli, ["analyze", str(log_path), "--format", "prompt"])
    assert res_prompt.exit_code == 0, res_prompt.output
    assert "Fix this CI failure" in res_prompt.output

    wf_out = tmp_path / "failradar.yml"
    res_init = runner.invoke(cli, ["init-action", "--output", str(wf_out)])
    assert res_init.exit_code == 0
    wf_text = wf_out.read_text(encoding="utf-8")
    assert "amanverma420/failradar@main" in wf_text
    assert "actions: read" in wf_text

    # Test `failradar watch --once` against a mocked GitHub API client
    class FakeResp:
        def __init__(self, status_code: int, data=None, text: str = ""):
            self.status_code = status_code
            self._data = data
            self.text = text or (json.dumps(data) if data is not None else "")

        def json(self):
            return self._data

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def get(self, url, params=None, headers=None):
            if url.endswith("/actions/runs"):
                return FakeResp(
                    200,
                    {
                        "workflow_runs": [
                            {
                                "id": 101,
                                "name": "CI",
                                "status": "completed",
                                "conclusion": "failure",
                                "head_sha": "abc123",
                                "html_url": "https://github.com/acme/api/actions/runs/101",
                            }
                        ]
                    },
                )
            if url.endswith("/actions/runs/101/jobs"):
                return FakeResp(
                    200,
                    {
                        "jobs": [
                            {
                                "id": 202,
                                "name": "pytest",
                                "conclusion": "failure",
                                "steps": [{"name": "Run pytest", "conclusion": "failure"}],
                            }
                        ]
                    },
                )
            if url.endswith("/actions/jobs/202/logs"):
                return FakeResp(
                    200,
                    text="Error: Process completed with exit code 137.\nOOMKilled container exceeded memory limit\n",
                )
            return FakeResp(404, {})

    import failradar.cli.main as cli_mod

    monkeypatch.setattr(cli_mod.httpx, "Client", FakeClient)
    res_watch = runner.invoke(cli, ["watch", "--repo", "acme/api", "--branch", "main", "--once"])
    assert res_watch.exit_code == 0, res_watch.output
    assert "FailRadar Triage :: pytest" in res_watch.output
    assert "AI Fix Prompt" in res_watch.output


def test_onboarding_status_and_flaky_issue_and_weekly_digest(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("FAILRADAR_DATABASE_URL", f"sqlite:///{tmp_path / 'growth.db'}")
    monkeypatch.setenv("FAILRADAR_ENV", "development")
    monkeypatch.setenv("FAILRADAR_RATE_LIMIT_ENABLED", "false")
    monkeypatch.setenv("FAILRADAR_GITHUB_TOKEN", "ghp_test_token_12345678901234567890")

    from failradar.api.security_middleware import reset_rate_limiter
    from failradar.config import get_settings
    from failradar.saas.database import configure_database, init_db

    reset_rate_limiter()
    get_settings.cache_clear()
    configure_database(f"sqlite:///{tmp_path / 'growth.db'}")
    init_db()

    from failradar.api.app import create_app

    app = create_app()
    with TestClient(app) as client:
        headers = _register_and_auth(client)

        # 1. Onboarding starts at 0% (0/4) — note register creates an initial API key, so 25% (1/4)
        ob0 = client.get("/api/v1/onboarding/status", headers=headers)
        assert ob0.status_code == 200, ob0.text
        data0 = ob0.json()
        assert data0["total_steps"] == 4
        assert data0["counts"]["repositories"] == 0
        assert data0["counts"]["failures"] == 0

        # Connect a repo + ingest a failure + add an alert rule -> 100%
        assert (
            client.post(
                "/api/v1/repositories",
                headers=headers,
                json={"provider": "github_actions", "full_name": "acme/payments"},
            ).status_code
            == 201
        )
        assert (
            client.post(
                "/api/v1/failures/ingest",
                headers=headers,
                json={
                    "repo_name": "acme/payments",
                    "job_name": "e2e",
                    "raw_log": "TimeoutError: locator.click: Timeout 30000ms exceeded in Playwright",
                    "persist": True,
                },
            ).status_code
            == 200
        )

        # 2. Flaky test GitHub issue creation + deduplication
        import failradar.saas.service as svc_mod

        github_calls: list[tuple[str, str]] = []

        class FakeAsyncClient:
            def __init__(self, *args, **kwargs):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return False

            async def get(self, url, params=None, headers=None):
                github_calls.append(("GET", url))
                r = MagicMock()
                r.status_code = 200
                # Second call simulates existing open issue with matching marker
                if len([c for c in github_calls if c[0] == "POST"]) > 0:
                    r.json.return_value = [
                        {
                            "number": 88,
                            "html_url": "https://github.com/acme/payments/issues/88",
                            "body": self._last_created_body,
                        }
                    ]
                else:
                    r.json.return_value = []
                return r

            _last_created_body = ""

            async def post(self, url, headers=None, json=None):
                github_calls.append(("POST", url))
                if url.endswith("/issues"):
                    FakeAsyncClient._last_created_body = (json or {}).get("body", "")
                r = MagicMock()
                r.status_code = 201
                r.json.return_value = {"html_url": "https://github.com/acme/payments/issues/88"}
                return r

        monkeypatch.setattr(svc_mod.httpx, "AsyncClient", FakeAsyncClient)

        iss1 = client.post(
            "/api/v1/tests/flaky/create-issue",
            headers=headers,
            json={
                "test_id": "tests/e2e/test_checkout.py::test_pay",
                "repo_name": "acme/payments",
                "flakiness_rate_pct": 42.5,
                "total_runs": 12,
                "failed_runs": 5,
                "same_sha_flips": 2,
                "publish_to_github": True,
            },
        )
        assert iss1.status_code == 200, iss1.text
        d1 = iss1.json()
        assert d1["published_to_github"] is True
        assert d1["updated_existing_issue"] is False
        assert d1["github_issue_url"] == "https://github.com/acme/payments/issues/88"
        assert "Copy AI Fix Prompt" in d1["body"]

        # Second call deduplicates by commenting on issue #88 instead of opening a duplicate
        iss2 = client.post(
            "/api/v1/tests/flaky/create-issue",
            headers=headers,
            json={
                "test_id": "tests/e2e/test_checkout.py::test_pay",
                "repo_name": "acme/payments",
                "flakiness_rate_pct": 50.0,
                "total_runs": 14,
                "failed_runs": 7,
                "same_sha_flips": 3,
                "publish_to_github": True,
            },
        )
        assert iss2.status_code == 200
        d2 = iss2.json()
        assert d2["published_to_github"] is True
        assert d2["updated_existing_issue"] is True
        assert ("POST", "https://api.github.com/repos/acme/payments/issues/88/comments") in github_calls

        # 3. Weekly Slack Block Kit digest includes flaky tests
        payload = build_weekly_slack_digest_payload(
            org_name="Growth Labs",
            days=7,
            summary={"total_failures": 12, "retry_safe_pct": 58.3, "non_code_pct": 66.7, "flaky_count": 4},
            top_clusters=[{"root_cause": "Playwright timeout", "occurrence_count": 4, "category": "flaky_test"}],
            flaky_tests=[{"test_id": "test_pay", "flakiness_rate_pct": 42.5, "failed_runs": 5, "total_runs": 12}],
            dashboard_url="https://failradar-saas.onrender.com",
        )
        assert payload["blocks"][0]["type"] == "header"
        serialized = json.dumps(payload)
        assert "Top Flaky Tests" in serialized
        assert "test_pay" in serialized
        assert "42.5% flaky" in serialized
