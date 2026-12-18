"""GitHub Action entrypoint: analyzes CI failure log, writes Step Summary, posts PR comment."""

from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path

# Allow running directly from repository checkout without pre-installing package
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import httpx  # noqa: E402

from failradar.adapters.base import NormalizedBuildEvent  # noqa: E402
from failradar.adapters.github_actions import GitHubActionsAdapter  # noqa: E402
from failradar.core.analyzer import analyze_log  # noqa: E402


def _extract_pr_number() -> int | None:
    event_path = os.environ.get("GITHUB_EVENT_PATH", "")
    if event_path and Path(event_path).exists():
        try:
            data = json.loads(Path(event_path).read_text(encoding="utf-8"))
            pr = data.get("pull_request") or {}
            if pr.get("number"):
                return int(pr["number"])
        except Exception:
            pass
    return None


def main() -> int:
    log_path = Path(os.environ.get("INPUT_LOG_FILE", "ci-build.log"))
    if not log_path.exists():
        print(f"::warning::FailRadar log file not found: {log_path}")
        return 0

    raw_log = log_path.read_text(encoding="utf-8", errors="replace")
    repo = os.environ.get("GITHUB_REPOSITORY", "unknown/repo")
    job_name = os.environ.get("GITHUB_JOB", "ci-job")
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    branch = os.environ.get("GITHUB_REF_NAME", "main")
    sha = os.environ.get("GITHUB_SHA", "")
    actor = os.environ.get("GITHUB_ACTOR", "")
    server_url = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
    run_url = f"{server_url}/{repo}/actions/runs/{run_id}" if run_id else ""
    pr_number = _extract_pr_number()

    api_url = os.environ.get("INPUT_API_URL", "").strip()
    api_key = os.environ.get("INPUT_API_KEY", "").strip()

    if api_url and api_key:
        resp = httpx.post(
            api_url.rstrip("/") + "/api/v1/failures/ingest",
            headers={"X-API-Key": api_key},
            json={
                "raw_log": raw_log,
                "repo_name": repo,
                "provider": "github_actions",
                "run_id": run_id,
                "job_name": job_name,
                "branch": branch,
                "commit_sha": sha,
                "pr_number": pr_number,
                "actor": actor,
                "run_url": run_url,
                "persist": True,
            },
            timeout=20.0,
        )
        resp.raise_for_status()
        payload = resp.json()
        analysis = payload["analysis"]
        pr_markdown = payload["pr_markdown"]
    else:
        report = analyze_log(raw_log, job_name=job_name, provider="github_actions")
        analysis = report.to_dict()
        pr_markdown = report.to_pr_markdown(
            provider="GitHub Actions",
            job_name=job_name,
            run_url=run_url or None,
        )

    # Write GitHub Step Summary
    summary_file = os.environ.get("GITHUB_STEP_SUMMARY", "")
    if summary_file:
        with open(summary_file, "a", encoding="utf-8") as f:
            f.write(pr_markdown + "\n")

    # Export GitHub Action Outputs
    output_file = os.environ.get("GITHUB_OUTPUT", "")
    if output_file:
        with open(output_file, "a", encoding="utf-8") as f:
            f.write(f"category={analysis['category']}\n")
            f.write(f"retry_safe={str(analysis['retry_safe']).lower()}\n")
            f.write(f"fingerprint={analysis['fingerprint']}\n")

    # Optionally post idempotent PR comment
    post_comment = os.environ.get("INPUT_POST_PR_COMMENT", "true").lower() == "true"
    gh_token = os.environ.get("GITHUB_TOKEN", "")
    if post_comment and gh_token and pr_number:
        adapter = GitHubActionsAdapter(token=gh_token)
        event = NormalizedBuildEvent(
            provider="github_actions",
            repo_full_name=repo,
            run_id=run_id,
            job_id=run_id,
            job_name=job_name,
            status="failed",
            branch=branch,
            commit_sha=sha,
            pr_number=pr_number,
            run_url=run_url,
        )
        asyncio.run(adapter.post_pr_comment(event, pr_markdown))

    print(f"FailRadar Triage: [{analysis['category']}] {analysis['root_cause']} (retry_safe={analysis['retry_safe']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
