"""GitHub Actions CIProvider adapter: webhooks, log download, PR bot, safe retry."""

from __future__ import annotations

import hashlib
import hmac
from typing import Any

import httpx

from failradar.adapters.base import CIProvider, NormalizedBuildEvent

PR_COMMENT_MARKER = "<!-- failradar-triage-comment -->"


class GitHubActionsAdapter(CIProvider):
    provider_name = "github_actions"

    def __init__(self, token: str = "", api_base: str = "https://api.github.com") -> None:
        self.token = token
        self.api_base = api_base.rstrip("/")

    def _headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "FailRadar-Bot/1.0",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    def verify_signature(self, payload: bytes, headers: dict[str, str], secret: str) -> bool:
        if not secret:
            return True
        sig_header = headers.get("x-hub-signature-256") or headers.get("X-Hub-Signature-256") or ""
        if not sig_header.startswith("sha256="):
            return False
        expected = "sha256=" + hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
        return hmac.compare_digest(sig_header, expected)

    def parse_webhook(self, payload: dict[str, Any], headers: dict[str, str]) -> NormalizedBuildEvent | None:
        event_type = (headers.get("x-github-event") or headers.get("X-GitHub-Event") or "").lower()
        repo = payload.get("repository", {}).get("full_name", "")
        if not repo:
            return None

        if event_type == "workflow_job" or "workflow_job" in payload:
            job = payload.get("workflow_job", {})
            action = payload.get("action", "")
            conclusion = (job.get("conclusion") or "").lower()
            if action != "completed" or conclusion not in ("failure", "timed_out", "success"):
                return None

            status = "success" if conclusion == "success" else "failed"
            pr_num = payload.get("pull_request_number")
            if not pr_num and payload.get("workflow_job", {}).get("pull_requests"):
                pr_num = payload["workflow_job"]["pull_requests"][0].get("number")

            return NormalizedBuildEvent(
                provider=self.provider_name,
                repo_full_name=repo,
                run_id=str(job.get("run_id") or job.get("id") or ""),
                job_id=str(job.get("id") or ""),
                job_name=job.get("name") or "workflow-job",
                status=status,
                branch=job.get("head_branch") or "main",
                commit_sha=job.get("head_sha") or "",
                pr_number=pr_num,
                actor=payload.get("sender", {}).get("login", ""),
                run_url=job.get("html_url") or "",
                raw_log=payload.get("raw_log", ""),
            )

        if event_type == "workflow_run" or "workflow_run" in payload:
            run = payload.get("workflow_run", {})
            if payload.get("action") != "completed":
                return None
            conclusion = (run.get("conclusion") or "").lower()
            if conclusion not in ("failure", "timed_out", "success"):
                return None
            prs = run.get("pull_requests") or []
            pr_num = prs[0].get("number") if prs else None
            return NormalizedBuildEvent(
                provider=self.provider_name,
                repo_full_name=repo,
                run_id=str(run.get("id") or ""),
                job_id=str(run.get("id") or ""),
                job_name=run.get("name") or "workflow-run",
                status="success" if conclusion == "success" else "failed",
                branch=run.get("head_branch") or "main",
                commit_sha=run.get("head_sha") or "",
                pr_number=pr_num,
                actor=run.get("actor", {}).get("login", ""),
                run_url=run.get("html_url") or "",
                raw_log=payload.get("raw_log", ""),
            )

        return None

    async def fetch_logs(self, event: NormalizedBuildEvent) -> str:
        if event.raw_log:
            return event.raw_log
        if not self.token or not event.repo_full_name or not event.job_id:
            return ""
        url = f"{self.api_base}/repos/{event.repo_full_name}/actions/jobs/{event.job_id}/logs"
        try:
            async with httpx.AsyncClient(timeout=20.0, follow_redirects=True) as client:
                resp = await client.get(url, headers=self._headers())
                if resp.status_code == 200:
                    return resp.text
        except httpx.HTTPError:
            return ""
        return ""

    async def post_pr_comment(self, event: NormalizedBuildEvent, markdown_body: str) -> bool:
        if not self.token or not event.pr_number or not event.repo_full_name:
            return False
        body = f"{PR_COMMENT_MARKER}\n{markdown_body}"
        comments_url = f"{self.api_base}/repos/{event.repo_full_name}/issues/{event.pr_number}/comments"
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                # Upsert existing FailRadar comment to keep PR clean
                existing = await client.get(comments_url, headers=self._headers())
                if existing.status_code == 200:
                    for comment in existing.json():
                        if PR_COMMENT_MARKER in (comment.get("body") or ""):
                            patch_url = f"{self.api_base}/repos/{event.repo_full_name}/issues/comments/{comment['id']}"
                            r = await client.patch(patch_url, headers=self._headers(), json={"body": body})
                            return r.status_code in (200, 201)
                r = await client.post(comments_url, headers=self._headers(), json={"body": body})
                return r.status_code in (200, 201)
        except httpx.HTTPError:
            return False

    async def retry_job(self, event: NormalizedBuildEvent) -> bool:
        if not self.token or not event.repo_full_name or not event.run_id:
            return False
        url = f"{self.api_base}/repos/{event.repo_full_name}/actions/runs/{event.run_id}/rerun-failed-jobs"
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                r = await client.post(url, headers=self._headers())
                return r.status_code in (201, 202, 204)
        except httpx.HTTPError:
            return False
