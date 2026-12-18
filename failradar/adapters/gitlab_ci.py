"""GitLab CI CIProvider adapter."""

from __future__ import annotations

import hmac
from typing import Any
from urllib.parse import quote

import httpx

from failradar.adapters.base import CIProvider, NormalizedBuildEvent


class GitLabCIAdapter(CIProvider):
    provider_name = "gitlab_ci"

    def __init__(self, token: str = "", base_url: str = "https://gitlab.com") -> None:
        self.token = token
        self.base_url = base_url.rstrip("/")

    def _headers(self) -> dict[str, str]:
        return {"PRIVATE-TOKEN": self.token} if self.token else {}

    def verify_signature(self, payload: bytes, headers: dict[str, str], secret: str) -> bool:
        if not secret:
            return True
        received = headers.get("x-gitlab-token") or headers.get("X-Gitlab-Token") or ""
        return hmac.compare_digest(received, secret)

    def parse_webhook(self, payload: dict[str, Any], headers: dict[str, str]) -> NormalizedBuildEvent | None:
        kind = (payload.get("object_kind") or "").lower()
        if kind != "build":
            return None
        build_status = (payload.get("build_status") or "").lower()
        if build_status not in ("failed", "success"):
            return None
        repo = payload.get("repository", {}).get("name") or payload.get("project_name") or ""
        project_id = payload.get("project_id")
        return NormalizedBuildEvent(
            provider=self.provider_name,
            repo_full_name=repo,
            run_id=str(payload.get("pipeline_id") or payload.get("build_id") or ""),
            job_id=str(payload.get("build_id") or ""),
            job_name=payload.get("build_name") or "gitlab-job",
            status="success" if build_status == "success" else "failed",
            branch=payload.get("ref") or "main",
            commit_sha=payload.get("sha") or "",
            pr_number=payload.get("merge_request_iid"),
            actor=payload.get("user", {}).get("username", ""),
            run_url=payload.get("repository", {}).get("homepage", ""),
            raw_log=payload.get("raw_log", ""),
            duration_seconds=payload.get("build_duration"),
            extra={"project_id": project_id},
        )

    async def fetch_logs(self, event: NormalizedBuildEvent) -> str:
        if event.raw_log:
            return event.raw_log
        project_id = event.extra.get("project_id") or quote(event.repo_full_name, safe="")
        if not self.token or not project_id or not event.job_id:
            return ""
        url = f"{self.base_url}/api/v4/projects/{project_id}/jobs/{event.job_id}/trace"
        try:
            async with httpx.AsyncClient(timeout=20.0) as client:
                r = await client.get(url, headers=self._headers())
                return r.text if r.status_code == 200 else ""
        except httpx.HTTPError:
            return ""

    async def post_pr_comment(self, event: NormalizedBuildEvent, markdown_body: str) -> bool:
        project_id = event.extra.get("project_id")
        if not self.token or not project_id or not event.pr_number:
            return False
        url = f"{self.base_url}/api/v4/projects/{project_id}/merge_requests/{event.pr_number}/notes"
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                r = await client.post(url, headers=self._headers(), json={"body": markdown_body})
                return r.status_code in (200, 201)
        except httpx.HTTPError:
            return False

    async def retry_job(self, event: NormalizedBuildEvent) -> bool:
        project_id = event.extra.get("project_id")
        if not self.token or not project_id or not event.job_id:
            return False
        url = f"{self.base_url}/api/v4/projects/{project_id}/jobs/{event.job_id}/retry"
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                r = await client.post(url, headers=self._headers())
                return r.status_code in (200, 201)
        except httpx.HTTPError:
            return False
