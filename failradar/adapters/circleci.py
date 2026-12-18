"""CircleCI CIProvider adapter (`Circleci-Signature: v1=...` HMAC-SHA256)."""

from __future__ import annotations

import hashlib
import hmac
from typing import Any

import httpx

from failradar.adapters.base import CIProvider, NormalizedBuildEvent


class CircleCIAdapter(CIProvider):
    provider_name = "circleci"

    def __init__(self, token: str = "") -> None:
        self.token = token

    def verify_signature(self, payload: bytes, headers: dict[str, str], secret: str) -> bool:
        if not secret:
            return False
        sig_header = headers.get("circleci-signature") or headers.get("Circleci-Signature") or ""
        expected = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
        for part in sig_header.split(","):
            if part.strip().startswith("v1="):
                candidate = part.strip().split("=", 1)[1]
                if hmac.compare_digest(candidate, expected):
                    return True
        return False

    def parse_webhook(self, payload: dict[str, Any], headers: dict[str, str]) -> NormalizedBuildEvent | None:
        event_type = (payload.get("type") or "").lower()
        if event_type not in ("job-completed", "workflow-completed"):
            return None
        job = payload.get("job") or {}
        workflow = payload.get("workflow") or {}
        project = payload.get("project") or {}
        pipeline = payload.get("pipeline") or {}
        vcs = pipeline.get("vcs") or {}

        status_raw = str(job.get("status") or workflow.get("status") or "").lower()
        if status_raw not in ("failed", "error", "success"):
            return None

        slug = project.get("slug") or project.get("name") or "circleci/project"
        repo = "/".join(slug.split("/")[-2:]) if "/" in slug else slug
        return NormalizedBuildEvent(
            provider=self.provider_name,
            repo_full_name=repo,
            run_id=str(workflow.get("id") or pipeline.get("id") or ""),
            job_id=str(job.get("id") or job.get("number") or ""),
            job_name=job.get("name") or workflow.get("name") or "circleci-job",
            status="success" if status_raw == "success" else "failed",
            branch=vcs.get("branch") or "main",
            commit_sha=vcs.get("revision") or "",
            actor=(pipeline.get("trigger") or {}).get("actor", {}).get("login", ""),
            run_url=workflow.get("url") or "",
            raw_log=payload.get("raw_log", ""),
            extra={"project_slug": slug, "job_number": job.get("number")},
        )

    async def fetch_logs(self, event: NormalizedBuildEvent) -> str:
        return event.raw_log

    async def post_pr_comment(self, event: NormalizedBuildEvent, markdown_body: str) -> bool:
        return False

    async def retry_job(self, event: NormalizedBuildEvent) -> bool:
        if not self.token or not event.run_id:
            return False
        url = f"https://circleci.com/api/v2/workflow/{event.run_id}/rerun"
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                r = await client.post(
                    url,
                    headers={"Circle-Token": self.token, "Content-Type": "application/json"},
                    json={"from_failed": True},
                )
                return r.status_code in (200, 202)
        except httpx.HTTPError:
            return False
