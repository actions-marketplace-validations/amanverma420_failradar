"""Azure DevOps Pipelines CIProvider adapter (`build.complete` Service Hook)."""

from __future__ import annotations

import hmac
from typing import Any

import httpx

from failradar.adapters.base import CIProvider, NormalizedBuildEvent


class AzureDevOpsAdapter(CIProvider):
    provider_name = "azure_devops"

    def __init__(self, token: str = "") -> None:
        self.token = token

    def verify_signature(self, payload: bytes, headers: dict[str, str], secret: str) -> bool:
        if not secret:
            return False
        received = (
            headers.get("x-azure-devops-token")
            or headers.get("X-Azure-DevOps-Token")
            or headers.get("x-webhook-secret")
            or ""
        )
        return hmac.compare_digest(received.strip(), secret)

    def parse_webhook(self, payload: dict[str, Any], headers: dict[str, str]) -> NormalizedBuildEvent | None:
        event_type = (payload.get("eventType") or "").lower()
        if event_type and event_type != "build.complete":
            return None
        resource = payload.get("resource") or {}
        result = str(resource.get("result") or resource.get("status") or "").lower()
        if result not in ("failed", "partiallysucceeded", "succeeded"):
            return None

        definition = resource.get("definition") or {}
        project = resource.get("project") or {}
        repo_obj = resource.get("repository") or {}
        repo_name = repo_obj.get("name") or f"{project.get('name', 'azure')}/{definition.get('name', 'pipeline')}"
        branch = str(resource.get("sourceBranch") or "main").replace("refs/heads/", "")

        return NormalizedBuildEvent(
            provider=self.provider_name,
            repo_full_name=repo_name,
            run_id=str(resource.get("id") or resource.get("buildNumber") or ""),
            job_id=str(resource.get("id") or ""),
            job_name=definition.get("name") or "azure-pipeline",
            status="success" if result == "succeeded" else "failed",
            branch=branch,
            commit_sha=resource.get("sourceVersion") or "",
            actor=(resource.get("requestedFor") or {}).get("displayName", ""),
            run_url=(resource.get("_links") or {}).get("web", {}).get("href", ""),
            raw_log=payload.get("raw_log", ""),
        )

    async def fetch_logs(self, event: NormalizedBuildEvent) -> str:
        return event.raw_log

    async def post_pr_comment(self, event: NormalizedBuildEvent, markdown_body: str) -> bool:
        return False

    async def retry_job(self, event: NormalizedBuildEvent) -> bool:
        return False
