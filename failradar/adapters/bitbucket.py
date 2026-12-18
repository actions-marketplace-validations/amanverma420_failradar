"""Bitbucket Pipelines CI/CD adapter (webhook verification & event parsing)."""

from __future__ import annotations

import hashlib
import hmac
from typing import Any

from failradar.adapters.base import CIProvider, NormalizedBuildEvent


class BitbucketAdapter(CIProvider):
    name = "bitbucket"

    def verify_signature(self, raw_body: bytes, headers: dict[str, str], secret: str) -> bool:
        if not secret:
            return False
        norm = {k.lower(): v for k, v in headers.items()}
        sig = norm.get("x-hub-signature", "") or norm.get("x-hub-signature-256", "")
        if sig.startswith("sha256="):
            expected = "sha256=" + hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
            return hmac.compare_digest(expected, sig)
        token = norm.get("x-failradar-token", "")
        return bool(token) and hmac.compare_digest(token, secret)

    def parse_webhook(self, payload: dict[str, Any], headers: dict[str, str]) -> NormalizedBuildEvent | None:
        # Supports Bitbucket repo:commit_status_updated and pipeline span events
        commit_status = payload.get("commit_status") or {}
        pipeline = payload.get("pipeline") or {}
        state = str(commit_status.get("state") or pipeline.get("state", {}).get("name") or "").upper()
        result_name = str((pipeline.get("state") or {}).get("result", {}).get("name") or "").upper()
        if state not in ("FAILED", "STOPPED", "ERROR") and result_name not in ("FAILED", "ERROR"):
            return None

        repo = payload.get("repository") or {}
        repo_name = str(repo.get("full_name") or repo.get("name") or "unknown/bitbucket-repo")
        actor = (payload.get("actor") or {}).get("display_name") or ""
        branch = str(
            commit_status.get("refname")
            or (pipeline.get("target") or {}).get("ref_name")
            or "main"
        )
        commit_sha = str(
            (commit_status.get("commit") or {}).get("hash")
            or ((pipeline.get("target") or {}).get("commit") or {}).get("hash")
            or ""
        )
        return NormalizedBuildEvent(
            provider=self.name,
            repo_full_name=repo_name,
            run_id=str(pipeline.get("build_number") or commit_status.get("key") or ""),
            job_id=str(pipeline.get("uuid") or commit_status.get("key") or ""),
            job_name=str(commit_status.get("name") or "bitbucket-pipeline"),
            branch=branch,
            commit_sha=commit_sha,
            status="failed",
            actor=str(actor),
            run_url=str(commit_status.get("url") or (repo.get("links") or {}).get("html", {}).get("href") or ""),
            raw_log=str(payload.get("log_excerpt") or commit_status.get("description") or ""),
        )

    async def fetch_logs(self, event: NormalizedBuildEvent) -> str:
        return event.raw_log or ""

    async def post_pr_comment(self, event: NormalizedBuildEvent, markdown_body: str) -> bool:
        return False

    async def retry_job(self, event: NormalizedBuildEvent) -> bool:
        return False
