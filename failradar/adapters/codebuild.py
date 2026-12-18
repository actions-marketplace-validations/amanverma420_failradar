"""AWS CodeBuild CI/CD adapter (EventBridge / SNS webhook parsing)."""

from __future__ import annotations

import hmac
from typing import Any

from failradar.adapters.base import CIProvider, NormalizedBuildEvent


class AWSCodeBuildAdapter(CIProvider):
    name = "aws_codebuild"

    def verify_signature(self, raw_body: bytes, headers: dict[str, str], secret: str) -> bool:
        if not secret:
            return False
        norm = {k.lower(): v for k, v in headers.items()}
        token = norm.get("x-failradar-token", "") or norm.get("x-codebuild-token", "")
        if not token:
            auth = norm.get("authorization", "")
            if auth.lower().startswith("bearer "):
                token = auth[7:].strip()
        return bool(token) and hmac.compare_digest(token, secret)

    def parse_webhook(self, payload: dict[str, Any], headers: dict[str, str]) -> NormalizedBuildEvent | None:
        detail = payload.get("detail") or payload
        build_status = str(detail.get("build-status") or detail.get("status") or "").upper()
        if build_status not in ("FAILED", "FAULT", "TIMED_OUT"):
            return None

        project = str(detail.get("project-name") or "aws-codebuild-project")
        additional = detail.get("additional-information") or {}
        source = additional.get("source") or {}
        logs = additional.get("logs") or {}
        phases = additional.get("phases") or []
        phase_lines = []
        for p in phases:
            if str(p.get("phase-status") or "").upper() in ("FAILED", "FAULT", "TIMED_OUT"):
                ctx = p.get("phase-context") or []
                phase_lines.append(f"CodeBuild phase {p.get('phase-type')} FAILED: {' '.join(str(c) for c in ctx)}")

        raw_log = str(payload.get("log_excerpt") or "\n".join(phase_lines))
        return NormalizedBuildEvent(
            provider=self.name,
            repo_full_name=str(source.get("location") or project),
            run_id=str(detail.get("build-id") or ""),
            job_id=str(detail.get("build-id") or ""),
            job_name=project,
            branch=str(source.get("source-version") or "main"),
            commit_sha=str(additional.get("resolved-source-version") or ""),
            status="failed",
            actor=str(additional.get("initiator") or ""),
            run_url=str(logs.get("deep-link") or ""),
            raw_log=raw_log,
        )

    async def fetch_logs(self, event: NormalizedBuildEvent) -> str:
        return event.raw_log or ""

    async def post_pr_comment(self, event: NormalizedBuildEvent, markdown_body: str) -> bool:
        return False

    async def retry_job(self, event: NormalizedBuildEvent) -> bool:
        return False
