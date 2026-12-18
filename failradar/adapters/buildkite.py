"""Buildkite CI/CD adapter (HMAC-SHA256 X-Buildkite-Signature & webhook parsing)."""

from __future__ import annotations

import hashlib
import hmac
import time
from typing import Any

from failradar.adapters.base import CIProvider, NormalizedBuildEvent


class BuildkiteAdapter(CIProvider):
    name = "buildkite"

    def verify_signature(self, raw_body: bytes, headers: dict[str, str], secret: str) -> bool:
        if not secret:
            return False
        norm = {k.lower(): v for k, v in headers.items()}
        sig_hdr = norm.get("x-buildkite-signature", "")
        if sig_hdr:
            # Format: timestamp=...,signature=...
            parts: dict[str, str] = {}
            for item in sig_hdr.split(","):
                if "=" in item:
                    k, v = item.split("=", 1)
                    parts[k.strip()] = v.strip()
            ts = parts.get("timestamp", "")
            sig = parts.get("signature", "")
            if ts and sig:
                try:
                    if abs(int(time.time()) - int(ts)) > 300:
                        return False
                except ValueError:
                    return False
                signed = f"{ts}.".encode("utf-8") + raw_body
                expected = hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).hexdigest()
                return hmac.compare_digest(expected, sig)
        token = norm.get("x-buildkite-token", "")
        return bool(token) and hmac.compare_digest(token, secret)

    def parse_webhook(self, payload: dict[str, Any], headers: dict[str, str]) -> NormalizedBuildEvent | None:
        event_type = str(payload.get("event") or "").lower()
        build = payload.get("build") or {}
        job = payload.get("job") or {}
        state = str(job.get("state") or build.get("state") or "").lower()
        if state != "failed" and event_type not in ("build.finished", "job.finished"):
            return None
        if state != "failed":
            return None

        pipeline = payload.get("pipeline") or {}
        repo = str(pipeline.get("repository") or pipeline.get("slug") or "unknown/buildkite-repo")
        return NormalizedBuildEvent(
            provider=self.name,
            repo_full_name=repo,
            run_id=str(build.get("number") or build.get("id") or ""),
            job_id=str(job.get("id") or build.get("id") or ""),
            job_name=str(job.get("name") or pipeline.get("name") or "buildkite-job"),
            branch=str(build.get("branch") or "main"),
            commit_sha=str(build.get("commit") or ""),
            status="failed",
            actor=str((build.get("creator") or {}).get("name") or ""),
            run_url=str(job.get("web_url") or build.get("web_url") or ""),
            raw_log=str(payload.get("log_excerpt") or job.get("log_excerpt") or ""),
        )

    async def fetch_logs(self, event: NormalizedBuildEvent) -> str:
        return event.raw_log or ""

    async def post_pr_comment(self, event: NormalizedBuildEvent, markdown_body: str) -> bool:
        return False

    async def retry_job(self, event: NormalizedBuildEvent) -> bool:
        return False
