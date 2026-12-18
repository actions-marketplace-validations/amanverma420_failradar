"""Jenkins CIProvider adapter."""

from __future__ import annotations

import hmac
from typing import Any

import httpx

from failradar.adapters.base import CIProvider, NormalizedBuildEvent


class JenkinsAdapter(CIProvider):
    provider_name = "jenkins"

    def __init__(self, user: str = "", token: str = "") -> None:
        self.user = user
        self.token = token

    def verify_signature(self, payload: bytes, headers: dict[str, str], secret: str) -> bool:
        if not secret:
            return True
        received = headers.get("x-jenkins-token") or headers.get("X-Jenkins-Token") or ""
        return hmac.compare_digest(received, secret)

    def parse_webhook(self, payload: dict[str, Any], headers: dict[str, str]) -> NormalizedBuildEvent | None:
        build = payload.get("build", payload)
        status_raw = str(build.get("status") or build.get("result") or "").upper()
        if status_raw not in ("FAILURE", "ABORTED", "UNSTABLE", "SUCCESS"):
            return None
        name = payload.get("name") or build.get("job_name") or "jenkins-job"
        full_url = build.get("full_url") or payload.get("build_url") or ""
        return NormalizedBuildEvent(
            provider=self.provider_name,
            repo_full_name=payload.get("repo") or name,
            run_id=str(build.get("number") or build.get("id") or ""),
            job_id=str(build.get("number") or ""),
            job_name=name,
            status="success" if status_raw == "SUCCESS" else "failed",
            branch=build.get("scm", {}).get("branch", "main"),
            commit_sha=build.get("scm", {}).get("commit", ""),
            run_url=full_url,
            raw_log=payload.get("raw_log") or build.get("log", ""),
        )

    async def fetch_logs(self, event: NormalizedBuildEvent) -> str:
        if event.raw_log:
            return event.raw_log
        if not event.run_url:
            return ""
        console_url = event.run_url.rstrip("/") + "/consoleText"
        auth = (self.user, self.token) if self.user and self.token else None
        try:
            async with httpx.AsyncClient(timeout=20.0) as client:
                r = await client.get(console_url, auth=auth)
                return r.text if r.status_code == 200 else ""
        except httpx.HTTPError:
            return ""

    async def post_pr_comment(self, event: NormalizedBuildEvent, markdown_body: str) -> bool:
        return False

    async def retry_job(self, event: NormalizedBuildEvent) -> bool:
        if not event.run_url:
            return False
        rebuild_url = event.run_url.rstrip("/").rsplit("/", 1)[0] + "/build"
        auth = (self.user, self.token) if self.user and self.token else None
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                r = await client.post(rebuild_url, auth=auth)
                return r.status_code in (200, 201, 202)
        except httpx.HTTPError:
            return False
