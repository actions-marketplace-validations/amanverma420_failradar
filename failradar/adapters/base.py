"""Abstract CIProvider interface so FailRadar core stays 100% CI-agnostic."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


@dataclass
class NormalizedBuildEvent:
    provider: str  # github_actions | gitlab_ci | jenkins | generic
    repo_full_name: str
    run_id: str
    job_id: str
    job_name: str
    status: str  # failed | success | running | canceled
    branch: str = "main"
    commit_sha: str = ""
    pr_number: int | None = None
    actor: str = ""
    run_url: str = ""
    raw_log: str = ""
    duration_seconds: float | None = None
    extra: dict[str, Any] = field(default_factory=dict)


class CIProvider(ABC):
    provider_name: str = "generic"

    @abstractmethod
    def verify_signature(self, payload: bytes, headers: dict[str, str], secret: str) -> bool:
        """Verify inbound webhook authenticity."""

    @abstractmethod
    def parse_webhook(self, payload: dict[str, Any], headers: dict[str, str]) -> NormalizedBuildEvent | None:
        """Normalize provider-specific webhook payload into a NormalizedBuildEvent."""

    @abstractmethod
    async def fetch_logs(self, event: NormalizedBuildEvent) -> str:
        """Download raw console logs for a failed job."""

    @abstractmethod
    async def post_pr_comment(self, event: NormalizedBuildEvent, markdown_body: str) -> bool:
        """Post or update a triage comment on the associated Pull/Merge Request."""

    @abstractmethod
    async def retry_job(self, event: NormalizedBuildEvent) -> bool:
        """Trigger a safe re-run of the affected CI job."""
