"""Zero-dependency typed Python SDK for the FailRadar CI/CD Failure Intelligence API."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


class FailRadarAPIError(RuntimeError):
    def __init__(self, status: int, detail: str) -> None:
        super().__init__(f"FailRadar API error ({status}): {detail}")
        self.status = status
        self.detail = detail


class FailRadarClient:
    """Client for FailRadar SaaS or self-hosted API."""

    def __init__(
        self,
        base_url: str,
        *,
        api_key: str = "",
        bearer_token: str = "",
        timeout: float = 20.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.bearer_token = bearer_token
        self.timeout = timeout

    def _request(self, method: str, path: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        headers = {"Accept": "application/json", "Content-Type": "application/json"}
        if self.api_key:
            headers["X-API-Key"] = self.api_key
        elif self.bearer_token:
            headers["Authorization"] = f"Bearer {self.bearer_token}"

        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(f"{self.base_url}{path}", data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return json.loads(resp.read().decode("utf-8") or "{}")
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")
            raise FailRadarAPIError(exc.code, body) from exc

    def analyze_public(self, raw_log: str, *, job_name: str = "ci-build", provider: str = "github_actions") -> dict[str, Any]:
        return self._request("POST", "/api/v1/public/analyze", {"raw_log": raw_log, "job_name": job_name, "provider": provider})

    def ingest_failure(
        self,
        *,
        repo_name: str,
        raw_log: str,
        job_name: str = "build",
        provider: str = "github_actions",
        branch: str = "main",
        commit_sha: str = "",
        pr_number: int | None = None,
        run_id: str = "",
        run_url: str = "",
    ) -> dict[str, Any]:
        return self._request(
            "POST",
            "/api/v1/failures/ingest",
            {
                "repo_name": repo_name,
                "raw_log": raw_log,
                "job_name": job_name,
                "provider": provider,
                "branch": branch,
                "commit_sha": commit_sha,
                "pr_number": pr_number,
                "run_id": run_id,
                "run_url": run_url,
                "persist": True,
            },
        )

    def batch_ingest(self, items: list[dict[str, Any]]) -> dict[str, Any]:
        return self._request("POST", "/api/v1/failures/batch", {"items": items})

    def ingest_junit(self, *, repo_name: str, xml_content: str, branch: str = "main", commit_sha: str = "") -> dict[str, Any]:
        return self._request(
            "POST",
            "/api/v1/reports/junit",
            {"repo_name": repo_name, "xml_content": xml_content, "branch": branch, "commit_sha": commit_sha},
        )

    def compare_failures(self, left_id: str, right_id: str) -> dict[str, Any]:
        qs = urllib.parse.urlencode({"left_id": left_id, "right_id": right_id})
        return self._request("GET", f"/api/v1/failures/compare?{qs}")

    def get_predictions(self, days: int = 30) -> dict[str, Any]:
        return self._request("GET", f"/api/v1/analytics/predictions?days={int(days)}")

    def get_calibration(self) -> dict[str, Any]:
        return self._request("GET", "/api/v1/analytics/calibration")

    def submit_feedback(
        self,
        failure_id: str,
        *,
        verdict: str,
        corrected_category: str = "",
        note: str = "",
    ) -> dict[str, Any]:
        return self._request(
            "POST",
            f"/api/v1/failures/{failure_id}/feedback",
            {"verdict": verdict, "corrected_category": corrected_category, "note": note},
        )
