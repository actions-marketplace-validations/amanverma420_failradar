"""Hosted GitHub App RS256 authentication, installation token exchange, and native Check Runs."""

from __future__ import annotations

import base64
import re
import threading
import time
from typing import Any

import httpx
import jwt

from failradar.config import get_settings
from failradar.core.models import AnalysisReport

_INSTALL_TOKEN_LOCK = threading.Lock()
_INSTALL_TOKEN_CACHE: dict[str, tuple[float, str]] = {}

# Detect file:line references in stack traces for native GitHub Check Run inline annotations
_FILE_LINE_RE = re.compile(
    r'(?:File "([^"]+\.py)", line (\d+)|([A-Za-z0-9_./-]+\.(?:ts|tsx|js|jsx|go|rs|java|cs|py))[:(](\d+))'
)


def normalize_private_key_pem(raw_key: str) -> str:
    """Accept raw PEM, newline-escaped PEM (\\n), or base64-encoded PEM from env vars."""
    val = (raw_key or "").strip()
    if not val:
        return ""
    if "BEGIN" in val:
        return val.replace("\\n", "\n")
    try:
        decoded = base64.b64decode(val).decode("utf-8")
        if "BEGIN" in decoded:
            return decoded
    except Exception:
        pass
    return val


def mint_github_app_jwt(app_id: str, private_key_pem: str) -> str:
    """Create a short-lived RS256 JWT (9 min) identifying the FailRadar GitHub App."""
    now = int(time.time())
    payload = {
        "iat": now - 60,  # 60s clock skew buffer
        "exp": now + (9 * 60),
        "iss": str(app_id).strip(),
    }
    pem = normalize_private_key_pem(private_key_pem)
    return jwt.encode(payload, pem, algorithm="RS256")


def is_hosted_github_app_configured() -> bool:
    s = get_settings()
    return bool(s.github_app_id and s.github_app_private_key)


async def get_installation_access_token(
    installation_id: str,
    *,
    api_base: str = "https://api.github.com",
) -> str:
    """Exchange a GitHub App RS256 JWT for a short-lived installation token (cached 45m)."""
    inst_id = str(installation_id).strip()
    now = time.time()
    with _INSTALL_TOKEN_LOCK:
        cached = _INSTALL_TOKEN_CACHE.get(inst_id)
        if cached and cached[0] > now:
            return cached[1]

    s = get_settings()
    if not s.github_app_id or not s.github_app_private_key:
        return ""

    app_jwt = mint_github_app_jwt(s.github_app_id, s.github_app_private_key)
    url = f"{api_base.rstrip('/')}/app/installations/{inst_id}/access_tokens"
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(
                url,
                headers={
                    "Authorization": f"Bearer {app_jwt}",
                    "Accept": "application/vnd.github+json",
                    "X-GitHub-Api-Version": "2022-11-28",
                    "User-Agent": "FailRadar-App/2.0",
                },
            )
            if resp.status_code in (200, 201):
                token = resp.json().get("token", "")
                if token:
                    with _INSTALL_TOKEN_LOCK:
                        _INSTALL_TOKEN_CACHE[inst_id] = (now + 45 * 60, token)
                    return token
    except httpx.HTTPError:
        return ""
    return ""


def extract_check_annotations(report: AnalysisReport) -> list[dict[str, Any]]:
    """Build native GitHub Check Run inline annotations from extracted evidence snippets."""
    annotations: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()
    for ev in report.evidence:
        m = _FILE_LINE_RE.search(ev.content)
        if not m:
            continue
        path = (m.group(1) or m.group(3) or "").lstrip("./")
        line_str = m.group(2) or m.group(4) or "1"
        try:
            line_num = max(1, int(line_str))
        except ValueError:
            line_num = 1
        if not path or (path, line_num) in seen:
            continue
        seen.add((path, line_num))
        annotations.append(
            {
                "path": path,
                "start_line": line_num,
                "end_line": line_num,
                "annotation_level": "warning" if report.retry_safe else "failure",
                "title": f"FailRadar: {report.category.value} ({report.subcategory})",
                "message": f"{report.root_cause}\n{ev.content[:240]}",
            }
        )
        if len(annotations) >= 10:
            break
    return annotations


async def create_github_check_run(
    *,
    token: str,
    repo_full_name: str,
    head_sha: str,
    report: AnalysisReport,
    job_name: str,
    run_url: str | None = None,
    dashboard_url: str | None = None,
    api_base: str = "https://api.github.com",
) -> bool:
    """Publish a native GitHub Check Run with root-cause summary and inline code annotations."""
    if not token or not repo_full_name or not head_sha:
        return False

    conclusion = "neutral" if report.retry_safe else "failure"
    summary_md = report.to_pr_markdown(
        provider="GitHub Actions",
        job_name=job_name,
        run_url=run_url,
        dashboard_url=dashboard_url,
    )
    output: dict[str, Any] = {
        "title": f"{report.category.value.upper()}: {report.root_cause}"[:250],
        "summary": summary_md[:60000],
    }
    annotations = extract_check_annotations(report)
    if annotations:
        output["annotations"] = annotations

    payload: dict[str, Any] = {
        "name": f"FailRadar Triage ({job_name})"[:100],
        "head_sha": head_sha,
        "status": "completed",
        "conclusion": conclusion,
        "output": output,
    }
    if dashboard_url:
        payload["details_url"] = dashboard_url

    url = f"{api_base.rstrip('/')}/repos/{repo_full_name}/check-runs"
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(
                url,
                headers={
                    "Authorization": f"Bearer {token}",
                    "Accept": "application/vnd.github+json",
                    "X-GitHub-Api-Version": "2022-11-28",
                    "User-Agent": "FailRadar-App/2.0",
                },
                json=payload,
            )
            return resp.status_code in (200, 201)
    except httpx.HTTPError:
        return False
