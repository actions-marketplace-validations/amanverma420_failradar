"""Outbound Slack & generic webhook notification dispatcher."""

from __future__ import annotations

from typing import Any

import httpx

from failradar.core.llm_fallback import redact_secrets
from failradar.core.models import AnalysisReport
from failradar.saas.security import validate_outbound_webhook_url


def build_slack_payload(
    report: AnalysisReport,
    *,
    repo_name: str,
    job_name: str,
    branch: str,
    run_url: str = "",
) -> dict[str, Any]:
    retry_text = "Safe to retry" if report.retry_safe else "Code/config fix required"
    conf_pct = int(round(report.confidence * 100))
    header = redact_secrets(f"CI Failure Triaged: {repo_name} ({job_name})")
    safe_root = redact_secrets(report.root_cause)
    safe_action = redact_secrets(report.suggested_actions[0] if report.suggested_actions else report.summary)

    blocks: list[dict[str, Any]] = [
        {"type": "header", "text": {"type": "plain_text", "text": header[:150]}},
        {
            "type": "section",
            "fields": [
                {"type": "mrkdwn", "text": f"*Category:*\n`{report.category.value}` ({conf_pct}%)"},
                {"type": "mrkdwn", "text": f"*Retry Safety:*\n{retry_text}"},
                {"type": "mrkdwn", "text": f"*Branch:*\n`{redact_secrets(branch)}`"},
                {"type": "mrkdwn", "text": f"*Owner:*\n{report.owner_team}"},
            ],
        },
        {
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": f"*Root Cause:* {safe_root}\n*Action:* {safe_action}",
            },
        },
    ]

    if run_url:
        blocks.append(
            {
                "type": "context",
                "elements": [
                    {"type": "mrkdwn", "text": f"Fingerprint `{report.fingerprint}` · <{run_url}|Open CI Run>"}
                ],
            }
        )
    return {"text": f"{header} — {safe_root}", "blocks": blocks}


async def dispatch_alert_notification(
    channel_type: str,
    webhook_url: str,
    report: AnalysisReport,
    *,
    repo_name: str,
    job_name: str,
    branch: str,
    run_url: str = "",
) -> bool:
    if not webhook_url:
        return False
    ok, _ = validate_outbound_webhook_url(webhook_url, resolve_dns=True)
    if not ok:
        return False
    if channel_type == "slack":
        payload = build_slack_payload(
            report,
            repo_name=repo_name,
            job_name=job_name,
            branch=branch,
            run_url=run_url,
        )
    else:
        payload = {
            "event": "ci_failure.analyzed",
            "repo": repo_name,
            "job_name": job_name,
            "branch": branch,
            "run_url": run_url,
            "analysis": report.to_dict(),
        }

    try:
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
            r = await client.post(webhook_url, json=payload)
            return 200 <= r.status_code < 300
    except httpx.HTTPError:
        return False
