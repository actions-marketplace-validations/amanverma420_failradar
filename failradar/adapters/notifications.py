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


def build_weekly_slack_digest_payload(
    *,
    org_name: str,
    days: int,
    summary: dict[str, Any],
    top_clusters: list[dict[str, Any]],
    flaky_tests: list[dict[str, Any]],
    dashboard_url: str = "",
) -> dict[str, Any]:
    """Build a Slack Block Kit Weekly CI & Flaky Test Digest for engineering teams."""
    safe_org = redact_secrets(org_name)
    total = int(summary.get("total_failures", 0))
    retry_pct = summary.get("retry_safe_pct", 0.0)
    non_code_pct = summary.get("non_code_pct", 0.0)
    flaky_cnt = int(summary.get("flaky_count", 0))

    header = f"FailRadar {days}-Day CI Digest — {safe_org}"[:150]
    blocks: list[dict[str, Any]] = [
        {"type": "header", "text": {"type": "plain_text", "text": header}},
        {
            "type": "section",
            "fields": [
                {"type": "mrkdwn", "text": f"*Failures Triaged:*\n{total}"},
                {"type": "mrkdwn", "text": f"*Safe to Retry:*\n{retry_pct}%"},
                {"type": "mrkdwn", "text": f"*Non-Code Noise:*\n{non_code_pct}%"},
                {"type": "mrkdwn", "text": f"*Flaky Signals:*\n{flaky_cnt}"},
            ],
        },
    ]

    if flaky_tests:
        flaky_lines = []
        for t in flaky_tests[:5]:
            if "flakiness_rate_pct" in t:
                flaky_lines.append(
                    f"• `{redact_secrets(str(t['test_id']))}` — *{t['flakiness_rate_pct']}% flaky* "
                    f"({t.get('failed_runs', 0)}/{t.get('total_runs', 0)} failed)"
                )
            else:
                flaky_lines.append(
                    f"• `{redact_secrets(str(t.get('test', '')))}` — *{t.get('failures', 0)} flaky failure(s)*"
                )
        blocks.append(
            {
                "type": "section",
                "text": {"type": "mrkdwn", "text": "*Top Flaky Tests:*\n" + "\n".join(flaky_lines)},
            }
        )

    if top_clusters:
        cluster_lines = [
            f"• *{redact_secrets(str(c['root_cause']))}* ({c['occurrence_count']}x · `{c['category']}`)"
            for c in top_clusters[:5]
        ]
        blocks.append(
            {
                "type": "section",
                "text": {"type": "mrkdwn", "text": "*Top Recurring Root Causes:*\n" + "\n".join(cluster_lines)},
            }
        )

    footer_text = f"Window: last {days} days"
    if dashboard_url:
        footer_text += f" · <{dashboard_url}|Open FailRadar Dashboard>"
    blocks.append({"type": "context", "elements": [{"type": "mrkdwn", "text": footer_text}]})

    fallback = f"{header}: {total} failures triaged ({retry_pct}% retry-safe, {flaky_cnt} flaky signals)."
    return {"text": fallback, "blocks": blocks}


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
