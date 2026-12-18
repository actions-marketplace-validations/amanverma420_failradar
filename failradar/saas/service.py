"""SaaS ingestion, historical correlation, analytics, and audit logging service."""

from __future__ import annotations

import json
import re
import time
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from failradar.adapters.notifications import dispatch_alert_notification
from failradar.api.metrics import record_analysis_metric
from failradar.config import get_settings
from failradar.core.analyzer import FailureAnalyzer, compile_cached_regex
from failradar.core.llm_fallback import enrich_unknown_with_llm
from failradar.core.models import AnalysisReport, FailureCategory, HistoricalContext
from failradar.core.rules import ClassificationRule
from failradar.saas.billing import check_analysis_quota, get_plan
from failradar.saas.models import (
    AlertRule,
    AuditLog,
    BuildFailure,
    CustomRule,
    FailureCluster,
    Organization,
    Repository,
    utcnow,
)
from failradar.saas.security import redact_log_secrets, validate_outbound_webhook_url

_ANALYZER = FailureAnalyzer()


def record_audit(
    db: Session,
    *,
    org_id: str,
    actor_email: str,
    action: str,
    resource_type: str = "",
    resource_id: str = "",
    detail: dict[str, Any] | None = None,
) -> None:
    log = AuditLog(
        org_id=org_id,
        actor_email=actor_email,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        detail_json=json.dumps(detail or {}),
    )
    db.add(log)


def _lookup_historical_context(
    db: Session,
    org_id: str,
    preliminary_report: AnalysisReport,
) -> HistoricalContext:
    """Query historical occurrences of the same fingerprint or failing test across the org."""
    recent_same_fp = db.scalars(
        select(BuildFailure)
        .where(
            BuildFailure.org_id == org_id,
            BuildFailure.fingerprint == preliminary_report.fingerprint,
        )
        .order_by(desc(BuildFailure.created_at))
        .limit(20)
    ).all()

    similar_ids = [f.run_id or f.id for f in recent_same_fp[:5]]
    commits = {f.commit_sha for f in recent_same_fp if f.commit_sha}
    first_seen = recent_same_fp[-1].created_at.isoformat() if recent_same_fp else None
    last_seen = recent_same_fp[0].created_at.isoformat() if recent_same_fp else None

    # Approximate pass/fail flips when the same test/signature shows up intermittently across distinct commits
    flips = max(0, len(commits) - 1) if len(recent_same_fp) >= 2 else 0
    return HistoricalContext(
        similar_failure_count=len(recent_same_fp),
        similar_run_ids=similar_ids,
        seen_across_commits=len(commits),
        pass_fail_flips=flips,
        total_recent_runs_for_test=max(len(recent_same_fp) * 2, len(recent_same_fp)),
        first_seen_at=first_seen,
        last_seen_at=last_seen,
    )


async def ingest_failure(
    db: Session,
    org: Organization,
    *,
    raw_log: str,
    repo_name: str,
    provider: str = "github_actions",
    run_id: str = "",
    job_id: str = "",
    job_name: str = "build",
    branch: str = "main",
    commit_sha: str = "",
    pr_number: int | None = None,
    actor: str = "",
    run_url: str = "",
    created_at: datetime | None = None,
    dispatch_alerts: bool = True,
    enforce_quota: bool = True,
    background_tasks: Any = None,
) -> tuple[BuildFailure, AnalysisReport]:
    """Analyze a CI log with org history, persist BuildFailure + FailureCluster, and trigger alerts."""
    if enforce_quota:
        ok, err = check_analysis_quota(db, org)
        if not ok:
            raise PermissionError(err)

    # Load active org-specific custom rules (Team/Enterprise feature)
    t0 = time.perf_counter()
    org_custom_rules = _load_org_custom_rules(db, org.id)
    analyzer = FailureAnalyzer(custom_rules=org_custom_rules) if org_custom_rules else _ANALYZER

    # First pass for fingerprint extraction, second pass enriched with org history
    prelim = analyzer.analyze(raw_log, job_name=job_name, provider=provider)
    history = _lookup_historical_context(db, org.id, prelim)
    report = analyzer.analyze(raw_log, job_name=job_name, provider=provider, history=history)
    # Optional LLM fallback ONLY if deterministic rules returned 'unknown' and LLM env vars are set
    report = await enrich_unknown_with_llm(report, raw_log)
    record_analysis_metric(report.category.value, report.retry_safe, (time.perf_counter() - t0) * 1000.0)

    # Ensure repository record exists (auto-register if under quota)
    repo = db.scalar(
        select(Repository).where(
            Repository.org_id == org.id,
            Repository.provider == provider,
            Repository.full_name == repo_name,
        )
    )
    if repo is None:
        plan = get_plan(org.plan_tier)
        existing_repo_count = len(
            db.scalars(select(Repository.id).where(Repository.org_id == org.id)).all()
        )
        if plan.max_repositories < 0 or existing_repo_count < plan.max_repositories:
            repo = Repository(
                org_id=org.id,
                provider=provider,
                full_name=repo_name,
                default_branch=branch or "main",
            )
            db.add(repo)
            db.flush()

    now_ts = created_at or utcnow()

    # Upsert FailureCluster
    cluster = db.scalar(
        select(FailureCluster).where(
            FailureCluster.org_id == org.id,
            FailureCluster.fingerprint == report.fingerprint,
        )
    )
    if cluster is None:
        cluster = FailureCluster(
            org_id=org.id,
            fingerprint=report.fingerprint,
            signature=report.signature,
            category=report.category.value,
            subcategory=report.subcategory,
            root_cause=report.root_cause,
            owner_team=report.owner_team,
            occurrence_count=1,
            affected_repos_json=json.dumps([repo_name]),
            is_flaky=report.is_flaky,
            flakiness_score=report.flakiness_score,
            first_seen_at=now_ts,
            last_seen_at=now_ts,
        )
        db.add(cluster)
        db.flush()
    else:
        cluster.occurrence_count += 1
        cluster.last_seen_at = now_ts
        cluster.is_flaky = cluster.is_flaky or report.is_flaky
        cluster.flakiness_score = max(cluster.flakiness_score, report.flakiness_score)
        repos = json.loads(cluster.affected_repos_json or "[]")
        if repo_name not in repos:
            repos.append(repo_name)
            cluster.affected_repos_json = json.dumps(repos)

    safe_evidence = [
        {**e.to_dict(), "content": redact_log_secrets(e.content)} for e in report.evidence
    ]
    safe_excerpt = redact_log_secrets(raw_log[-6000:]) if raw_log else ""

    failure = BuildFailure(
        org_id=org.id,
        repo_id=repo.id if repo else None,
        cluster_id=cluster.id,
        provider=provider,
        repo_name=repo_name,
        run_id=run_id or f"run-{int(now_ts.timestamp())}",
        job_id=job_id,
        job_name=job_name,
        branch=branch,
        commit_sha=commit_sha,
        pr_number=pr_number,
        actor=actor,
        run_url=run_url,
        fingerprint=report.fingerprint,
        signature=redact_log_secrets(report.signature),
        category=report.category.value,
        subcategory=report.subcategory,
        root_cause=report.root_cause,
        summary=report.summary,
        confidence=report.confidence,
        retry_safe=report.retry_safe,
        retry_reason=report.retry_reason,
        owner_team=report.owner_team,
        rule_id=report.rule_id,
        exit_code=report.exit_code,
        failing_tests_json=json.dumps(report.failing_tests),
        evidence_json=json.dumps(safe_evidence),
        suggested_actions_json=json.dumps(report.suggested_actions),
        is_flaky=report.is_flaky,
        flakiness_score=report.flakiness_score,
        estimated_minutes_saved=report.estimated_minutes_saved,
        raw_log_excerpt=safe_excerpt,
        created_at=now_ts,
    )
    db.add(failure)
    db.commit()
    db.refresh(failure)

    # Dispatch Slack / Webhook alerts non-blocking via BackgroundTasks when available
    plan = get_plan(org.plan_tier)
    if dispatch_alerts and plan.slack_alerts_enabled:
        rules = db.scalars(
            select(AlertRule).where(AlertRule.org_id == org.id, AlertRule.enabled.is_(True))
        ).all()
        for rule in rules:
            cats = json.loads(rule.categories_json or "[]")
            if (not cats or report.category.value in cats) and report.confidence >= rule.min_confidence:
                if background_tasks is not None:
                    background_tasks.add_task(
                        dispatch_alert_notification,
                        rule.channel_type,
                        rule.webhook_url,
                        report,
                        repo_name=repo_name,
                        job_name=job_name,
                        branch=branch,
                        run_url=run_url,
                    )
                else:
                    await dispatch_alert_notification(
                        rule.channel_type,
                        rule.webhook_url,
                        report,
                        repo_name=repo_name,
                        job_name=job_name,
                        branch=branch,
                        run_url=run_url,
                    )

    return failure, report


def serialize_failure(f: BuildFailure) -> dict[str, Any]:
    return {
        "id": f.id,
        "provider": f.provider,
        "repo_name": f.repo_name,
        "run_id": f.run_id,
        "job_id": f.job_id,
        "job_name": f.job_name,
        "branch": f.branch,
        "commit_sha": f.commit_sha,
        "pr_number": f.pr_number,
        "actor": f.actor,
        "run_url": f.run_url,
        "fingerprint": f.fingerprint,
        "signature": f.signature,
        "category": f.category,
        "subcategory": f.subcategory,
        "root_cause": f.root_cause,
        "summary": f.summary,
        "confidence": round(f.confidence, 3),
        "retry_safe": f.retry_safe,
        "retry_reason": f.retry_reason,
        "owner_team": f.owner_team,
        "rule_id": f.rule_id,
        "exit_code": f.exit_code,
        "failing_tests": json.loads(f.failing_tests_json or "[]"),
        "evidence": json.loads(f.evidence_json or "[]"),
        "suggested_actions": json.loads(f.suggested_actions_json or "[]"),
        "is_flaky": f.is_flaky,
        "flakiness_score": round(f.flakiness_score, 1),
        "estimated_minutes_saved": f.estimated_minutes_saved,
        "pr_commented": f.pr_commented,
        "auto_retried": f.auto_retried,
        "created_at": f.created_at.isoformat() if f.created_at else None,
    }


def compute_org_analytics(db: Session, org: Organization, days: int = 30) -> dict[str, Any]:
    """Compute factual CI/CD failure metrics, category breakdown, daily trend, and recurring clusters."""
    since = utcnow() - timedelta(days=days)
    failures = db.scalars(
        select(BuildFailure)
        .where(BuildFailure.org_id == org.id, BuildFailure.created_at >= since)
        .order_by(desc(BuildFailure.created_at))
    ).all()

    total = len(failures)
    retry_safe_count = sum(1 for f in failures if f.retry_safe)
    flaky_count = sum(1 for f in failures if f.is_flaky or f.category == "flaky_test")
    infra_count = sum(1 for f in failures if f.category == "infrastructure")
    non_code_count = sum(
        1 for f in failures if f.category in ("infrastructure", "flaky_test", "dependency", "configuration")
    )
    distinct_clusters = len({f.fingerprint for f in failures})

    by_category = Counter(f.category for f in failures)
    by_provider = Counter(f.provider for f in failures)
    by_repo = Counter(f.repo_name for f in failures)
    by_owner = Counter(f.owner_team for f in failures)

    # Daily trend (last 14 days)
    trend_days = min(days, 14)
    day_buckets: dict[str, dict[str, int]] = defaultdict(lambda: {"total": 0, "retry_safe": 0, "code_defect": 0})
    for offset in range(trend_days - 1, -1, -1):
        d = (utcnow() - timedelta(days=offset)).strftime("%Y-%m-%d")
        day_buckets[d] = {"total": 0, "retry_safe": 0, "code_defect": 0}

    for f in failures:
        if not f.created_at:
            continue
        day_key = f.created_at.strftime("%Y-%m-%d")
        if day_key in day_buckets:
            day_buckets[day_key]["total"] += 1
            if f.retry_safe:
                day_buckets[day_key]["retry_safe"] += 1
            if f.category == "code_defect":
                day_buckets[day_key]["code_defect"] += 1

    daily_trend = [{"date": k, **v} for k, v in day_buckets.items()]

    # Top recurring clusters
    clusters = db.scalars(
        select(FailureCluster)
        .where(FailureCluster.org_id == org.id)
        .order_by(desc(FailureCluster.occurrence_count))
        .limit(8)
    ).all()

    top_clusters = [
        {
            "id": c.id,
            "fingerprint": c.fingerprint,
            "category": c.category,
            "root_cause": c.root_cause,
            "owner_team": c.owner_team,
            "occurrence_count": c.occurrence_count,
            "affected_repos": json.loads(c.affected_repos_json or "[]"),
            "is_flaky": c.is_flaky,
            "flakiness_score": round(c.flakiness_score, 1),
            "status": c.status,
            "last_seen_at": c.last_seen_at.isoformat() if c.last_seen_at else None,
        }
        for c in clusters
    ]

    # Top flaky tests
    test_hits: Counter[str] = Counter()
    for f in failures:
        if f.is_flaky or f.category == "flaky_test":
            for t in json.loads(f.failing_tests_json or "[]"):
                test_hits[t] += 1

    return {
        "window_days": days,
        "summary": {
            "total_failures": total,
            "retry_safe_count": retry_safe_count,
            "retry_safe_pct": round((retry_safe_count / total) * 100, 1) if total else 0.0,
            "flaky_count": flaky_count,
            "infra_count": infra_count,
            "non_code_count": non_code_count,
            "non_code_pct": round((non_code_count / total) * 100, 1) if total else 0.0,
            "distinct_clusters": distinct_clusters,
            "avg_confidence_pct": round((sum(f.confidence for f in failures) / total) * 100, 1) if total else 0.0,
        },
        "by_category": dict(by_category),
        "by_provider": dict(by_provider),
        "by_repo": [{"repo": r, "count": c} for r, c in by_repo.most_common(6)],
        "by_owner_team": dict(by_owner),
        "daily_trend": daily_trend,
        "top_clusters": top_clusters,
        "top_flaky_tests": [{"test": t, "failures": c} for t, c in test_hits.most_common(6)],
    }


def build_executive_roi_report(db: Session, org: Organization, days: int = 30) -> dict[str, Any]:
    """Generate a strictly factual CI/CD Reliability Summary report from recorded workspace failures."""
    analytics = compute_org_analytics(db, org, days=days)
    s = analytics["summary"]
    clusters = analytics["top_clusters"]
    flaky_tests = analytics["top_flaky_tests"]
    repos = analytics["by_repo"]

    top_issue_lines = [
        f"- {c['root_cause']} ({c['occurrence_count']}x across {', '.join(c['affected_repos'][:3])})"
        for c in clusters[:5]
    ]
    if not top_issue_lines:
        top_issue_lines = ["- No failure clusters recorded in this window yet."]

    flaky_lines = [f"- `{t['test']}` ({t['failures']} flaky failures)" for t in flaky_tests[:5]]

    plan = get_plan(org.plan_tier)
    subject = (
        f"[FailRadar CI Summary] {org.name}: {s['total_failures']} failures triaged "
        f"({s['retry_safe_count']} retry-safe) in last {days}d"
    )
    body_lines = [
        f"# FailRadar CI/CD Reliability Summary — {org.name}",
        f"**Period:** Last {days} days · **Plan:** {plan.name}",
        "",
        "## Observed Metrics",
        f"- **Total CI Failures Analyzed:** {s['total_failures']} across {len(repos)} repository(ies)",
        f"- **Distinct Root-Cause Clusters:** {s['distinct_clusters']}",
        f"- **Non-Code Failures (Infra / Flaky / Dep / Config):** {s['non_code_count']} ({s['non_code_pct']}%)",
        f"- **Classified Safe to Retry:** {s['retry_safe_count']} ({s['retry_safe_pct']}%)",
        f"- **Infrastructure Failures:** {s['infra_count']} · **Flaky Signals:** {s['flaky_count']}",
        "",
        "## Top Recurring Root Causes",
        *top_issue_lines,
    ]
    if flaky_lines:
        body_lines.extend(["", "## Recurring Flaky Tests", *flaky_lines])

    return {
        "org_name": org.name,
        "window_days": days,
        "subject": subject,
        "markdown": "\n".join(body_lines),
        "summary": s,
    }


def _load_org_custom_rules(db: Session, org_id: str) -> tuple[ClassificationRule, ...]:
    rows = db.scalars(
        select(CustomRule).where(CustomRule.org_id == org_id, CustomRule.enabled.is_(True))
    ).all()
    compiled: list[ClassificationRule] = []
    valid_cats = {c.value for c in FailureCategory}
    for row in rows:
        try:
            rx = compile_cached_regex(row.pattern)
        except re.error:
            continue
        cat_val = row.category if row.category in valid_cats else "unknown"
        compiled.append(
            ClassificationRule(
                rule_id=f"custom_{row.id}",
                category=FailureCategory(cat_val),
                subcategory=row.subcategory or "custom_rule",
                root_cause=row.root_cause,
                summary_template=f"Matched organization custom rule '{row.name}'.",
                patterns=(rx,),
                priority=max(100, row.priority),
                confidence=0.96,
                retry_safe=row.retry_safe,
                retry_reason=row.retry_reason,
                owner_team=row.owner_team,
                suggested_actions=(row.suggested_action,),
                estimated_minutes_saved=25.0,
            )
        )
    return tuple(compiled)


async def send_roi_digest_notifications(
    db: Session,
    org: Organization,
    *,
    days: int = 7,
    webhook_url_override: str = "",
) -> dict[str, Any]:
    """Dispatch the Executive ROI Digest to org Slack/Webhook channels."""
    digest = build_executive_roi_report(db, org, days=days)
    targets: list[tuple[str, str]] = []
    if webhook_url_override:
        targets.append(("slack" if "hooks.slack.com" in webhook_url_override else "webhook", webhook_url_override))
    else:
        rules = db.scalars(
            select(AlertRule).where(AlertRule.org_id == org.id, AlertRule.enabled.is_(True))
        ).all()
        for r in rules:
            targets.append((r.channel_type, r.webhook_url))

    delivered = 0
    for ch_type, url in targets:
        ok, _ = validate_outbound_webhook_url(url, resolve_dns=True)
        if not ok:
            continue
        payload = (
            {"text": f"*{digest['subject']}*\n\n{digest['markdown']}"}
            if ch_type == "slack"
            else {"event": "ci_digest.summary", **digest}
        )
        try:
            async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
                resp = await client.post(url, json=payload)
                if 200 <= resp.status_code < 300:
                    delivered += 1
        except httpx.HTTPError:
            continue

    record_audit(
        db,
        org_id=org.id,
        actor_email="scheduler@failradar",
        action="analytics.roi_digest_dispatched",
        resource_type="organization",
        resource_id=org.id,
        detail={"days": days, "targets": len(targets), "delivered": delivered},
    )
    db.commit()
    return {"digest": digest, "targets_attempted": len(targets), "delivered": delivered}


async def create_quarantine_issue(
    cluster: FailureCluster,
    *,
    repo_name: str = "",
    publish_to_github: bool = False,
) -> dict[str, Any]:
    """Generate a ready-to-file flaky/recurring failure quarantine issue (and optionally open on GitHub)."""
    repos = json.loads(cluster.affected_repos_json or "[]")
    target_repo = repo_name or (repos[0] if repos else "org/repo")
    title = f"[FailRadar Quarantine] {cluster.root_cause} ({cluster.occurrence_count}x CI failures)"
    body = "\n".join(
        [
            "## Automated CI Stability Quarantine Ticket",
            "",
            f"- **Fingerprint:** `{cluster.fingerprint}`",
            f"- **Category:** `{cluster.category}` / `{cluster.subcategory}`",
            f"- **Occurrences:** **{cluster.occurrence_count}** failed CI runs",
            f"- **Flakiness Score:** **{cluster.flakiness_score:.0f}%**",
            f"- **Assigned Team:** `{cluster.owner_team}`",
            f"- **Affected Repositories:** {', '.join(f'`{r}`' for r in repos) or target_repo}",
            "",
            "### Signature",
            "```text",
            cluster.signature,
            "```",
            "",
            "### Recommended Remediation Checklist",
            "- [ ] Quarantine or mark affected test(s) with retry/xfail to unblock PR queue",
            "- [ ] Inspect timing dependencies, shared state, or external service readiness",
            "- [ ] Mark cluster as `resolved` in FailRadar once stabilized",
        ]
    )

    github_issue_url = None
    settings = get_settings()
    if publish_to_github and settings.github_token and "/" in target_repo:
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                r = await client.post(
                    f"https://api.github.com/repos/{target_repo}/issues",
                    headers={
                        "Authorization": f"Bearer {settings.github_token}",
                        "Accept": "application/vnd.github+json",
                        "User-Agent": "FailRadar-Bot/1.0",
                    },
                    json={"title": title, "body": body, "labels": ["ci-flaky", "failradar"]},
                )
                if r.status_code in (200, 201):
                    github_issue_url = r.json().get("html_url")
        except httpx.HTTPError:
            pass

    return {
        "target_repo": target_repo,
        "title": title,
        "body": body,
        "published_to_github": github_issue_url is not None,
        "github_issue_url": github_issue_url,
    }
