"""v2.0 Enterprise Services: JUnit XML statistical flakiness, regression commit pinpointing, retention purge, GDPR export."""

from __future__ import annotations

import json
from collections import defaultdict
from datetime import timedelta
from typing import Any

from sqlalchemy import asc, delete, select
from sqlalchemy.orm import Session

from failradar.core.junit import parse_junit_xml
from failradar.saas.billing import get_plan
from failradar.saas.models import (
    AlertRule,
    AuditLog,
    BuildFailure,
    CustomRule,
    FailureCluster,
    GitHubInstallation,
    Organization,
    Repository,
    TestExecution,
    utcnow,
)
from failradar.saas.security import redact_log_secrets
from failradar.saas.service import ingest_failure, record_audit


async def ingest_junit_report(
    db: Session,
    org: Organization,
    *,
    xml_content: str,
    repo_name: str,
    branch: str = "main",
    commit_sha: str = "",
    run_id: str = "",
    job_name: str = "tests",
    provider: str = "github_actions",
    pr_number: int | None = None,
    actor: str = "",
) -> dict[str, Any]:
    """Parse JUnit XML, persist every PASS & FAIL execution, and triage failing tests."""
    cases = parse_junit_xml(xml_content)
    now = utcnow()
    rid = run_id or f"junit-{int(now.timestamp())}"

    passed = 0
    failed = 0
    skipped = 0
    failure_lines: list[str] = []

    for c in cases:
        safe_msg = redact_log_secrets(c.error_message) if c.error_message else ""
        db.add(
            TestExecution(
                org_id=org.id,
                repo_name=repo_name,
                branch=branch,
                commit_sha=commit_sha,
                run_id=rid,
                test_id=c.test_id,
                status=c.status,
                duration_seconds=c.duration_seconds,
                error_message=safe_msg,
                created_at=now,
            )
        )
        if c.status == "passed":
            passed += 1
        elif c.status == "skipped":
            skipped += 1
        else:
            failed += 1
            failure_lines.append(f"FAILED {c.test_id} - {safe_msg[:300]}")

    db.commit()

    # If any tests failed, also run standard FailRadar triage & clustering
    triage_result = None
    if failure_lines:
        synthetic_log = "\n".join(failure_lines[:50])
        try:
            failure_row, report = await ingest_failure(
                db,
                org,
                raw_log=synthetic_log,
                repo_name=repo_name,
                provider=provider,
                run_id=rid,
                job_name=job_name,
                branch=branch,
                commit_sha=commit_sha,
                pr_number=pr_number,
                actor=actor,
            )
            triage_result = {
                "failure_id": failure_row.id,
                "category": report.category.value,
                "root_cause": report.root_cause,
                "retry_safe": report.retry_safe,
                "fingerprint": report.fingerprint,
            }
        except PermissionError:
            triage_result = {"warning": "Monthly failure analysis quota reached; test executions were still recorded."}

    return {
        "run_id": rid,
        "repo_name": repo_name,
        "commit_sha": commit_sha,
        "total_tests": len(cases),
        "passed": passed,
        "failed": failed,
        "skipped": skipped,
        "triage": triage_result,
    }


def compute_flaky_test_intelligence(
    db: Session,
    org_id: str,
    *,
    days: int = 30,
    repo_name: str | None = None,
) -> dict[str, Any]:
    """Compute true statistical flakiness rates & first-failing regression commits from PASS + FAIL history."""
    since = utcnow() - timedelta(days=days)
    stmt = (
        select(TestExecution)
        .where(
            TestExecution.org_id == org_id,
            TestExecution.created_at >= since,
            TestExecution.status != "skipped",
        )
        .order_by(asc(TestExecution.created_at))
    )
    if repo_name:
        stmt = stmt.where(TestExecution.repo_name == repo_name)

    rows = db.scalars(stmt).all()
    by_test: dict[tuple[str, str], list[TestExecution]] = defaultdict(list)
    for r in rows:
        by_test[(r.repo_name, r.test_id)].append(r)

    flaky_tests: list[dict[str, Any]] = []
    regressions: list[dict[str, Any]] = []

    for (repo, test_id), execs in by_test.items():
        total = len(execs)
        passed = sum(1 for e in execs if e.status == "passed")
        failed = total - passed
        if failed == 0:
            continue

        # Count same-commit pass+fail flips (gold-standard flakiness proof!)
        sha_statuses: dict[str, set[str]] = defaultdict(set)
        for e in execs:
            if e.commit_sha:
                sha_statuses[e.commit_sha].add("passed" if e.status == "passed" else "failed")
        same_sha_flips = sum(1 for st in sha_statuses.values() if len(st) > 1)

        # Count consecutive status transitions across chronological runs
        transitions = 0
        for idx in range(1, total):
            prev_ok = execs[idx - 1].status == "passed"
            curr_ok = execs[idx].status == "passed"
            if prev_ok != curr_ok:
                transitions += 1

        # Statistical flakiness score: same-SHA flips + oscillation transitions
        flip_ratio = transitions / max(total - 1, 1)
        is_flaky = same_sha_flips > 0 or (passed > 0 and transitions >= 2)
        flakiness_pct = round(min(100.0, (same_sha_flips * 40.0) + (flip_ratio * 100.0)), 1)

        # Pinpoint first-failing commit if test passed previously and is now failing consistently
        first_failing_commit = None
        last_passing_commit = None
        if passed > 0 and execs[-1].status != "passed":
            # Walk backward from end to find contiguous failing streak
            streak_start = len(execs) - 1
            while streak_start > 0 and execs[streak_start - 1].status != "passed":
                streak_start -= 1
            if streak_start > 0 and execs[streak_start - 1].status == "passed":
                first_failing_commit = execs[streak_start].commit_sha or execs[streak_start].run_id
                last_passing_commit = execs[streak_start - 1].commit_sha or execs[streak_start - 1].run_id

        record = {
            "repo_name": repo,
            "test_id": test_id,
            "total_runs": total,
            "passed_runs": passed,
            "failed_runs": failed,
            "pass_rate_pct": round((passed / total) * 100.0, 1),
            "same_sha_flips": same_sha_flips,
            "status_transitions": transitions,
            "flakiness_rate_pct": flakiness_pct if is_flaky else 0.0,
            "is_flaky": is_flaky,
            "first_failing_commit": first_failing_commit,
            "last_passing_commit": last_passing_commit,
            "last_status": execs[-1].status,
            "avg_duration_seconds": round(sum(e.duration_seconds for e in execs) / total, 3),
        }

        if is_flaky:
            flaky_tests.append(record)
        elif first_failing_commit:
            regressions.append(record)

    flaky_tests.sort(key=lambda x: (-x["same_sha_flips"], -x["flakiness_rate_pct"], -x["failed_runs"]))
    regressions.sort(key=lambda x: -x["failed_runs"])

    return {
        "window_days": days,
        "total_executions_recorded": len(rows),
        "unique_tests_tracked": len(by_test),
        "flaky_tests": flaky_tests[:50],
        "suspected_regressions": regressions[:30],
    }


def purge_org_expired_data(db: Session, org: Organization, *, actor_email: str = "system@retention") -> dict[str, Any]:
    """Delete BuildFailure and TestExecution records older than the org's subscription retention window."""
    plan = get_plan(org.plan_tier)
    cutoff = utcnow() - timedelta(days=plan.retention_days)

    del_failures = db.execute(
        delete(BuildFailure).where(BuildFailure.org_id == org.id, BuildFailure.created_at < cutoff)
    ).rowcount or 0
    del_tests = db.execute(
        delete(TestExecution).where(TestExecution.org_id == org.id, TestExecution.created_at < cutoff)
    ).rowcount or 0

    record_audit(
        db,
        org_id=org.id,
        actor_email=actor_email,
        action="org.retention_purged",
        resource_type="organization",
        resource_id=org.id,
        detail={
            "retention_days": plan.retention_days,
            "failures_deleted": del_failures,
            "test_executions_deleted": del_tests,
        },
    )
    db.commit()
    return {
        "org_slug": org.slug,
        "retention_days": plan.retention_days,
        "failures_deleted": del_failures,
        "test_executions_deleted": del_tests,
    }


def export_org_data_bundle(db: Session, org: Organization) -> dict[str, Any]:
    """Export all non-secret tenant data for GDPR portability & enterprise compliance."""
    repos = db.scalars(select(Repository).where(Repository.org_id == org.id)).all()
    failures = db.scalars(select(BuildFailure).where(BuildFailure.org_id == org.id)).all()
    clusters = db.scalars(select(FailureCluster).where(FailureCluster.org_id == org.id)).all()
    rules = db.scalars(select(CustomRule).where(CustomRule.org_id == org.id)).all()
    alerts = db.scalars(select(AlertRule).where(AlertRule.org_id == org.id)).all()
    audits = db.scalars(select(AuditLog).where(AuditLog.org_id == org.id)).all()
    installs = db.scalars(select(GitHubInstallation).where(GitHubInstallation.org_id == org.id)).all()

    return {
        "exported_at": utcnow().isoformat(),
        "organization": {
            "id": org.id,
            "name": org.name,
            "slug": org.slug,
            "plan_tier": org.plan_tier,
            "created_at": org.created_at.isoformat() if org.created_at else None,
        },
        "repositories": [
            {"id": r.id, "provider": r.provider, "full_name": r.full_name, "default_branch": r.default_branch}
            for r in repos
        ],
        "github_installations": [
            {"installation_id": i.installation_id, "account_login": i.account_login, "account_type": i.account_type}
            for i in installs
        ],
        "clusters": [
            {
                "fingerprint": c.fingerprint,
                "category": c.category,
                "root_cause": c.root_cause,
                "occurrence_count": c.occurrence_count,
                "status": c.status,
            }
            for c in clusters
        ],
        "failures": [
            {
                "id": f.id,
                "repo_name": f.repo_name,
                "job_name": f.job_name,
                "branch": f.branch,
                "commit_sha": f.commit_sha,
                "fingerprint": f.fingerprint,
                "category": f.category,
                "root_cause": f.root_cause,
                "retry_safe": f.retry_safe,
                "created_at": f.created_at.isoformat() if f.created_at else None,
            }
            for f in failures
        ],
        "custom_rules": [
            {"id": r.id, "name": r.name, "pattern": r.pattern, "category": r.category, "root_cause": r.root_cause}
            for r in rules
        ],
        "alert_rules": [
            {"id": a.id, "name": a.name, "channel_type": a.channel_type, "enabled": a.enabled}
            for a in alerts
        ],
        "audit_logs": [
            {
                "actor_email": a.actor_email,
                "action": a.action,
                "resource_type": a.resource_type,
                "detail": json.loads(a.detail_json or "{}"),
                "created_at": a.created_at.isoformat() if a.created_at else None,
            }
            for a in audits
        ],
    }
