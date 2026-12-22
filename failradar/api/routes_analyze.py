"""Core failure analysis, ingestion, historical clusters, and executive analytics APIs."""

from __future__ import annotations

import json

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Response
from pydantic import BaseModel, Field
from sqlalchemy import desc, or_, select
from sqlalchemy.orm import Session

from failradar.api.deps import AuthContext, get_auth_context
from failradar.core.analyzer import analyze_log, extract_root_cause_timeline
from failradar.saas.database import get_db
from failradar.saas.models import BuildFailure, FailureCluster
from failradar.saas.security import validate_outbound_webhook_url
from failradar.saas.service import (
    build_executive_roi_report,
    compute_org_analytics,
    create_quarantine_issue,
    ingest_failure,
    record_audit,
    send_roi_digest_notifications,
    serialize_failure,
)
from failradar.saas.v2_service import (
    compare_two_failures,
    compute_confidence_calibration,
    compute_failure_predictions_and_insights,
    export_failures_csv,
    find_semantically_similar_failures,
    submit_diagnosis_feedback,
    suggest_rules_for_unknown_clusters,
)

router = APIRouter(prefix="/api/v1", tags=["Failure Intelligence"])


class PublicAnalyzeRequest(BaseModel):
    raw_log: str = Field(..., min_length=5, max_length=250_000)
    job_name: str = "ci-build"
    provider: str = "github_actions"


class IngestFailureRequest(BaseModel):
    raw_log: str = Field(..., min_length=1, max_length=500_000)
    repo_name: str = Field(..., min_length=1, max_length=255)
    provider: str = "github_actions"
    run_id: str = ""
    job_id: str = ""
    job_name: str = "build"
    branch: str = "main"
    commit_sha: str = ""
    pr_number: int | None = None
    actor: str = ""
    run_url: str = ""
    persist: bool = True


class ClusterUpdateRequest(BaseModel):
    status: str = Field(..., pattern="^(open|muted|resolved)$")


class SendRoiDigestRequest(BaseModel):
    days: int = Field(default=7, ge=1, le=90)
    webhook_url: str = ""


class QuarantineIssueRequest(BaseModel):
    repo_name: str = ""
    publish_to_github: bool = False


class FeedbackRequest(BaseModel):
    verdict: str = Field(..., pattern="^(correct|incorrect)$")
    corrected_category: str = Field(
        default="",
        pattern="^(|infrastructure|flaky_test|dependency|configuration|code_defect|security|unknown)$",
    )
    note: str = Field(default="", max_length=500)


class BatchIngestRequest(BaseModel):
    items: list[IngestFailureRequest] = Field(..., min_length=1, max_length=50)


@router.post("/public/analyze")
def public_sandbox_analyze(payload: PublicAnalyzeRequest):
    """Unauthenticated instant log analysis for product-led growth & interactive demos."""
    report = analyze_log(payload.raw_log, job_name=payload.job_name, provider=payload.provider)
    return {
        "analysis": report.to_dict(),
        "pr_markdown": report.to_pr_markdown(provider=payload.provider, job_name=payload.job_name),
    }


@router.post("/analyze")
@router.post("/failures/ingest")
async def ingest_or_analyze(
    payload: IngestFailureRequest,
    background_tasks: BackgroundTasks,
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
):
    if not payload.persist:
        report = analyze_log(payload.raw_log, job_name=payload.job_name, provider=payload.provider)
        return {
            "persisted": False,
            "analysis": report.to_dict(),
            "pr_markdown": report.to_pr_markdown(
                provider=payload.provider,
                job_name=payload.job_name,
                run_url=payload.run_url or None,
            ),
        }

    try:
        failure, report = await ingest_failure(
            db,
            auth.org,
            raw_log=payload.raw_log,
            repo_name=payload.repo_name,
            provider=payload.provider,
            run_id=payload.run_id,
            job_id=payload.job_id,
            job_name=payload.job_name,
            branch=payload.branch,
            commit_sha=payload.commit_sha,
            pr_number=payload.pr_number,
            actor=payload.actor or auth.actor_email,
            run_url=payload.run_url,
            background_tasks=background_tasks,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=402, detail=str(exc)) from exc

    return {
        "persisted": True,
        "failure": serialize_failure(failure),
        "analysis": report.to_dict(),
        "pr_markdown": report.to_pr_markdown(
            provider=payload.provider,
            job_name=payload.job_name,
            run_url=payload.run_url or None,
        ),
    }


@router.post("/failures/batch")
async def batch_ingest_failures(
    payload: BatchIngestRequest,
    background_tasks: BackgroundTasks,
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
):
    """Batch-ingest up to 50 CI failure logs in a single API call."""
    results = []
    for item in payload.items:
        try:
            failure, report = await ingest_failure(
                db,
                auth.org,
                raw_log=item.raw_log,
                repo_name=item.repo_name,
                provider=item.provider,
                run_id=item.run_id,
                job_id=item.job_id,
                job_name=item.job_name,
                branch=item.branch,
                commit_sha=item.commit_sha,
                pr_number=item.pr_number,
                actor=item.actor or auth.actor_email,
                run_url=item.run_url,
                background_tasks=background_tasks,
            )
            results.append(
                {
                    "status": "ok",
                    "failure_id": failure.id,
                    "repo_name": failure.repo_name,
                    "job_name": failure.job_name,
                    "category": report.category.value,
                    "retry_safe": report.retry_safe,
                    "fingerprint": report.fingerprint,
                }
            )
        except PermissionError as exc:
            results.append({"status": "quota_exceeded", "repo_name": item.repo_name, "error": str(exc)})
            break
    return {"ingested": sum(1 for r in results if r["status"] == "ok"), "results": results}


@router.get("/failures")
def list_failures(
    category: str | None = None,
    repo: str | None = None,
    provider: str | None = None,
    retry_safe: bool | None = None,
    search: str | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
):
    stmt = select(BuildFailure).where(BuildFailure.org_id == auth.org.id)
    if category:
        stmt = stmt.where(BuildFailure.category == category)
    if repo:
        stmt = stmt.where(BuildFailure.repo_name == repo)
    if provider:
        stmt = stmt.where(BuildFailure.provider == provider)
    if retry_safe is not None:
        stmt = stmt.where(BuildFailure.retry_safe.is_(retry_safe))
    if search:
        pattern = f"%{search.strip()}%"
        stmt = stmt.where(
            or_(
                BuildFailure.root_cause.ilike(pattern),
                BuildFailure.repo_name.ilike(pattern),
                BuildFailure.job_name.ilike(pattern),
                BuildFailure.fingerprint.ilike(pattern),
                BuildFailure.branch.ilike(pattern),
            )
        )

    rows = db.scalars(stmt.order_by(desc(BuildFailure.created_at)).limit(limit)).all()
    return {"failures": [serialize_failure(r) for r in rows], "count": len(rows)}


@router.get("/failures/compare")
def compare_failures_endpoint(
    left_id: str = Query(...),
    right_id: str = Query(...),
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
):
    left = db.scalar(select(BuildFailure).where(BuildFailure.id == left_id, BuildFailure.org_id == auth.org.id))
    right = db.scalar(select(BuildFailure).where(BuildFailure.id == right_id, BuildFailure.org_id == auth.org.id))
    if not left or not right:
        raise HTTPException(status_code=404, detail="One or both failure records were not found in your workspace")
    return compare_two_failures(left, right)


@router.get("/failures/export.csv")
def export_failures_as_csv(
    category: str | None = None,
    repo: str | None = None,
    limit: int = Query(default=500, ge=1, le=2000),
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
):
    stmt = select(BuildFailure).where(BuildFailure.org_id == auth.org.id)
    if category:
        stmt = stmt.where(BuildFailure.category == category)
    if repo:
        stmt = stmt.where(BuildFailure.repo_name == repo)
    rows = db.scalars(stmt.order_by(desc(BuildFailure.created_at)).limit(limit)).all()
    csv_text = export_failures_csv(rows)
    return Response(
        content=csv_text,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="failradar-failures-{auth.org.slug}.csv"'},
    )


@router.post("/failures/{failure_id}/feedback", status_code=201)
def create_diagnosis_feedback(
    failure_id: str,
    payload: FeedbackRequest,
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
):
    failure = db.scalar(
        select(BuildFailure).where(BuildFailure.id == failure_id, BuildFailure.org_id == auth.org.id)
    )
    if not failure:
        raise HTTPException(status_code=404, detail="Failure record not found")
    fb = submit_diagnosis_feedback(
        db,
        org=auth.org,
        failure=failure,
        actor_email=auth.actor_email,
        verdict=payload.verdict,
        corrected_category=payload.corrected_category,
        note=payload.note,
    )
    return {"id": fb.id, "failure_id": failure.id, "verdict": fb.verdict}


@router.get("/clusters/rule-suggestions")
def get_cluster_rule_suggestions(
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
):
    return {"suggestions": suggest_rules_for_unknown_clusters(db, auth.org.id)}


@router.get("/analytics/calibration")
def get_confidence_calibration(
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
):
    return compute_confidence_calibration(db, auth.org.id)


@router.get("/analytics/predictions")
def get_failure_predictions(
    days: int = Query(default=30, ge=1, le=365),
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
):
    return compute_failure_predictions_and_insights(db, auth.org.id, days=days)


@router.get("/failures/{failure_id}/similar-semantic")
def get_semantically_similar_failures(
    failure_id: str,
    limit: int = Query(default=8, ge=1, le=25),
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
):
    target = db.scalar(
        select(BuildFailure).where(BuildFailure.id == failure_id, BuildFailure.org_id == auth.org.id)
    )
    if not target:
        raise HTTPException(status_code=404, detail="Failure record not found")
    matches = find_semantically_similar_failures(db, auth.org.id, target, limit=limit)
    return {"failure_id": failure_id, "similar": matches}


@router.get("/failures/{failure_id}")
def get_failure_detail(
    failure_id: str,
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
):
    failure = db.scalar(
        select(BuildFailure).where(BuildFailure.id == failure_id, BuildFailure.org_id == auth.org.id)
    )
    if not failure:
        raise HTTPException(status_code=404, detail="Failure record not found")

    similar = db.scalars(
        select(BuildFailure)
        .where(
            BuildFailure.org_id == auth.org.id,
            BuildFailure.fingerprint == failure.fingerprint,
            BuildFailure.id != failure.id,
        )
        .order_by(desc(BuildFailure.created_at))
        .limit(8)
    ).all()

    data = serialize_failure(failure)
    data["raw_log_excerpt"] = failure.raw_log_excerpt
    data["timeline"] = extract_root_cause_timeline(
        failure.raw_log_excerpt or "",
        (failure.raw_log_excerpt or "").splitlines(),
    )
    data["similar_failures"] = [
        {
            "id": s.id,
            "run_id": s.run_id,
            "repo_name": s.repo_name,
            "branch": s.branch,
            "job_name": s.job_name,
            "created_at": s.created_at.isoformat() if s.created_at else None,
        }
        for s in similar
    ]
    return data


@router.get("/clusters")
def list_clusters(
    status_filter: str | None = Query(default=None, alias="status"),
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
):
    stmt = select(FailureCluster).where(FailureCluster.org_id == auth.org.id)
    if status_filter:
        stmt = stmt.where(FailureCluster.status == status_filter)
    rows = db.scalars(stmt.order_by(desc(FailureCluster.occurrence_count))).all()
    return {
        "clusters": [
            {
                "id": c.id,
                "fingerprint": c.fingerprint,
                "signature": c.signature,
                "category": c.category,
                "subcategory": c.subcategory,
                "root_cause": c.root_cause,
                "owner_team": c.owner_team,
                "occurrence_count": c.occurrence_count,
                "affected_repos": json.loads(c.affected_repos_json or "[]"),
                "is_flaky": c.is_flaky,
                "flakiness_score": round(c.flakiness_score, 1),
                "status": c.status,
                "first_seen_at": c.first_seen_at.isoformat() if c.first_seen_at else None,
                "last_seen_at": c.last_seen_at.isoformat() if c.last_seen_at else None,
            }
            for c in rows
        ]
    }


@router.get("/clusters/{cluster_id}")
def get_cluster_drilldown(
    cluster_id: str,
    limit: int = Query(default=25, ge=1, le=100),
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
):
    cluster = db.scalar(
        select(FailureCluster).where(FailureCluster.id == cluster_id, FailureCluster.org_id == auth.org.id)
    )
    if not cluster:
        raise HTTPException(status_code=404, detail="Cluster not found")
    failures = db.scalars(
        select(BuildFailure)
        .where(BuildFailure.org_id == auth.org.id, BuildFailure.fingerprint == cluster.fingerprint)
        .order_by(desc(BuildFailure.created_at))
        .limit(limit)
    ).all()
    return {
        "cluster": {
            "id": cluster.id,
            "fingerprint": cluster.fingerprint,
            "signature": cluster.signature,
            "category": cluster.category,
            "subcategory": cluster.subcategory,
            "root_cause": cluster.root_cause,
            "owner_team": cluster.owner_team,
            "occurrence_count": cluster.occurrence_count,
            "affected_repos": json.loads(cluster.affected_repos_json or "[]"),
            "is_flaky": cluster.is_flaky,
            "flakiness_score": round(cluster.flakiness_score, 1),
            "status": cluster.status,
            "first_seen_at": cluster.first_seen_at.isoformat() if cluster.first_seen_at else None,
            "last_seen_at": cluster.last_seen_at.isoformat() if cluster.last_seen_at else None,
        },
        "failures": [serialize_failure(f) for f in failures],
    }


@router.patch("/clusters/{cluster_id}")
def update_cluster(
    cluster_id: str,
    payload: ClusterUpdateRequest,
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
):
    cluster = db.scalar(
        select(FailureCluster).where(FailureCluster.id == cluster_id, FailureCluster.org_id == auth.org.id)
    )
    if not cluster:
        raise HTTPException(status_code=404, detail="Cluster not found")
    cluster.status = payload.status
    record_audit(
        db,
        org_id=auth.org.id,
        actor_email=auth.actor_email,
        action="cluster.status_updated",
        resource_type="cluster",
        resource_id=cluster.id,
        detail={"fingerprint": cluster.fingerprint, "status": payload.status},
    )
    db.commit()
    return {"id": cluster.id, "status": cluster.status}


@router.post("/clusters/{cluster_id}/quarantine-issue")
async def quarantine_cluster_issue(
    cluster_id: str,
    payload: QuarantineIssueRequest,
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
):
    """Generate (and optionally publish to GitHub) a quarantine ticket for a recurring/flaky cluster."""
    cluster = db.scalar(
        select(FailureCluster).where(FailureCluster.id == cluster_id, FailureCluster.org_id == auth.org.id)
    )
    if not cluster:
        raise HTTPException(status_code=404, detail="Cluster not found")
    issue = await create_quarantine_issue(
        cluster,
        repo_name=payload.repo_name.strip(),
        publish_to_github=payload.publish_to_github,
        db=db,
        org_id=auth.org.id,
    )
    record_audit(
        db,
        org_id=auth.org.id,
        actor_email=auth.actor_email,
        action="cluster.quarantine_issue_generated",
        resource_type="cluster",
        resource_id=cluster.id,
        detail={"target_repo": issue["target_repo"], "published": issue["published_to_github"]},
    )
    db.commit()
    return issue


@router.get("/analytics")
def get_analytics(
    days: int = Query(default=30, ge=1, le=365),
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
):
    return compute_org_analytics(db, auth.org, days=days)


@router.get("/analytics/roi-report")
def get_executive_roi_report(
    days: int = Query(default=30, ge=1, le=365),
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
):
    """Generate a copy/email-ready Executive ROI Digest for Engineering Managers & VPs."""
    return build_executive_roi_report(db, auth.org, days=days)


@router.post("/analytics/roi-report/send")
async def dispatch_executive_roi_report(
    payload: SendRoiDigestRequest,
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
):
    """Send the CI/CD Summary Report to the organization's Slack/Webhook alert rules."""
    if payload.webhook_url.strip():
        ok_url, url_err = validate_outbound_webhook_url(payload.webhook_url.strip())
        if not ok_url:
            raise HTTPException(status_code=400, detail=url_err)
    return await send_roi_digest_notifications(
        db,
        auth.org,
        days=payload.days,
        webhook_url_override=payload.webhook_url.strip(),
    )
