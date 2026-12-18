"""Inbound CI/CD (GitHub, GitLab, Jenkins) and Stripe Billing webhook receivers."""

from __future__ import annotations

import json

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from failradar.adapters import GitHubActionsAdapter, GitLabCIAdapter, JenkinsAdapter
from failradar.config import get_settings
from failradar.saas.billing import get_plan, verify_stripe_webhook_signature
from failradar.saas.database import get_db
from failradar.saas.models import Organization, Repository
from failradar.saas.service import ingest_failure, record_audit

router = APIRouter(prefix="/api/v1/webhooks", tags=["Webhooks"])


def _get_org_by_slug(db: Session, org_slug: str) -> Organization:
    org = db.scalar(select(Organization).where(Organization.slug == org_slug))
    if not org:
        raise HTTPException(status_code=404, detail=f"Organization '{org_slug}' not found")
    return org


@router.post("/github/{org_slug}")
async def github_webhook(org_slug: str, request: Request, db: Session = Depends(get_db)):
    org = _get_org_by_slug(db, org_slug)
    settings = get_settings()
    raw_body = await request.body()
    headers = dict(request.headers)

    adapter = GitHubActionsAdapter(token=settings.github_token)
    secret = settings.github_webhook_secret or org.webhook_secret
    # Verify signature when header is supplied or global secret is explicitly set
    if headers.get("x-hub-signature-256") or settings.github_webhook_secret:
        if not adapter.verify_signature(raw_body, headers, secret):
            raise HTTPException(status_code=401, detail="Invalid GitHub webhook signature")

    payload = json.loads(raw_body.decode("utf-8") or "{}")
    event = adapter.parse_webhook(payload, headers)
    if event is None or event.status != "failed":
        return {"status": "ignored", "reason": "Not a completed failed workflow job/run"}

    raw_log = await adapter.fetch_logs(event)
    if not raw_log:
        raw_log = f"GitHub Actions job '{event.job_name}' failed on {event.repo_full_name} (branch {event.branch}). Configure FAILRADAR_GITHUB_TOKEN to download full console logs automatically."

    try:
        failure, report = await ingest_failure(
            db,
            org,
            raw_log=raw_log,
            repo_name=event.repo_full_name,
            provider=event.provider,
            run_id=event.run_id,
            job_id=event.job_id,
            job_name=event.job_name,
            branch=event.branch,
            commit_sha=event.commit_sha,
            pr_number=event.pr_number,
            actor=event.actor,
            run_url=event.run_url,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=402, detail=str(exc)) from exc

    repo = db.scalar(
        select(Repository).where(
            Repository.org_id == org.id,
            Repository.full_name == event.repo_full_name,
        )
    )
    plan = get_plan(org.plan_tier)

    # Automated PR Comment Bot
    if plan.pr_bot_enabled and event.pr_number and (not repo or repo.auto_comment_pr):
        md = report.to_pr_markdown(
            provider="GitHub Actions",
            job_name=event.job_name,
            run_url=event.run_url or None,
            dashboard_url=f"{settings.base_url}/#failures/{failure.id}",
        )
        if await adapter.post_pr_comment(event, md):
            failure.pr_commented = True

    # Automated Safe Retry (Team / Enterprise)
    if (
        plan.auto_retry_enabled
        and report.retry_safe
        and repo
        and repo.auto_retry_safe_failures
    ):
        if await adapter.retry_job(event):
            failure.auto_retried = True

    db.commit()
    return {
        "status": "analyzed",
        "failure_id": failure.id,
        "fingerprint": report.fingerprint,
        "category": report.category.value,
        "retry_safe": report.retry_safe,
        "pr_commented": failure.pr_commented,
        "auto_retried": failure.auto_retried,
    }


@router.post("/gitlab/{org_slug}")
async def gitlab_webhook(org_slug: str, request: Request, db: Session = Depends(get_db)):
    org = _get_org_by_slug(db, org_slug)
    settings = get_settings()
    raw_body = await request.body()
    headers = dict(request.headers)

    adapter = GitLabCIAdapter(token=settings.gitlab_token, base_url=settings.gitlab_url)
    secret = settings.gitlab_webhook_token or org.webhook_secret
    if headers.get("x-gitlab-token") or settings.gitlab_webhook_token:
        if not adapter.verify_signature(raw_body, headers, secret):
            raise HTTPException(status_code=401, detail="Invalid GitLab webhook token")

    payload = json.loads(raw_body.decode("utf-8") or "{}")
    event = adapter.parse_webhook(payload, headers)
    if event is None or event.status != "failed":
        return {"status": "ignored", "reason": "Not a failed GitLab build event"}

    raw_log = await adapter.fetch_logs(event) or f"GitLab CI job '{event.job_name}' failed."
    try:
        failure, report = await ingest_failure(
            db,
            org,
            raw_log=raw_log,
            repo_name=event.repo_full_name,
            provider=event.provider,
            run_id=event.run_id,
            job_id=event.job_id,
            job_name=event.job_name,
            branch=event.branch,
            commit_sha=event.commit_sha,
            pr_number=event.pr_number,
            actor=event.actor,
            run_url=event.run_url,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=402, detail=str(exc)) from exc

    return {
        "status": "analyzed",
        "failure_id": failure.id,
        "category": report.category.value,
        "retry_safe": report.retry_safe,
    }


@router.post("/jenkins/{org_slug}")
async def jenkins_webhook(org_slug: str, request: Request, db: Session = Depends(get_db)):
    org = _get_org_by_slug(db, org_slug)
    settings = get_settings()
    raw_body = await request.body()
    headers = dict(request.headers)

    adapter = JenkinsAdapter(user=settings.jenkins_user, token=settings.jenkins_token)
    secret = settings.jenkins_webhook_token or org.webhook_secret
    if headers.get("x-jenkins-token") or settings.jenkins_webhook_token:
        if not adapter.verify_signature(raw_body, headers, secret):
            raise HTTPException(status_code=401, detail="Invalid Jenkins webhook token")

    payload = json.loads(raw_body.decode("utf-8") or "{}")
    event = adapter.parse_webhook(payload, headers)
    if event is None or event.status != "failed":
        return {"status": "ignored", "reason": "Not a failed Jenkins build"}

    raw_log = await adapter.fetch_logs(event) or f"Jenkins build '{event.job_name}' failed."
    try:
        failure, report = await ingest_failure(
            db,
            org,
            raw_log=raw_log,
            repo_name=event.repo_full_name,
            provider=event.provider,
            run_id=event.run_id,
            job_id=event.job_id,
            job_name=event.job_name,
            branch=event.branch,
            commit_sha=event.commit_sha,
            run_url=event.run_url,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=402, detail=str(exc)) from exc

    return {
        "status": "analyzed",
        "failure_id": failure.id,
        "category": report.category.value,
        "retry_safe": report.retry_safe,
    }


@router.post("/stripe")
async def stripe_billing_webhook(request: Request, db: Session = Depends(get_db)):
    settings = get_settings()
    raw_body = await request.body()
    sig_header = request.headers.get("stripe-signature", "")
    if settings.stripe_webhook_secret and not verify_stripe_webhook_signature(
        raw_body, sig_header, settings.stripe_webhook_secret
    ):
        raise HTTPException(status_code=400, detail="Invalid Stripe signature")

    event = json.loads(raw_body.decode("utf-8") or "{}")
    event_type = event.get("type", "")
    obj = event.get("data", {}).get("object", {})

    if event_type == "checkout.session.completed":
        meta = obj.get("metadata", {})
        org_id = meta.get("org_id")
        target_tier = meta.get("target_tier")
        if org_id and target_tier:
            org = db.get(Organization, org_id)
            if org:
                org.plan_tier = target_tier
                org.stripe_customer_id = obj.get("customer") or org.stripe_customer_id
                org.stripe_subscription_id = obj.get("subscription") or org.stripe_subscription_id
                record_audit(
                    db,
                    org_id=org.id,
                    actor_email="stripe@billing",
                    action="billing.plan_upgraded",
                    resource_type="subscription",
                    resource_id=org.stripe_subscription_id or "",
                    detail={"plan_tier": target_tier},
                )
                db.commit()
    elif event_type == "customer.subscription.deleted":
        sub_id = obj.get("id")
        if sub_id:
            org = db.scalar(select(Organization).where(Organization.stripe_subscription_id == sub_id))
            if org:
                org.plan_tier = "free"
                record_audit(
                    db,
                    org_id=org.id,
                    actor_email="stripe@billing",
                    action="billing.subscription_canceled",
                    resource_type="subscription",
                    resource_id=sub_id,
                    detail={"plan_tier": "free"},
                )
                db.commit()

    return {"received": True, "type": event_type}
