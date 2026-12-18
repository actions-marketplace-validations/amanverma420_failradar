"""Inbound CI/CD (GitHub, GitLab, Jenkins) and Stripe Billing webhook receivers."""

from __future__ import annotations

import hashlib
import json

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from failradar.adapters import (
    AWSCodeBuildAdapter,
    AzureDevOpsAdapter,
    BitbucketAdapter,
    BuildkiteAdapter,
    CircleCIAdapter,
    GitHubActionsAdapter,
    GitLabCIAdapter,
    JenkinsAdapter,
)
from failradar.adapters.github_app import (
    create_github_check_run,
    get_installation_access_token,
)
from failradar.config import get_settings
from failradar.saas.billing import (
    PLANS,
    get_plan,
    verify_dodo_webhook_signature,
    verify_lemonsqueezy_webhook_signature,
    verify_razorpay_webhook_signature,
    verify_stripe_webhook_signature,
)
from failradar.saas.database import get_db
from failradar.saas.models import GitHubInstallation, Organization, Repository
from failradar.saas.service import ingest_failure, record_audit
from failradar.saas.v2_service import can_safely_auto_retry, claim_webhook_idempotency

router = APIRouter(prefix="/api/v1/webhooks", tags=["Webhooks"])


def _get_org_by_slug(db: Session, org_slug: str) -> Organization:
    org = db.scalar(select(Organization).where(Organization.slug == org_slug))
    if not org:
        raise HTTPException(status_code=404, detail=f"Organization '{org_slug}' not found")
    return org


@router.post("/github/{org_slug}")
async def github_webhook(
    org_slug: str,
    request: Request,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
):
    org = _get_org_by_slug(db, org_slug)
    settings = get_settings()
    raw_body = await request.body()
    headers = dict(request.headers)

    adapter = GitHubActionsAdapter(token=settings.github_token)
    secret = settings.github_webhook_secret or org.webhook_secret
    # Always verify webhook signature (fail-closed: never bypass when header is omitted)
    if not secret or not adapter.verify_signature(raw_body, headers, secret):
        raise HTTPException(status_code=401, detail="Invalid or missing GitHub webhook signature")

    delivery_id = headers.get("x-github-delivery") or headers.get("X-GitHub-Delivery") or ""
    if delivery_id and not claim_webhook_idempotency(
        db, provider="github", event_key=f"{org.slug}:{delivery_id}", event_type=headers.get("x-github-event", "")
    ):
        return {"status": "duplicate_ignored", "delivery_id": delivery_id}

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
            background_tasks=background_tasks,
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

    # Native GitHub Check Run (inline file/line annotations right in the PR Checks tab)
    check_run_created = False
    if settings.github_token and event.commit_sha:
        check_run_created = await create_github_check_run(
            token=settings.github_token,
            repo_full_name=event.repo_full_name,
            head_sha=event.commit_sha,
            report=report,
            job_name=event.job_name,
            run_url=event.run_url or None,
            dashboard_url=f"{settings.base_url}/#failures/{failure.id}",
        )

    # Automated Safe Retry with strict guardrails (Team / Enterprise)
    retry_guard_reason = ""
    if plan.auto_retry_enabled and repo and repo.auto_retry_safe_failures:
        allowed, retry_guard_reason = can_safely_auto_retry(
            db,
            org=org,
            repo=repo,
            repo_name=event.repo_full_name,
            job_name=event.job_name,
            commit_sha=event.commit_sha,
            report=report,
        )
        if allowed and await adapter.retry_job(event):
            failure.auto_retried = True
            record_audit(
                db,
                org_id=org.id,
                actor_email="auto-retry@failradar",
                action="ci.auto_retry_triggered",
                resource_type="build_failure",
                resource_id=failure.id,
                detail={"repo": event.repo_full_name, "job": event.job_name, "reason": retry_guard_reason},
            )

    db.commit()
    return {
        "status": "analyzed",
        "failure_id": failure.id,
        "fingerprint": report.fingerprint,
        "category": report.category.value,
        "retry_safe": report.retry_safe,
        "pr_commented": failure.pr_commented,
        "check_run_created": check_run_created,
        "auto_retried": failure.auto_retried,
        "retry_guard_reason": retry_guard_reason,
    }


@router.post("/github-app")
async def hosted_github_app_webhook(request: Request, db: Session = Depends(get_db)):
    """Multi-tenant webhook for the official hosted FailRadar GitHub App (RS256 Installation Tokens, zero PATs)."""
    settings = get_settings()
    if not settings.github_webhook_secret:
        raise HTTPException(status_code=503, detail="FAILRADAR_GITHUB_WEBHOOK_SECRET is not configured")

    raw_body = await request.body()
    headers = dict(request.headers)
    verifier = GitHubActionsAdapter()
    if not verifier.verify_signature(raw_body, headers, settings.github_webhook_secret):
        raise HTTPException(status_code=401, detail="Invalid GitHub App webhook signature")

    payload = json.loads(raw_body.decode("utf-8") or "{}")
    installation_id = str((payload.get("installation") or {}).get("id") or "")
    if not installation_id:
        return {"status": "ignored", "reason": "No installation id in payload"}

    link = db.scalar(
        select(GitHubInstallation).where(GitHubInstallation.installation_id == installation_id)
    )
    if not link:
        return {"status": "ignored", "reason": f"Installation {installation_id} is not linked to any workspace"}

    org = db.get(Organization, link.org_id)
    if not org:
        return {"status": "ignored", "reason": "Linked organization not found"}

    install_token = await get_installation_access_token(installation_id)
    adapter = GitHubActionsAdapter(token=install_token)
    event = adapter.parse_webhook(payload, headers)
    if event is None or event.status != "failed":
        return {"status": "ignored", "reason": "Not a completed failed workflow job/run"}

    raw_log = await adapter.fetch_logs(event) or f"GitHub Actions job '{event.job_name}' failed on {event.repo_full_name}."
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

    plan = get_plan(org.plan_tier)
    check_run_created = False
    if install_token and event.commit_sha:
        check_run_created = await create_github_check_run(
            token=install_token,
            repo_full_name=event.repo_full_name,
            head_sha=event.commit_sha,
            report=report,
            job_name=event.job_name,
            run_url=event.run_url or None,
            dashboard_url=f"{settings.base_url}/#failures/{failure.id}",
        )
    if plan.pr_bot_enabled and event.pr_number and install_token:
        md = report.to_pr_markdown(
            provider="GitHub Actions",
            job_name=event.job_name,
            run_url=event.run_url or None,
            dashboard_url=f"{settings.base_url}/#failures/{failure.id}",
        )
        if await adapter.post_pr_comment(event, md):
            failure.pr_commented = True

    db.commit()
    return {
        "status": "analyzed",
        "org_slug": org.slug,
        "failure_id": failure.id,
        "category": report.category.value,
        "retry_safe": report.retry_safe,
        "check_run_created": check_run_created,
        "pr_commented": failure.pr_commented,
    }


@router.post("/gitlab/{org_slug}")
async def gitlab_webhook(org_slug: str, request: Request, db: Session = Depends(get_db)):
    org = _get_org_by_slug(db, org_slug)
    settings = get_settings()
    raw_body = await request.body()
    headers = dict(request.headers)

    adapter = GitLabCIAdapter(token=settings.gitlab_token, base_url=settings.gitlab_url)
    secret = settings.gitlab_webhook_token or org.webhook_secret
    if not secret or not adapter.verify_signature(raw_body, headers, secret):
        raise HTTPException(status_code=401, detail="Invalid or missing GitLab webhook token")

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
    if not secret or not adapter.verify_signature(raw_body, headers, secret):
        raise HTTPException(status_code=401, detail="Invalid or missing Jenkins webhook token")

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


@router.post("/circleci/{org_slug}")
async def circleci_webhook(
    org_slug: str,
    request: Request,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
):
    org = _get_org_by_slug(db, org_slug)
    raw_body = await request.body()
    headers = dict(request.headers)
    adapter = CircleCIAdapter()
    if not org.webhook_secret or not adapter.verify_signature(raw_body, headers, org.webhook_secret):
        raise HTTPException(status_code=401, detail="Invalid or missing CircleCI signature")

    payload = json.loads(raw_body.decode("utf-8") or "{}")
    event_id = str(payload.get("id") or "")
    if event_id and not claim_webhook_idempotency(
        db, provider="circleci", event_key=f"{org.slug}:{event_id}", event_type=payload.get("type", "")
    ):
        return {"status": "duplicate_ignored", "event_id": event_id}

    event = adapter.parse_webhook(payload, headers)
    if event is None or event.status != "failed":
        return {"status": "ignored", "reason": "Not a failed CircleCI job/workflow event"}

    raw_log = await adapter.fetch_logs(event) or f"CircleCI job '{event.job_name}' failed on {event.repo_full_name}."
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
            actor=event.actor,
            run_url=event.run_url,
            background_tasks=background_tasks,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=402, detail=str(exc)) from exc

    return {
        "status": "analyzed",
        "failure_id": failure.id,
        "category": report.category.value,
        "retry_safe": report.retry_safe,
    }


@router.post("/azure/{org_slug}")
async def azure_devops_webhook(
    org_slug: str,
    request: Request,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
):
    org = _get_org_by_slug(db, org_slug)
    raw_body = await request.body()
    headers = dict(request.headers)
    adapter = AzureDevOpsAdapter()
    if not org.webhook_secret or not adapter.verify_signature(raw_body, headers, org.webhook_secret):
        raise HTTPException(status_code=401, detail="Invalid or missing Azure DevOps webhook token")

    payload = json.loads(raw_body.decode("utf-8") or "{}")
    event_id = str(payload.get("id") or "")
    if event_id and not claim_webhook_idempotency(
        db, provider="azure_devops", event_key=f"{org.slug}:{event_id}", event_type=payload.get("eventType", "")
    ):
        return {"status": "duplicate_ignored", "event_id": event_id}

    event = adapter.parse_webhook(payload, headers)
    if event is None or event.status != "failed":
        return {"status": "ignored", "reason": "Not a failed Azure DevOps build event"}

    raw_log = await adapter.fetch_logs(event) or f"Azure DevOps build '{event.job_name}' failed."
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
            actor=event.actor,
            run_url=event.run_url,
            background_tasks=background_tasks,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=402, detail=str(exc)) from exc

    return {
        "status": "analyzed",
        "failure_id": failure.id,
        "category": report.category.value,
        "retry_safe": report.retry_safe,
    }


@router.post("/bitbucket/{org_slug}")
async def bitbucket_webhook(
    org_slug: str,
    request: Request,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
):
    org = _get_org_by_slug(db, org_slug)
    raw_body = await request.body()
    headers = dict(request.headers)
    adapter = BitbucketAdapter()
    if not org.webhook_secret or not adapter.verify_signature(raw_body, headers, org.webhook_secret):
        raise HTTPException(status_code=401, detail="Invalid or missing Bitbucket webhook signature")

    payload = json.loads(raw_body.decode("utf-8") or "{}")
    event_id = headers.get("x-request-uuid") or headers.get("X-Request-UUID") or ""
    if event_id and not claim_webhook_idempotency(
        db, provider="bitbucket", event_key=f"{org.slug}:{event_id}", event_type=headers.get("x-event-key", "")
    ):
        return {"status": "duplicate_ignored", "event_id": event_id}

    event = adapter.parse_webhook(payload, headers)
    if event is None or event.status != "failed":
        return {"status": "ignored", "reason": "Not a failed Bitbucket pipeline event"}

    raw_log = await adapter.fetch_logs(event) or f"Bitbucket Pipeline '{event.job_name}' failed on {event.repo_full_name}."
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
            actor=event.actor,
            run_url=event.run_url,
            background_tasks=background_tasks,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=402, detail=str(exc)) from exc

    return {
        "status": "analyzed",
        "failure_id": failure.id,
        "category": report.category.value,
        "retry_safe": report.retry_safe,
    }


@router.post("/buildkite/{org_slug}")
async def buildkite_webhook(
    org_slug: str,
    request: Request,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
):
    org = _get_org_by_slug(db, org_slug)
    raw_body = await request.body()
    headers = dict(request.headers)
    adapter = BuildkiteAdapter()
    if not org.webhook_secret or not adapter.verify_signature(raw_body, headers, org.webhook_secret):
        raise HTTPException(status_code=401, detail="Invalid or missing Buildkite webhook signature")

    payload = json.loads(raw_body.decode("utf-8") or "{}")
    event_id = headers.get("x-buildkite-event-id") or str((payload.get("build") or {}).get("id") or "")
    if event_id and not claim_webhook_idempotency(
        db, provider="buildkite", event_key=f"{org.slug}:{event_id}", event_type=str(payload.get("event") or "")
    ):
        return {"status": "duplicate_ignored", "event_id": event_id}

    event = adapter.parse_webhook(payload, headers)
    if event is None or event.status != "failed":
        return {"status": "ignored", "reason": "Not a failed Buildkite build/job event"}

    raw_log = await adapter.fetch_logs(event) or f"Buildkite job '{event.job_name}' failed on {event.repo_full_name}."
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
            actor=event.actor,
            run_url=event.run_url,
            background_tasks=background_tasks,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=402, detail=str(exc)) from exc

    return {
        "status": "analyzed",
        "failure_id": failure.id,
        "category": report.category.value,
        "retry_safe": report.retry_safe,
    }


@router.post("/codebuild/{org_slug}")
async def aws_codebuild_webhook(
    org_slug: str,
    request: Request,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
):
    org = _get_org_by_slug(db, org_slug)
    raw_body = await request.body()
    headers = dict(request.headers)
    adapter = AWSCodeBuildAdapter()
    if not org.webhook_secret or not adapter.verify_signature(raw_body, headers, org.webhook_secret):
        raise HTTPException(status_code=401, detail="Invalid or missing AWS CodeBuild webhook token")

    payload = json.loads(raw_body.decode("utf-8") or "{}")
    event_id = str(payload.get("id") or (payload.get("detail") or {}).get("build-id") or "")
    if event_id and not claim_webhook_idempotency(
        db, provider="aws_codebuild", event_key=f"{org.slug}:{event_id}", event_type=str(payload.get("detail-type") or "")
    ):
        return {"status": "duplicate_ignored", "event_id": event_id}

    event = adapter.parse_webhook(payload, headers)
    if event is None or event.status != "failed":
        return {"status": "ignored", "reason": "Not a failed AWS CodeBuild event"}

    raw_log = await adapter.fetch_logs(event) or f"AWS CodeBuild project '{event.job_name}' failed."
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
            actor=event.actor,
            run_url=event.run_url,
            background_tasks=background_tasks,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=402, detail=str(exc)) from exc

    return {
        "status": "analyzed",
        "failure_id": failure.id,
        "category": report.category.value,
        "retry_safe": report.retry_safe,
    }


def _apply_billing_update(
    db: Session,
    *,
    provider: str,
    org_id: str | None,
    target_tier: str | None,
    customer_id: str | None = None,
    subscription_id: str | None = None,
    downgrade_by_sub_id: str | None = None,
) -> bool:
    if downgrade_by_sub_id:
        org = db.scalar(select(Organization).where(Organization.stripe_subscription_id == downgrade_by_sub_id))
        if not org and org_id:
            org = db.get(Organization, org_id)
        if org:
            org.plan_tier = "free"
            record_audit(
                db,
                org_id=org.id,
                actor_email=f"{provider}@billing",
                action="billing.subscription_canceled",
                resource_type="subscription",
                resource_id=downgrade_by_sub_id,
                detail={"provider": provider, "plan_tier": "free"},
            )
            db.commit()
            return True
        return False

    if org_id and target_tier in PLANS:
        org = db.get(Organization, org_id)
        if org:
            org.plan_tier = target_tier
            if customer_id:
                org.stripe_customer_id = str(customer_id)
            if subscription_id:
                org.stripe_subscription_id = str(subscription_id)
            record_audit(
                db,
                org_id=org.id,
                actor_email=f"{provider}@billing",
                action="billing.plan_upgraded",
                resource_type="subscription",
                resource_id=str(subscription_id or ""),
                detail={"provider": provider, "plan_tier": target_tier},
            )
            db.commit()
            return True
    return False


@router.post("/stripe")
async def stripe_billing_webhook(request: Request, db: Session = Depends(get_db)):
    settings = get_settings()
    if not settings.stripe_webhook_secret:
        raise HTTPException(status_code=503, detail="Stripe webhook secret is not configured")
    raw_body = await request.body()
    sig_header = request.headers.get("stripe-signature", "")
    if not verify_stripe_webhook_signature(raw_body, sig_header, settings.stripe_webhook_secret):
        raise HTTPException(status_code=400, detail="Invalid or expired Stripe signature")

    event = json.loads(raw_body.decode("utf-8") or "{}")
    event_type = event.get("type", "")
    event_key = str(event.get("id") or hashlib.sha256(raw_body).hexdigest()[:32])
    if not claim_webhook_idempotency(db, provider="stripe", event_key=event_key, event_type=event_type):
        return {"received": True, "duplicate_ignored": True, "provider": "stripe", "type": event_type}
    obj = event.get("data", {}).get("object", {})

    if event_type == "checkout.session.completed":
        meta = obj.get("metadata", {})
        _apply_billing_update(
            db,
            provider="stripe",
            org_id=meta.get("org_id"),
            target_tier=meta.get("target_tier"),
            customer_id=obj.get("customer"),
            subscription_id=obj.get("subscription"),
        )
    elif event_type == "customer.subscription.deleted":
        _apply_billing_update(
            db,
            provider="stripe",
            org_id=None,
            target_tier=None,
            downgrade_by_sub_id=obj.get("id"),
        )

    return {"received": True, "provider": "stripe", "type": event_type}


@router.post("/razorpay")
async def razorpay_billing_webhook(request: Request, db: Session = Depends(get_db)):
    """Razorpay Subscriptions webhook (India & International)."""
    settings = get_settings()
    if not settings.razorpay_webhook_secret:
        raise HTTPException(status_code=503, detail="Razorpay webhook secret is not configured")
    raw_body = await request.body()
    sig_header = request.headers.get("x-razorpay-signature", "")
    if not verify_razorpay_webhook_signature(raw_body, sig_header, settings.razorpay_webhook_secret):
        raise HTTPException(status_code=400, detail="Invalid Razorpay signature")

    event = json.loads(raw_body.decode("utf-8") or "{}")
    event_type = event.get("event", "")
    sub_entity = event.get("payload", {}).get("subscription", {}).get("entity", {})
    notes = sub_entity.get("notes") or {}

    if event_type in ("subscription.authenticated", "subscription.activated", "subscription.charged"):
        _apply_billing_update(
            db,
            provider="razorpay",
            org_id=notes.get("org_id"),
            target_tier=notes.get("target_tier"),
            customer_id=sub_entity.get("customer_id"),
            subscription_id=sub_entity.get("id"),
        )
    elif event_type in ("subscription.cancelled", "subscription.halted", "subscription.completed"):
        _apply_billing_update(
            db,
            provider="razorpay",
            org_id=notes.get("org_id"),
            target_tier=None,
            downgrade_by_sub_id=sub_entity.get("id"),
        )

    return {"received": True, "provider": "razorpay", "type": event_type}


@router.post("/lemonsqueezy")
async def lemonsqueezy_billing_webhook(request: Request, db: Session = Depends(get_db)):
    """Lemon Squeezy Merchant-of-Record webhook."""
    settings = get_settings()
    if not settings.lemonsqueezy_webhook_secret:
        raise HTTPException(status_code=503, detail="Lemon Squeezy webhook secret is not configured")
    raw_body = await request.body()
    sig_header = request.headers.get("x-signature", "")
    if not verify_lemonsqueezy_webhook_signature(raw_body, sig_header, settings.lemonsqueezy_webhook_secret):
        raise HTTPException(status_code=400, detail="Invalid Lemon Squeezy signature")

    event = json.loads(raw_body.decode("utf-8") or "{}")
    meta = event.get("meta", {})
    event_name = meta.get("event_name", "")
    custom = meta.get("custom_data") or {}
    data_obj = event.get("data", {})
    attrs = data_obj.get("attributes", {})
    sub_id = str(data_obj.get("id") or "")

    if event_name in ("subscription_created", "subscription_updated", "order_created"):
        status_val = str(attrs.get("status", "active")).lower()
        if status_val in ("active", "on_trial", "paid"):
            _apply_billing_update(
                db,
                provider="lemonsqueezy",
                org_id=custom.get("org_id"),
                target_tier=custom.get("target_tier"),
                customer_id=str(attrs.get("customer_id") or ""),
                subscription_id=sub_id,
            )
    elif event_name in ("subscription_cancelled", "subscription_expired"):
        _apply_billing_update(
            db,
            provider="lemonsqueezy",
            org_id=custom.get("org_id"),
            target_tier=None,
            downgrade_by_sub_id=sub_id,
        )

    return {"received": True, "provider": "lemonsqueezy", "type": event_name}


@router.post("/dodo")
async def dodo_billing_webhook(request: Request, db: Session = Depends(get_db)):
    """Dodo Payments Merchant-of-Record webhook (Standard Webhooks HMAC-SHA256)."""
    settings = get_settings()
    if not settings.dodo_webhook_secret:
        raise HTTPException(status_code=503, detail="Dodo webhook secret is not configured")
    raw_body = await request.body()
    if not verify_dodo_webhook_signature(
        raw_body,
        request.headers.get("webhook-id", ""),
        request.headers.get("webhook-timestamp", ""),
        request.headers.get("webhook-signature", ""),
        settings.dodo_webhook_secret,
    ):
        raise HTTPException(status_code=400, detail="Invalid or expired Dodo Payments signature")

    event = json.loads(raw_body.decode("utf-8") or "{}")
    event_type = event.get("type", "")
    event_key = request.headers.get("webhook-id") or hashlib.sha256(raw_body).hexdigest()[:32]
    if not claim_webhook_idempotency(db, provider="dodo", event_key=event_key, event_type=event_type):
        return {"received": True, "duplicate_ignored": True, "provider": "dodo", "type": event_type}
    data = event.get("data", {})
    meta = data.get("metadata") or {}
    sub_id = str(data.get("subscription_id") or data.get("payment_id") or "")
    cust_id = str((data.get("customer") or {}).get("customer_id") or "")

    if event_type in ("subscription.active", "subscription.renewed", "payment.succeeded"):
        _apply_billing_update(
            db,
            provider="dodo",
            org_id=meta.get("org_id"),
            target_tier=meta.get("target_tier"),
            customer_id=cust_id,
            subscription_id=sub_id,
        )
    elif event_type in ("subscription.cancelled", "subscription.expired", "subscription.failed"):
        _apply_billing_update(
            db,
            provider="dodo",
            org_id=meta.get("org_id"),
            target_tier=None,
            downgrade_by_sub_id=sub_id,
        )

    return {"received": True, "provider": "dodo", "type": event_type}
