"""Management endpoints: API Keys, Repositories, Alert Rules, Billing, Org Settings, Audit Logs."""

from __future__ import annotations

import json
import secrets

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel, Field
from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session

from failradar.adapters.github_app import is_hosted_github_app_configured
from failradar.api.deps import AuthContext, get_auth_context, require_admin
from failradar.config import get_settings
from failradar.saas.billing import (
    PLANS,
    check_repo_quota,
    create_checkout_session,
    get_org_usage,
    get_plan,
)
from failradar.saas.database import get_db
from failradar.saas.models import (
    AlertRule,
    ApiKey,
    AuditLog,
    BuildFailure,
    CustomRule,
    GitHubInstallation,
    Repository,
    utcnow,
)
from failradar.saas.security import (
    generate_api_key,
    validate_outbound_webhook_url,
    validate_safe_regex,
)
from failradar.saas.service import record_audit
from failradar.saas.v2_service import export_audit_logs_csv

router = APIRouter(prefix="/api/v1", tags=["Management & Billing"])


class CreateApiKeyRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    scopes: str = "analyze,ingest,read"


class CreateRepoRequest(BaseModel):
    provider: str = Field(
        default="github_actions",
        pattern="^(github_actions|gitlab_ci|jenkins|circleci|azure_devops|bitbucket|buildkite|aws_codebuild|generic)$",
    )
    full_name: str = Field(..., min_length=2, max_length=255)
    default_branch: str = "main"
    auto_comment_pr: bool = True
    auto_retry_safe_failures: bool = False
    max_auto_retries: int = Field(default=2, ge=0, le=5)


class UpdateRepoRequest(BaseModel):
    auto_comment_pr: bool | None = None
    auto_retry_safe_failures: bool | None = None
    max_auto_retries: int | None = Field(default=None, ge=0, le=5)


class CreateAlertRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    channel_type: str = Field(default="slack", pattern="^(slack|webhook)$")
    webhook_url: str = Field(..., min_length=8, max_length=500)
    categories: list[str] = Field(default_factory=lambda: ["infrastructure", "flaky_test", "security"])
    min_confidence: float = Field(default=0.75, ge=0.0, le=1.0)


class CheckoutRequest(BaseModel):
    target_tier: str = Field(..., pattern="^(free|pro|team|enterprise)$")


class OrgSettingsRequest(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=120)
    engineer_hourly_rate: float | None = Field(default=None, ge=10.0, le=500.0)
    retention_days_override: int | None = Field(default=None, ge=1, le=3650)


class CreateCustomRuleRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    pattern: str = Field(..., min_length=2, max_length=500)
    category: str = Field(
        default="infrastructure",
        pattern="^(infrastructure|flaky_test|dependency|configuration|code_defect|security)$",
    )
    subcategory: str = Field(default="custom_rule", max_length=80)
    root_cause: str = Field(..., min_length=3, max_length=255)
    retry_safe: bool = False
    retry_reason: str = Field(default="Defined by organization custom rule.", max_length=255)
    owner_team: str = Field(default="Platform / SRE", max_length=80)
    suggested_action: str = Field(default="Follow internal runbook for this failure.", max_length=500)


# --- API Keys ---
@router.get("/api-keys")
def list_api_keys(auth: AuthContext = Depends(get_auth_context), db: Session = Depends(get_db)):
    keys = db.scalars(
        select(ApiKey)
        .where(ApiKey.org_id == auth.org.id)
        .order_by(desc(ApiKey.created_at))
    ).all()
    return {
        "api_keys": [
            {
                "id": k.id,
                "name": k.name,
                "key_prefix": k.key_prefix,
                "scopes": k.scopes,
                "revoked": k.revoked_at is not None,
                "last_used_at": k.last_used_at.isoformat() if k.last_used_at else None,
                "created_at": k.created_at.isoformat() if k.created_at else None,
            }
            for k in keys
        ]
    }


@router.post("/api-keys", status_code=201)
def create_api_key(
    payload: CreateApiKeyRequest,
    auth: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
):
    raw_key, prefix, key_hash = generate_api_key()
    key = ApiKey(
        org_id=auth.org.id,
        name=payload.name.strip(),
        key_prefix=prefix,
        key_hash=key_hash,
        scopes=payload.scopes,
    )
    db.add(key)
    db.flush()
    record_audit(
        db,
        org_id=auth.org.id,
        actor_email=auth.actor_email,
        action="api_key.created",
        resource_type="api_key",
        resource_id=key.id,
        detail={"name": key.name, "prefix": prefix},
    )
    db.commit()
    return {
        "id": key.id,
        "name": key.name,
        "key_prefix": prefix,
        "plaintext_key": raw_key,
        "warning": "Store this key securely; it will not be shown again.",
    }


@router.delete("/api-keys/{key_id}")
def revoke_api_key(
    key_id: str,
    auth: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
):
    key = db.scalar(select(ApiKey).where(ApiKey.id == key_id, ApiKey.org_id == auth.org.id))
    if not key:
        raise HTTPException(status_code=404, detail="API key not found")
    key.revoked_at = utcnow()
    record_audit(
        db,
        org_id=auth.org.id,
        actor_email=auth.actor_email,
        action="api_key.revoked",
        resource_type="api_key",
        resource_id=key.id,
        detail={"name": key.name},
    )
    db.commit()
    return {"revoked": True, "id": key.id}


# --- Repositories ---
@router.get("/repositories")
def list_repositories(auth: AuthContext = Depends(get_auth_context), db: Session = Depends(get_db)):
    repos = db.scalars(
        select(Repository)
        .where(Repository.org_id == auth.org.id)
        .order_by(desc(Repository.created_at))
    ).all()
    return {
        "repositories": [
            {
                "id": r.id,
                "provider": r.provider,
                "full_name": r.full_name,
                "default_branch": r.default_branch,
                "auto_comment_pr": r.auto_comment_pr,
                "auto_retry_safe_failures": r.auto_retry_safe_failures,
                "max_auto_retries": r.max_auto_retries,
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
            for r in repos
        ]
    }


@router.post("/repositories", status_code=201)
def create_repository(
    payload: CreateRepoRequest,
    auth: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
):
    ok, err = check_repo_quota(db, auth.org)
    if not ok:
        raise HTTPException(status_code=402, detail=err)

    plan = get_plan(auth.org.plan_tier)
    if payload.auto_retry_safe_failures and not plan.auto_retry_enabled:
        raise HTTPException(
            status_code=402,
            detail="Automatic Safe-Retry requires the Team or Enterprise plan.",
        )

    existing = db.scalar(
        select(Repository).where(
            Repository.org_id == auth.org.id,
            Repository.provider == payload.provider,
            Repository.full_name == payload.full_name.strip(),
        )
    )
    if existing:
        raise HTTPException(status_code=409, detail="Repository already connected")

    repo = Repository(
        org_id=auth.org.id,
        provider=payload.provider,
        full_name=payload.full_name.strip(),
        default_branch=payload.default_branch.strip(),
        auto_comment_pr=payload.auto_comment_pr,
        auto_retry_safe_failures=payload.auto_retry_safe_failures,
        max_auto_retries=payload.max_auto_retries,
    )
    db.add(repo)
    db.flush()
    record_audit(
        db,
        org_id=auth.org.id,
        actor_email=auth.actor_email,
        action="repository.connected",
        resource_type="repository",
        resource_id=repo.id,
        detail={"full_name": repo.full_name, "provider": repo.provider},
    )
    db.commit()
    return {"id": repo.id, "full_name": repo.full_name, "provider": repo.provider}


@router.patch("/repositories/{repo_id}")
def update_repository(
    repo_id: str,
    payload: UpdateRepoRequest,
    auth: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
):
    repo = db.scalar(select(Repository).where(Repository.id == repo_id, Repository.org_id == auth.org.id))
    if not repo:
        raise HTTPException(status_code=404, detail="Repository not found")
    plan = get_plan(auth.org.plan_tier)
    if payload.auto_retry_safe_failures and not plan.auto_retry_enabled:
        raise HTTPException(status_code=402, detail="Automatic Safe-Retry requires Team or Enterprise plan.")
    if payload.auto_comment_pr is not None:
        repo.auto_comment_pr = payload.auto_comment_pr
    if payload.auto_retry_safe_failures is not None:
        repo.auto_retry_safe_failures = payload.auto_retry_safe_failures
    if payload.max_auto_retries is not None:
        repo.max_auto_retries = payload.max_auto_retries
    db.commit()
    return {
        "id": repo.id,
        "auto_comment_pr": repo.auto_comment_pr,
        "auto_retry_safe_failures": repo.auto_retry_safe_failures,
        "max_auto_retries": repo.max_auto_retries,
    }


@router.delete("/repositories/{repo_id}")
def delete_repository(
    repo_id: str,
    auth: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
):
    repo = db.scalar(select(Repository).where(Repository.id == repo_id, Repository.org_id == auth.org.id))
    if not repo:
        raise HTTPException(status_code=404, detail="Repository not found")
    db.delete(repo)
    db.commit()
    return {"deleted": True}


# --- Alert Rules (Slack / Webhook) ---
@router.get("/alerts")
def list_alerts(auth: AuthContext = Depends(get_auth_context), db: Session = Depends(get_db)):
    rules = db.scalars(
        select(AlertRule).where(AlertRule.org_id == auth.org.id).order_by(desc(AlertRule.created_at))
    ).all()
    return {
        "alerts": [
            {
                "id": r.id,
                "name": r.name,
                "channel_type": r.channel_type,
                "webhook_url": r.webhook_url,
                "categories": json.loads(r.categories_json or "[]"),
                "min_confidence": r.min_confidence,
                "enabled": r.enabled,
            }
            for r in rules
        ]
    }


@router.post("/alerts", status_code=201)
def create_alert(
    payload: CreateAlertRequest,
    auth: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
):
    plan = get_plan(auth.org.plan_tier)
    if not plan.slack_alerts_enabled:
        raise HTTPException(status_code=402, detail="Slack & Webhook alerts require Pro plan or higher.")

    ok_url, url_err = validate_outbound_webhook_url(payload.webhook_url)
    if not ok_url:
        raise HTTPException(status_code=400, detail=url_err)

    rule = AlertRule(
        org_id=auth.org.id,
        name=payload.name.strip(),
        channel_type=payload.channel_type,
        webhook_url=payload.webhook_url.strip(),
        categories_json=json.dumps(payload.categories),
        min_confidence=payload.min_confidence,
        enabled=True,
    )
    db.add(rule)
    db.flush()
    record_audit(
        db,
        org_id=auth.org.id,
        actor_email=auth.actor_email,
        action="alert_rule.created",
        resource_type="alert_rule",
        resource_id=rule.id,
        detail={"name": rule.name, "channel": rule.channel_type},
    )
    db.commit()
    return {"id": rule.id, "name": rule.name, "channel_type": rule.channel_type}


@router.delete("/alerts/{alert_id}")
def delete_alert(
    alert_id: str,
    auth: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
):
    rule = db.scalar(select(AlertRule).where(AlertRule.id == alert_id, AlertRule.org_id == auth.org.id))
    if not rule:
        raise HTTPException(status_code=404, detail="Alert rule not found")
    db.delete(rule)
    db.commit()
    return {"deleted": True}


# --- Billing & Org Settings ---
@router.get("/billing/usage")
def billing_usage(auth: AuthContext = Depends(get_auth_context), db: Session = Depends(get_db)):
    usage = get_org_usage(db, auth.org)
    usage["plans"] = [p.to_dict() for p in PLANS.values()]
    return usage


@router.post("/billing/checkout")
async def billing_checkout(
    payload: CheckoutRequest,
    auth: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
):
    result = await create_checkout_session(auth.org, payload.target_tier, auth.actor_email)
    settings = get_settings()
    # CRITICAL PRODUCTION GUARD: never allow sandbox instant self-upgrades to paid tiers in production
    if (
        result["mode"] == "sandbox_instant"
        and payload.target_tier != "free"
        and settings.env.lower() == "production"
    ):
        raise HTTPException(
            status_code=503,
            detail="Live payment gateway is required to upgrade to paid plans in production.",
        )

    # In non-production sandbox mode (or downgrading to free), update plan immediately
    if result["mode"] == "sandbox_instant":
        old_tier = auth.org.plan_tier
        auth.org.plan_tier = payload.target_tier
        record_audit(
            db,
            org_id=auth.org.id,
            actor_email=auth.actor_email,
            action="billing.plan_changed",
            resource_type="organization",
            resource_id=auth.org.id,
            detail={"from": old_tier, "to": payload.target_tier, "mode": "sandbox_instant"},
        )
        db.commit()
    return {
        **result,
        "active_plan_tier": auth.org.plan_tier,
        "usage": get_org_usage(db, auth.org),
    }


@router.patch("/org/settings")
def update_org_settings(
    payload: OrgSettingsRequest,
    auth: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
):
    if payload.name:
        auth.org.name = payload.name.strip()
    if payload.engineer_hourly_rate is not None:
        auth.org.engineer_hourly_rate = payload.engineer_hourly_rate
    if payload.retention_days_override is not None:
        plan = get_plan(auth.org.plan_tier)
        if payload.retention_days_override > plan.retention_days:
            raise HTTPException(
                status_code=400,
                detail=f"Retention override ({payload.retention_days_override}d) exceeds your {plan.name} plan maximum ({plan.retention_days}d).",
            )
        auth.org.retention_days_override = payload.retention_days_override
    record_audit(
        db,
        org_id=auth.org.id,
        actor_email=auth.actor_email,
        action="org.settings_updated",
        resource_type="organization",
        resource_id=auth.org.id,
        detail={
            "name": auth.org.name,
            "engineer_hourly_rate": auth.org.engineer_hourly_rate,
            "retention_days_override": auth.org.retention_days_override,
        },
    )
    db.commit()
    return {
        "id": auth.org.id,
        "name": auth.org.name,
        "engineer_hourly_rate": auth.org.engineer_hourly_rate,
        "retention_days_override": auth.org.retention_days_override,
    }


@router.post("/org/rotate-webhook-secret")
def rotate_webhook_secret(
    auth: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Rotate the organization's inbound CI webhook signing secret."""
    auth.org.webhook_secret = f"whsec_{secrets.token_hex(24)}"
    record_audit(
        db,
        org_id=auth.org.id,
        actor_email=auth.actor_email,
        action="org.webhook_secret_rotated",
        resource_type="organization",
        resource_id=auth.org.id,
        detail={"rotated": True},
    )
    db.commit()
    return {"webhook_secret": auth.org.webhook_secret}


# --- Custom Organization Classifier Rules (Team / Enterprise) ---
@router.get("/custom-rules")
def list_custom_rules(auth: AuthContext = Depends(get_auth_context), db: Session = Depends(get_db)):
    rows = db.scalars(
        select(CustomRule)
        .where(CustomRule.org_id == auth.org.id)
        .order_by(desc(CustomRule.created_at))
    ).all()
    plan = get_plan(auth.org.plan_tier)
    return {
        "enabled_for_plan": plan.custom_rules_enabled,
        "custom_rules": [
            {
                "id": r.id,
                "name": r.name,
                "pattern": r.pattern,
                "category": r.category,
                "subcategory": r.subcategory,
                "root_cause": r.root_cause,
                "retry_safe": r.retry_safe,
                "retry_reason": r.retry_reason,
                "owner_team": r.owner_team,
                "suggested_action": r.suggested_action,
                "enabled": r.enabled,
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
            for r in rows
        ],
    }


@router.post("/custom-rules", status_code=201)
def create_custom_rule(
    payload: CreateCustomRuleRequest,
    auth: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
):
    plan = get_plan(auth.org.plan_tier)
    if not plan.custom_rules_enabled:
        raise HTTPException(
            status_code=402,
            detail="Custom organization classifier rules require the Team or Enterprise plan.",
        )
    ok_rx, rx_err = validate_safe_regex(payload.pattern)
    if not ok_rx:
        raise HTTPException(status_code=400, detail=rx_err)

    rule = CustomRule(
        org_id=auth.org.id,
        name=payload.name.strip(),
        pattern=payload.pattern.strip(),
        category=payload.category,
        subcategory=payload.subcategory.strip(),
        root_cause=payload.root_cause.strip(),
        retry_safe=payload.retry_safe,
        retry_reason=payload.retry_reason.strip(),
        owner_team=payload.owner_team.strip(),
        suggested_action=payload.suggested_action.strip(),
        enabled=True,
    )
    db.add(rule)
    db.flush()
    record_audit(
        db,
        org_id=auth.org.id,
        actor_email=auth.actor_email,
        action="custom_rule.created",
        resource_type="custom_rule",
        resource_id=rule.id,
        detail={"name": rule.name, "category": rule.category},
    )
    db.commit()
    return {"id": rule.id, "name": rule.name, "category": rule.category}


@router.delete("/custom-rules/{rule_id}")
def delete_custom_rule(
    rule_id: str,
    auth: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
):
    rule = db.scalar(select(CustomRule).where(CustomRule.id == rule_id, CustomRule.org_id == auth.org.id))
    if not rule:
        raise HTTPException(status_code=404, detail="Custom rule not found")
    db.delete(rule)
    record_audit(
        db,
        org_id=auth.org.id,
        actor_email=auth.actor_email,
        action="custom_rule.deleted",
        resource_type="custom_rule",
        resource_id=rule_id,
        detail={"name": rule.name},
    )
    db.commit()
    return {"deleted": True}


# --- One-Click GitHub App Manifest Generator ---
@router.get("/integrations/github-app/manifest")
def get_github_app_manifest(auth: AuthContext = Depends(get_auth_context)):
    """Return an official GitHub App Manifest JSON pre-wired to this org's webhook URL."""
    settings = get_settings()
    base = settings.base_url.rstrip("/")
    manifest = {
        "name": f"FailRadar-{auth.org.slug}"[:34],
        "url": base,
        "hook_attributes": {
            "url": f"{base}/api/v1/webhooks/github/{auth.org.slug}",
            "active": True,
        },
        "redirect_url": f"{base}/?github_app=created",
        "public": False,
        "default_permissions": {
            "actions": "write",
            "checks": "write",
            "issues": "write",
            "pull_requests": "write",
            "metadata": "read",
        },
        "default_events": ["workflow_job", "workflow_run"],
    }
    return {
        "github_create_url": "https://github.com/settings/apps/new",
        "manifest": manifest,
        "webhook_secret": auth.org.webhook_secret,
    }


# --- Guided Onboarding Status ---
@router.get("/onboarding/status")
def get_onboarding_status(
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
):
    """Return 4-step workspace onboarding completion state for the dashboard quickstart checklist."""
    settings = get_settings()
    repo_count = db.scalar(select(func.count(Repository.id)).where(Repository.org_id == auth.org.id)) or 0
    gh_inst_count = (
        db.scalar(select(func.count(GitHubInstallation.id)).where(GitHubInstallation.org_id == auth.org.id)) or 0
    )
    key_count = (
        db.scalar(
            select(func.count(ApiKey.id)).where(ApiKey.org_id == auth.org.id, ApiKey.revoked_at.is_(None))
        )
        or 0
    )
    alert_count = (
        db.scalar(
            select(func.count(AlertRule.id)).where(AlertRule.org_id == auth.org.id, AlertRule.enabled.is_(True))
        )
        or 0
    )
    failure_count = db.scalar(select(func.count(BuildFailure.id)).where(BuildFailure.org_id == auth.org.id)) or 0

    steps = [
        {
            "id": "connect_repo",
            "title": "Connect a repository or GitHub App",
            "done": (repo_count + gh_inst_count) > 0,
        },
        {
            "id": "create_api_key",
            "title": "Generate an API key for CI / CLI",
            "done": key_count > 0,
        },
        {
            "id": "first_failure",
            "title": "Analyze your first CI build failure",
            "done": failure_count > 0,
        },
        {
            "id": "connect_alerts",
            "title": "Connect Slack / Webhook alerts & weekly digest",
            "done": alert_count > 0,
        },
    ]
    completed = sum(1 for s in steps if s["done"])
    return {
        "completed_steps": completed,
        "total_steps": len(steps),
        "percent_complete": int(round((completed / len(steps)) * 100)),
        "steps": steps,
        "github_app_configured": is_hosted_github_app_configured(),
        "github_app_install_url": f"https://github.com/apps/{settings.github_app_slug}/installations/new?state={auth.org.slug}",
        "counts": {
            "repositories": int(repo_count),
            "github_installations": int(gh_inst_count),
            "api_keys": int(key_count),
            "alerts": int(alert_count),
            "failures": int(failure_count),
        },
    }


# --- Audit Logs ---
@router.get("/audit-logs/export.csv")
def export_audit_logs_csv_endpoint(
    limit: int = Query(default=500, ge=1, le=2000),
    auth: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
):
    logs = db.scalars(
        select(AuditLog)
        .where(AuditLog.org_id == auth.org.id)
        .order_by(desc(AuditLog.created_at))
        .limit(limit)
    ).all()
    csv_text = export_audit_logs_csv(logs)
    return Response(
        content=csv_text,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="failradar-audit-{auth.org.slug}.csv"'},
    )


@router.get("/audit-logs")
def list_audit_logs(
    limit: int = Query(default=50, ge=1, le=200),
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
):
    logs = db.scalars(
        select(AuditLog)
        .where(AuditLog.org_id == auth.org.id)
        .order_by(desc(AuditLog.created_at))
        .limit(limit)
    ).all()
    return {
        "audit_logs": [
            {
                "id": a.id,
                "actor_email": a.actor_email,
                "action": a.action,
                "resource_type": a.resource_type,
                "resource_id": a.resource_id,
                "detail": json.loads(a.detail_json or "{}"),
                "created_at": a.created_at.isoformat() if a.created_at else None,
            }
            for a in logs
        ]
    }
