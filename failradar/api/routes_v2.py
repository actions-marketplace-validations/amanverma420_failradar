"""FailRadar v2.0 Enterprise API routes: JUnit XML, Flaky Intelligence, Team RBAC, GDPR, Hosted GitHub App, Prometheus."""

from __future__ import annotations

import hmac
import secrets
from datetime import timedelta

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Response
from pydantic import BaseModel, Field
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from failradar.adapters.github_app import is_hosted_github_app_configured
from failradar.api.deps import AuthContext, get_auth_context, require_admin
from failradar.api.metrics import render_prometheus_metrics
from failradar.config import get_settings
from failradar.saas.database import get_db
from failradar.saas.models import (
    GitHubInstallation,
    Membership,
    OrgInvite,
    Organization,
    User,
    utcnow,
)
from failradar.saas.security import (
    create_access_token,
    hash_api_key,
    hash_password,
    validate_password_strength,
)
from failradar.saas.service import create_flaky_test_github_issue, record_audit
from failradar.saas.v2_service import (
    compute_flaky_test_intelligence,
    export_org_data_bundle,
    ingest_junit_report,
    purge_org_expired_data,
)

router = APIRouter(tags=["v2 Enterprise"])


class JUnitIngestRequest(BaseModel):
    xml_content: str = Field(..., min_length=10, max_length=2_000_000)
    repo_name: str = Field(..., min_length=2, max_length=255)
    branch: str = "main"
    commit_sha: str = ""
    run_id: str = ""
    job_name: str = "tests"
    provider: str = "github_actions"
    pr_number: int | None = None


class CreateInviteRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=255)
    role: str = Field(default="member", pattern="^(admin|member)$")


class AcceptInviteRequest(BaseModel):
    token: str = Field(..., min_length=16, max_length=256)
    full_name: str = Field(default="", max_length=120)
    password: str = Field(default="", max_length=128)


class UpdateMemberRoleRequest(BaseModel):
    role: str = Field(..., pattern="^(owner|admin|member)$")


class DeleteOrgRequest(BaseModel):
    confirm_slug: str = Field(..., min_length=1, max_length=120)


class LinkGitHubInstallationRequest(BaseModel):
    installation_id: str = Field(..., min_length=1, max_length=64)
    account_login: str = Field(default="", max_length=160)
    account_type: str = Field(default="Organization", max_length=48)


class FlakyTestIssueRequest(BaseModel):
    test_id: str = Field(..., min_length=2, max_length=320)
    repo_name: str = Field(..., min_length=2, max_length=255)
    flakiness_rate_pct: float = Field(default=0.0, ge=0.0, le=100.0)
    total_runs: int = Field(default=0, ge=0)
    failed_runs: int = Field(default=0, ge=0)
    same_sha_flips: int = Field(default=0, ge=0)
    publish_to_github: bool = False


# ==================== 1. JUNIT XML & STATISTICAL FLAKINESS ====================

@router.post("/api/v1/reports/junit")
async def upload_junit_report(
    payload: JUnitIngestRequest,
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
):
    """Ingest a JUnit XML report (both PASS and FAIL test cases) for statistical flakiness & regression tracking."""
    try:
        return await ingest_junit_report(
            db,
            auth.org,
            xml_content=payload.xml_content,
            repo_name=payload.repo_name.strip(),
            branch=payload.branch.strip(),
            commit_sha=payload.commit_sha.strip(),
            run_id=payload.run_id.strip(),
            job_name=payload.job_name.strip(),
            provider=payload.provider.strip(),
            pr_number=payload.pr_number,
            actor=auth.actor_email,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/api/v1/tests/flaky")
def get_flaky_tests_intelligence(
    days: int = Query(default=30, ge=1, le=365),
    repo: str | None = None,
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
):
    """Return true statistical flaky test rates (same-SHA flips + transitions) and first-failing regression commits."""
    return compute_flaky_test_intelligence(db, auth.org.id, days=days, repo_name=repo)


@router.post("/api/v1/tests/flaky/create-issue")
async def create_flaky_test_issue_endpoint(
    payload: FlakyTestIssueRequest,
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
):
    """Generate (and optionally open/update on GitHub) a quarantine issue for a statistically flaky test."""
    return await create_flaky_test_github_issue(
        db,
        auth.org,
        test_id=payload.test_id,
        repo_name=payload.repo_name,
        flakiness_rate_pct=payload.flakiness_rate_pct,
        total_runs=payload.total_runs,
        failed_runs=payload.failed_runs,
        same_sha_flips=payload.same_sha_flips,
        publish_to_github=payload.publish_to_github,
    )


# ==================== 2. MULTI-USER TEAM INVITES & RBAC ====================

@router.get("/api/v1/team/members")
def list_team_members(auth: AuthContext = Depends(get_auth_context), db: Session = Depends(get_db)):
    memberships = db.scalars(
        select(Membership)
        .where(Membership.org_id == auth.org.id)
        .order_by(desc(Membership.created_at))
    ).all()

    members = []
    for m in memberships:
        user = db.get(User, m.user_id)
        if not user:
            continue
        members.append(
            {
                "membership_id": m.id,
                "user_id": user.id,
                "email": user.email,
                "full_name": user.full_name,
                "role": m.role,
                "joined_at": m.created_at.isoformat() if m.created_at else None,
            }
        )

    pending_invites = db.scalars(
        select(OrgInvite)
        .where(OrgInvite.org_id == auth.org.id, OrgInvite.accepted_at.is_(None))
        .order_by(desc(OrgInvite.created_at))
    ).all()

    return {
        "members": members,
        "pending_invites": [
            {
                "id": inv.id,
                "email": inv.email,
                "role": inv.role,
                "invited_by_email": inv.invited_by_email,
                "expires_at": inv.expires_at.isoformat() if inv.expires_at else None,
                "created_at": inv.created_at.isoformat() if inv.created_at else None,
            }
            for inv in pending_invites
        ],
    }


@router.post("/api/v1/team/invites", status_code=201)
def create_team_invite(
    payload: CreateInviteRequest,
    auth: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
):
    email = payload.email.strip().lower()
    if "@" not in email or "." not in email.split("@")[-1]:
        raise HTTPException(status_code=400, detail="Enter a valid email address")

    existing_user = db.scalar(select(User).where(User.email == email))
    if existing_user:
        already_member = db.scalar(
            select(Membership).where(Membership.user_id == existing_user.id, Membership.org_id == auth.org.id)
        )
        if already_member:
            raise HTTPException(status_code=409, detail="User is already a member of this workspace")

    raw_token = f"inv_{secrets.token_urlsafe(32)}"
    inv = OrgInvite(
        org_id=auth.org.id,
        email=email,
        role=payload.role,
        token_hash=hash_api_key(raw_token),
        invited_by_email=auth.actor_email,
        expires_at=utcnow() + timedelta(days=7),
    )
    db.add(inv)
    db.flush()
    record_audit(
        db,
        org_id=auth.org.id,
        actor_email=auth.actor_email,
        action="team.invite_created",
        resource_type="invite",
        resource_id=inv.id,
        detail={"email": email, "role": payload.role},
    )
    db.commit()
    base = get_settings().base_url.rstrip("/")
    return {
        "id": inv.id,
        "email": email,
        "role": inv.role,
        "invite_token": raw_token,
        "invite_url": f"{base}/?invite_token={raw_token}",
        "expires_at": inv.expires_at.isoformat(),
    }


@router.delete("/api/v1/team/invites/{invite_id}")
def revoke_team_invite(
    invite_id: str,
    auth: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
):
    inv = db.scalar(select(OrgInvite).where(OrgInvite.id == invite_id, OrgInvite.org_id == auth.org.id))
    if not inv:
        raise HTTPException(status_code=404, detail="Invite not found")
    db.delete(inv)
    db.commit()
    return {"revoked": True}


@router.post("/api/v1/auth/accept-invite")
def accept_team_invite(payload: AcceptInviteRequest, db: Session = Depends(get_db)):
    """Accept a workspace invitation token and return a scoped Bearer JWT."""
    token_hash = hash_api_key(payload.token.strip())
    inv = db.scalar(select(OrgInvite).where(OrgInvite.token_hash == token_hash, OrgInvite.accepted_at.is_(None)))
    if not inv:
        raise HTTPException(status_code=404, detail="Invitation is invalid or has already been used")

    now = utcnow()
    exp = inv.expires_at
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=now.tzinfo)
    if exp < now:
        raise HTTPException(status_code=410, detail="Invitation has expired")

    org = db.get(Organization, inv.org_id)
    if not org:
        raise HTTPException(status_code=404, detail="Target organization no longer exists")

    user = db.scalar(select(User).where(User.email == inv.email))
    if user is None:
        ok_pw, pw_err = validate_password_strength(payload.password)
        if not ok_pw:
            raise HTTPException(status_code=400, detail=pw_err)
        full_name = payload.full_name.strip() or inv.email.split("@")[0]
        user = User(
            email=inv.email,
            full_name=full_name[:120],
            password_hash=hash_password(payload.password),
            token_version=1,
        )
        db.add(user)
        db.flush()

    existing_mem = db.scalar(
        select(Membership).where(Membership.user_id == user.id, Membership.org_id == org.id)
    )
    if existing_mem is None:
        db.add(Membership(user_id=user.id, org_id=org.id, role=inv.role))
    inv.accepted_at = now

    record_audit(
        db,
        org_id=org.id,
        actor_email=user.email,
        action="team.invite_accepted",
        resource_type="user",
        resource_id=user.id,
        detail={"role": inv.role},
    )
    db.commit()

    access_token = create_access_token(
        user.id, org.id, user.email, inv.role, token_version=user.token_version
    )
    return {
        "access_token": access_token,
        "token_type": "bearer",
        "user": {"id": user.id, "email": user.email, "full_name": user.full_name, "role": inv.role},
        "organization": {"id": org.id, "name": org.name, "slug": org.slug, "plan_tier": org.plan_tier},
    }


@router.patch("/api/v1/team/members/{membership_id}")
def update_team_member_role(
    membership_id: str,
    payload: UpdateMemberRoleRequest,
    auth: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
):
    mem = db.scalar(
        select(Membership).where(Membership.id == membership_id, Membership.org_id == auth.org.id)
    )
    if not mem:
        raise HTTPException(status_code=404, detail="Member not found")
    if mem.role == "owner" and payload.role != "owner":
        owners = db.scalars(
            select(Membership).where(Membership.org_id == auth.org.id, Membership.role == "owner")
        ).all()
        if len(owners) <= 1:
            raise HTTPException(status_code=400, detail="Cannot demote the last workspace owner")
    mem.role = payload.role
    record_audit(
        db,
        org_id=auth.org.id,
        actor_email=auth.actor_email,
        action="team.member_role_updated",
        resource_type="membership",
        resource_id=mem.id,
        detail={"role": payload.role},
    )
    db.commit()
    return {"membership_id": mem.id, "role": mem.role}


@router.delete("/api/v1/team/members/{membership_id}")
def remove_team_member(
    membership_id: str,
    auth: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
):
    mem = db.scalar(
        select(Membership).where(Membership.id == membership_id, Membership.org_id == auth.org.id)
    )
    if not mem:
        raise HTTPException(status_code=404, detail="Member not found")
    if mem.role == "owner":
        owners = db.scalars(
            select(Membership).where(Membership.org_id == auth.org.id, Membership.role == "owner")
        ).all()
        if len(owners) <= 1:
            raise HTTPException(status_code=400, detail="Cannot remove the last workspace owner")
    db.delete(mem)
    record_audit(
        db,
        org_id=auth.org.id,
        actor_email=auth.actor_email,
        action="team.member_removed",
        resource_type="membership",
        resource_id=membership_id,
    )
    db.commit()
    return {"removed": True}


# ==================== 3. RETENTION PURGE & GDPR SELF-SERVE ====================

@router.post("/api/v1/org/purge-retention")
def trigger_retention_purge(
    auth: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Enforce subscription data retention policy immediately by purging expired records."""
    return purge_org_expired_data(db, auth.org, actor_email=auth.actor_email)


@router.get("/api/v1/org/export")
def export_workspace_data(
    auth: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Export complete workspace data as JSON for GDPR portability & auditing."""
    record_audit(
        db,
        org_id=auth.org.id,
        actor_email=auth.actor_email,
        action="org.data_exported",
        resource_type="organization",
        resource_id=auth.org.id,
    )
    db.commit()
    return export_org_data_bundle(db, auth.org)


@router.delete("/api/v1/org")
def delete_organization_permanently(
    payload: DeleteOrgRequest,
    auth: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Permanently delete the organization and cascade-delete all tenant data (owner only)."""
    if auth.role != "owner":
        raise HTTPException(status_code=403, detail="Only a workspace owner can delete the organization")
    if payload.confirm_slug.strip() != auth.org.slug:
        raise HTTPException(
            status_code=400,
            detail=f"Confirmation slug mismatch. Pass confirm_slug='{auth.org.slug}' to permanently delete.",
        )
    org_id = auth.org.id
    org_slug = auth.org.slug
    db.delete(auth.org)
    db.commit()
    return {"deleted": True, "organization_id": org_id, "slug": org_slug}


# ==================== 4. HOSTED GITHUB APP INSTALLATIONS ====================

@router.get("/api/v1/integrations/github-app/installations")
def list_github_installations(
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
):
    s = get_settings()
    rows = db.scalars(
        select(GitHubInstallation)
        .where(GitHubInstallation.org_id == auth.org.id)
        .order_by(desc(GitHubInstallation.created_at))
    ).all()
    return {
        "hosted_app_configured": is_hosted_github_app_configured(),
        "install_url": f"https://github.com/apps/{s.github_app_slug}/installations/new?state={auth.org.slug}",
        "installations": [
            {
                "id": r.id,
                "installation_id": r.installation_id,
                "account_login": r.account_login,
                "account_type": r.account_type,
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
            for r in rows
        ],
    }


@router.post("/api/v1/integrations/github-app/link", status_code=201)
def link_github_installation(
    payload: LinkGitHubInstallationRequest,
    auth: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
):
    inst_id = payload.installation_id.strip()
    existing = db.scalar(select(GitHubInstallation).where(GitHubInstallation.installation_id == inst_id))
    if existing:
        if existing.org_id != auth.org.id:
            raise HTTPException(status_code=409, detail="This GitHub installation is already linked to another workspace")
        return {"id": existing.id, "installation_id": existing.installation_id, "already_linked": True}

    row = GitHubInstallation(
        org_id=auth.org.id,
        installation_id=inst_id,
        account_login=payload.account_login.strip(),
        account_type=payload.account_type.strip(),
    )
    db.add(row)
    db.flush()
    record_audit(
        db,
        org_id=auth.org.id,
        actor_email=auth.actor_email,
        action="github_app.installation_linked",
        resource_type="github_installation",
        resource_id=row.id,
        detail={"installation_id": inst_id, "account_login": row.account_login},
    )
    db.commit()
    return {"id": row.id, "installation_id": row.installation_id}


# ==================== 5. PROMETHEUS OBSERVABILITY /metrics ====================

@router.get("/metrics", include_in_schema=False)
def prometheus_metrics(
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
):
    expected = get_settings().metrics_token.strip()
    if expected:
        provided = ""
        if authorization and authorization.lower().startswith("bearer "):
            provided = authorization.split(" ", 1)[1].strip()
        if not hmac.compare_digest(provided, expected):
            raise HTTPException(status_code=401, detail="Invalid metrics bearer token")
    text = render_prometheus_metrics(db)
    return Response(content=text, media_type="text/plain; version=0.0.4; charset=utf-8")
