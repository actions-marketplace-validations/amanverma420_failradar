"""Authentication, organization registration, and public pricing endpoints."""

from __future__ import annotations

import re
import secrets
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode

import httpx
import jwt
from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from failradar.api.deps import AuthContext, get_auth_context
from failradar.config import get_settings
from failradar.saas.billing import PLANS, get_active_billing_provider, get_org_usage
from failradar.saas.database import get_db
from failradar.saas.models import ApiKey, Membership, Organization, User
from failradar.saas.oidc import (
    build_oidc_authorize_url,
    discover_oidc_endpoints,
    exchange_oidc_code_for_userinfo,
    is_oidc_configured,
)
from failradar.saas.security import (
    consume_oauth_exchange_code,
    create_access_token,
    dummy_password_check,
    generate_api_key,
    hash_password,
    issue_oauth_exchange_code,
    validate_password_strength,
    verify_password,
)
from failradar.saas.service import record_audit

router = APIRouter(prefix="/api/v1", tags=["Auth & Plans"])


class RegisterRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=255)
    password: str = Field(..., min_length=8, max_length=128)
    full_name: str = Field(..., min_length=2, max_length=120)
    org_name: str = Field(..., min_length=2, max_length=120)


class LoginRequest(BaseModel):
    email: str = Field(..., max_length=255)
    password: str = Field(..., max_length=128)


class OAuthExchangeRequest(BaseModel):
    code: str = Field(..., min_length=16, max_length=128)


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(..., max_length=128)
    new_password: str = Field(..., min_length=8, max_length=128)


def _slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return slug[:60] or "workspace"


@router.get("/plans")
def list_plans():
    return {"plans": [p.to_dict() for p in PLANS.values()]}


@router.get("/auth/providers")
def list_auth_providers():
    """Expose enabled integrations/auth capabilities to the frontend UI."""
    settings = get_settings()
    billing_provider = get_active_billing_provider()
    return {
        "github_oauth_enabled": bool(settings.github_client_id and settings.github_client_secret),
        "oidc_sso_enabled": is_oidc_configured(),
        "oidc_provider_name": settings.oidc_provider_name or "SSO",
        "llm_fallback_enabled": bool(settings.llm_provider and settings.llm_api_key),
        "llm_provider": settings.llm_provider or None,
        "billing_provider": billing_provider,
        "stripe_live": billing_provider != "sandbox",
    }


@router.get("/auth/oidc")
async def oidc_sso_start():
    """Start Enterprise OIDC SSO flow (Okta, Entra ID, Google Workspace, Auth0)."""
    if not is_oidc_configured():
        raise HTTPException(
            status_code=501,
            detail="OIDC SSO is not configured. Set FAILRADAR_OIDC_ISSUER_URL, FAILRADAR_OIDC_CLIENT_ID, and FAILRADAR_OIDC_CLIENT_SECRET.",
        )
    settings = get_settings()
    try:
        doc = await discover_oidc_endpoints()
        auth_endpoint = doc["authorization_endpoint"]
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"OIDC discovery failed: {exc}") from exc

    now = datetime.now(timezone.utc)
    state_token = jwt.encode(
        {
            "purpose": "oidc_sso",
            "nonce": secrets.token_hex(8),
            "exp": int((now + timedelta(minutes=10)).timestamp()),
        },
        settings.secret_key,
        algorithm="HS256",
    )
    return RedirectResponse(url=build_oidc_authorize_url(auth_endpoint, state=state_token), status_code=302)


@router.get("/auth/oidc/callback")
async def oidc_sso_callback(
    code: str = Query(...),
    state: str = Query(...),
    db: Session = Depends(get_db),
):
    """Complete OIDC SSO flow and issue a one-time exchange code."""
    if not is_oidc_configured():
        raise HTTPException(status_code=501, detail="OIDC SSO is not configured")
    settings = get_settings()
    try:
        st = jwt.decode(state, settings.secret_key, algorithms=["HS256"])
        if st.get("purpose") != "oidc_sso":
            raise HTTPException(status_code=400, detail="Invalid OIDC state")
    except jwt.PyJWTError as exc:
        raise HTTPException(status_code=400, detail="Invalid or expired OIDC state") from exc

    try:
        userinfo = await exchange_oidc_code_for_userinfo(code)
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"OIDC token/userinfo exchange failed: {exc}") from exc

    email = str(userinfo.get("email") or "").strip().lower()
    if not email:
        raise HTTPException(status_code=400, detail="OIDC provider did not return an email claim")
    full_name = str(userinfo.get("name") or email.split("@")[0])[:120]

    user = db.scalar(select(User).where(User.email == email))
    if not user:
        domain = email.split("@")[-1].split(".")[0] or "enterprise"
        org_name = f"{domain.title()} Workspace"
        base_slug = _slugify(org_name)
        slug = base_slug
        c = 1
        while db.scalar(select(Organization).where(Organization.slug == slug)):
            c += 1
            slug = f"{base_slug}-{c}"
        org = Organization(name=org_name, slug=slug, plan_tier="free")
        db.add(org)
        db.flush()
        user = User(email=email, full_name=full_name, password_hash=hash_password(secrets.token_urlsafe(24)))
        db.add(user)
        db.flush()
        db.add(Membership(user_id=user.id, org_id=org.id, role="owner"))
        record_audit(
            db,
            org_id=org.id,
            actor_email=email,
            action="user.oidc_registered",
            resource_type="user",
            resource_id=user.id,
            detail={"provider": settings.oidc_provider_name},
        )
        db.commit()
        role = "owner"
    else:
        membership = db.scalar(select(Membership).where(Membership.user_id == user.id))
        org = db.get(Organization, membership.org_id) if membership else None
        if not org:
            raise HTTPException(status_code=403, detail="Account has no workspace attached")
        role = membership.role

    access_token = create_access_token(user.id, org.id, user.email, role, token_version=user.token_version)
    exchange_code = issue_oauth_exchange_code({"access_token": access_token, "token_type": "bearer"})
    return RedirectResponse(url=f"/?oauth_code={exchange_code}", status_code=302)


@router.get("/auth/github")
def github_oauth_start():
    """Redirect user to GitHub OAuth 2.0 consent screen."""
    settings = get_settings()
    if not settings.github_client_id or not settings.github_client_secret:
        raise HTTPException(
            status_code=501,
            detail="GitHub OAuth is not configured yet. Set FAILRADAR_GITHUB_CLIENT_ID and FAILRADAR_GITHUB_CLIENT_SECRET in .env.",
        )
    now = datetime.now(timezone.utc)
    state_token = jwt.encode(
        {
            "purpose": "github_oauth",
            "nonce": secrets.token_hex(8),
            "exp": int((now + timedelta(minutes=10)).timestamp()),
        },
        settings.secret_key,
        algorithm="HS256",
    )
    params = urlencode(
        {
            "client_id": settings.github_client_id,
            "redirect_uri": f"{settings.base_url.rstrip('/')}/api/v1/auth/github/callback",
            "scope": "read:user user:email",
            "state": state_token,
        }
    )
    return RedirectResponse(url=f"https://github.com/login/oauth/authorize?{params}", status_code=302)


@router.get("/auth/github/callback")
async def github_oauth_callback(
    code: str = Query(...),
    state: str = Query(...),
    db: Session = Depends(get_db),
):
    """Complete GitHub OAuth 2.0 sign-in, auto-provision workspace if new, and redirect with JWT."""
    settings = get_settings()
    if not settings.github_client_id or not settings.github_client_secret:
        raise HTTPException(status_code=501, detail="GitHub OAuth is not configured.")

    try:
        decoded = jwt.decode(state, settings.secret_key, algorithms=["HS256"])
        if decoded.get("purpose") != "github_oauth":
            raise ValueError("Invalid OAuth state")
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Invalid or expired OAuth state parameter") from exc

    async with httpx.AsyncClient(timeout=15.0) as client:
        tok_resp = await client.post(
            "https://github.com/login/oauth/access_token",
            headers={"Accept": "application/json"},
            data={
                "client_id": settings.github_client_id,
                "client_secret": settings.github_client_secret,
                "code": code,
            },
        )
        tok_resp.raise_for_status()
        gh_access_token = tok_resp.json().get("access_token")
        if not gh_access_token:
            raise HTTPException(status_code=400, detail="GitHub did not return an access token")

        gh_headers = {
            "Authorization": f"Bearer {gh_access_token}",
            "Accept": "application/vnd.github+json",
            "User-Agent": "FailRadar-OAuth/1.0",
        }
        profile_resp = await client.get("https://api.github.com/user", headers=gh_headers)
        profile_resp.raise_for_status()
        profile = profile_resp.json()

        email = (profile.get("email") or "").strip().lower()
        if not email:
            emails_resp = await client.get("https://api.github.com/user/emails", headers=gh_headers)
            if emails_resp.status_code == 200:
                emails = emails_resp.json()
                primary = next((e["email"] for e in emails if e.get("primary") and e.get("verified")), None)
                email = (primary or (emails[0]["email"] if emails else "")).strip().lower()
        if not email:
            login_name = profile.get("login", "ghuser")
            email = f"{login_name}@users.noreply.github.com"

    full_name = (profile.get("name") or profile.get("login") or "GitHub User").strip()
    user = db.scalar(select(User).where(User.email == email))
    if user is None:
        org_name = f"{profile.get('company') or profile.get('login') or full_name} Workspace".strip().lstrip("@")
        base_slug = _slugify(org_name)
        slug = base_slug
        counter = 1
        while db.scalar(select(Organization).where(Organization.slug == slug)):
            counter += 1
            slug = f"{base_slug}-{counter}"

        org = Organization(name=org_name[:120], slug=slug, plan_tier="free")
        db.add(org)
        db.flush()

        user = User(
            email=email,
            full_name=full_name[:120],
            password_hash=hash_password(secrets.token_urlsafe(24)),
        )
        db.add(user)
        db.flush()

        db.add(Membership(user_id=user.id, org_id=org.id, role="owner"))
        _, prefix, key_hash = generate_api_key()
        db.add(
            ApiKey(
                org_id=org.id,
                name="Default GitHub OAuth Key",
                key_prefix=prefix,
                key_hash=key_hash,
                scopes="analyze,ingest,read",
            )
        )
        record_audit(
            db,
            org_id=org.id,
            actor_email=email,
            action="user.github_oauth_registered",
            resource_type="user",
            resource_id=user.id,
            detail={"github_login": profile.get("login")},
        )
        db.commit()
        role = "owner"
    else:
        membership = db.scalar(select(Membership).where(Membership.user_id == user.id))
        org = db.get(Organization, membership.org_id) if membership else None
        if not org:
            raise HTTPException(status_code=403, detail="Account has no workspace attached")
        role = membership.role

    access_token = create_access_token(
        user.id, org.id, user.email, role, token_version=user.token_version
    )
    # Issue a 60-second one-time opaque exchange code so JWTs never appear in URLs or server logs
    exchange_code = issue_oauth_exchange_code({"access_token": access_token, "token_type": "bearer"})
    return RedirectResponse(url=f"/?oauth_code={exchange_code}", status_code=302)


@router.post("/auth/oauth/exchange")
def exchange_oauth_code(payload: OAuthExchangeRequest):
    """Exchange a one-time OAuth callback code for a Bearer JWT."""
    token_data = consume_oauth_exchange_code(payload.code.strip())
    if not token_data:
        raise HTTPException(status_code=401, detail="Invalid or expired OAuth exchange code")
    return token_data


@router.post("/auth/register", status_code=status.HTTP_201_CREATED)
def register(payload: RegisterRequest, db: Session = Depends(get_db)):
    email = payload.email.strip().lower()
    if "@" not in email or "." not in email.split("@")[-1]:
        raise HTTPException(status_code=400, detail="Please enter a valid work email address")

    ok_pw, pw_err = validate_password_strength(payload.password)
    if not ok_pw:
        raise HTTPException(status_code=400, detail=pw_err)

    existing = db.scalar(select(User).where(User.email == email))
    if existing:
        raise HTTPException(status_code=409, detail="An account with this email already exists")

    base_slug = _slugify(payload.org_name)
    slug = base_slug
    counter = 1
    while db.scalar(select(Organization).where(Organization.slug == slug)):
        counter += 1
        slug = f"{base_slug}-{counter}"

    org = Organization(name=payload.org_name.strip(), slug=slug, plan_tier="free")
    db.add(org)
    db.flush()

    user = User(
        email=email,
        full_name=payload.full_name.strip(),
        password_hash=hash_password(payload.password),
        token_version=1,
    )
    db.add(user)
    db.flush()

    membership = Membership(user_id=user.id, org_id=org.id, role="owner")
    db.add(membership)

    raw_key, key_prefix, key_hash = generate_api_key()
    db.add(
        ApiKey(
            org_id=org.id,
            name="Default CI Key",
            key_prefix=key_prefix,
            key_hash=key_hash,
            scopes="analyze,ingest,read",
        )
    )
    record_audit(
        db,
        org_id=org.id,
        actor_email=email,
        action="user.registered",
        resource_type="organization",
        resource_id=org.id,
        detail={"org_name": org.name, "slug": org.slug},
    )
    db.commit()

    token = create_access_token(user.id, org.id, user.email, "owner", token_version=user.token_version)
    return {
        "access_token": token,
        "token_type": "bearer",
        "initial_api_key": raw_key,
        "user": {"id": user.id, "email": user.email, "full_name": user.full_name, "role": "owner"},
        "organization": {
            "id": org.id,
            "name": org.name,
            "slug": org.slug,
            "plan_tier": org.plan_tier,
            "webhook_secret": org.webhook_secret,
        },
    }


@router.post("/auth/login")
def login(payload: LoginRequest, db: Session = Depends(get_db)):
    email = payload.email.strip().lower()
    user = db.scalar(select(User).where(User.email == email))
    if not user:
        dummy_password_check(payload.password)
        raise HTTPException(status_code=401, detail="Invalid email or password")
    if not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid email or password")

    membership = db.scalar(select(Membership).where(Membership.user_id == user.id))
    if not membership:
        raise HTTPException(status_code=403, detail="User is not attached to any organization")
    org = db.get(Organization, membership.org_id)
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found")

    token = create_access_token(
        user.id, org.id, user.email, membership.role, token_version=user.token_version
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {"id": user.id, "email": user.email, "full_name": user.full_name, "role": membership.role},
        "organization": {
            "id": org.id,
            "name": org.name,
            "slug": org.slug,
            "plan_tier": org.plan_tier,
        },
    }


@router.post("/auth/logout")
def logout_all_sessions(auth: AuthContext = Depends(get_auth_context), db: Session = Depends(get_db)):
    """Revoke all active JWTs for the current user by bumping token_version."""
    if auth.user:
        auth.user.token_version = int(auth.user.token_version or 1) + 1
        record_audit(
            db,
            org_id=auth.org.id,
            actor_email=auth.actor_email,
            action="user.logged_out",
            resource_type="user",
            resource_id=auth.user.id,
            detail={"revoked_sessions": True},
        )
        db.commit()
    return {"logged_out": True}


@router.post("/auth/change-password")
def change_password(
    payload: ChangePasswordRequest,
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
):
    """Change password, enforce strength policy, and immediately revoke prior sessions."""
    if not auth.user:
        raise HTTPException(status_code=403, detail="Password change requires user session authentication")
    if not verify_password(payload.current_password, auth.user.password_hash):
        raise HTTPException(status_code=401, detail="Current password is incorrect")
    ok_pw, pw_err = validate_password_strength(payload.new_password)
    if not ok_pw:
        raise HTTPException(status_code=400, detail=pw_err)

    auth.user.password_hash = hash_password(payload.new_password)
    auth.user.token_version = int(auth.user.token_version or 1) + 1
    record_audit(
        db,
        org_id=auth.org.id,
        actor_email=auth.actor_email,
        action="user.password_changed",
        resource_type="user",
        resource_id=auth.user.id,
        detail={"prior_tokens_revoked": True},
    )
    db.commit()
    fresh_token = create_access_token(
        auth.user.id, auth.org.id, auth.user.email, auth.role, token_version=auth.user.token_version
    )
    return {"password_updated": True, "access_token": fresh_token, "token_type": "bearer"}


@router.get("/auth/me")
def get_me(auth: AuthContext = Depends(get_auth_context), db: Session = Depends(get_db)):
    usage = get_org_usage(db, auth.org)
    is_admin = auth.role in ("owner", "admin")
    org_payload = {
        "id": auth.org.id,
        "name": auth.org.name,
        "slug": auth.org.slug,
        "plan_tier": auth.org.plan_tier,
    }
    if is_admin:
        org_payload["webhook_secret"] = auth.org.webhook_secret
    return {
        "user": (
            {
                "id": auth.user.id,
                "email": auth.user.email,
                "full_name": auth.user.full_name,
                "role": auth.role,
            }
            if auth.user
            else None
        ),
        "auth_method": auth.auth_method,
        "organization": org_payload,
        "usage": usage,
    }
