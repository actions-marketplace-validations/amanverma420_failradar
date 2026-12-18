"""FastAPI authentication, organization scoping, JWT revocation, and least-privilege RBAC."""

from __future__ import annotations

from dataclasses import dataclass, field

from fastapi import Depends, Header, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from failradar.saas.database import get_db
from failradar.saas.models import ApiKey, Membership, Organization, User, utcnow
from failradar.saas.security import decode_access_token, hash_api_key


@dataclass
class AuthContext:
    org: Organization
    user: User | None
    role: str
    auth_method: str  # jwt | api_key
    scopes: set[str] = field(default_factory=set)

    @property
    def actor_email(self) -> str:
        return self.user.email if self.user else f"api-key@{self.org.slug}"


def get_auth_context(
    authorization: str | None = Header(default=None),
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    db: Session = Depends(get_db),
) -> AuthContext:
    # 1. Check API Key first (CLI, GitHub Action, CI scripts) — least-privilege scopes
    if x_api_key:
        key_hash = hash_api_key(x_api_key.strip())
        api_key = db.scalar(
            select(ApiKey).where(ApiKey.key_hash == key_hash, ApiKey.revoked_at.is_(None))
        )
        if not api_key:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or revoked API key")
        org = db.get(Organization, api_key.org_id)
        if not org:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Organization not found")
        api_key.last_used_at = utcnow()
        db.commit()
        scopes = {s.strip().lower() for s in (api_key.scopes or "").split(",") if s.strip()}
        role = "admin" if "admin" in scopes else "service"
        return AuthContext(org=org, user=None, role=role, auth_method="api_key", scopes=scopes)

    # 2. Check JWT Bearer token (Web Dashboard) with server-side token_version verification
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization.split(" ", 1)[1].strip()
        payload = decode_access_token(token)
        if not payload:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired access token")
        user = db.get(User, payload.get("sub"))
        org = db.get(Organization, payload.get("org_id"))
        if not user or not org:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Account or organization not found")
        token_tv = payload.get("tv")
        if token_tv is not None and int(token_tv) != int(user.token_version):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session has been revoked. Please sign in again.",
            )
        membership = db.scalar(
            select(Membership).where(Membership.user_id == user.id, Membership.org_id == org.id)
        )
        if not membership:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Workspace membership revoked")
        return AuthContext(
            org=org,
            user=user,
            role=membership.role,
            auth_method="jwt",
            scopes={"read", "analyze", "ingest", "admin"} if membership.role in ("owner", "admin") else {"read", "analyze", "ingest"},
        )

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required. Provide Bearer token or X-API-Key header.",
    )


def require_admin(auth: AuthContext = Depends(get_auth_context)) -> AuthContext:
    if auth.role not in ("owner", "admin"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin privileges required")
    return auth
