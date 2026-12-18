"""Enterprise OIDC SSO client (Okta, Google Workspace, Microsoft Entra ID, Auth0, Keycloak)."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlencode

import httpx

from failradar.config import get_settings


def is_oidc_configured() -> bool:
    s = get_settings()
    return bool(s.oidc_issuer_url.strip() and s.oidc_client_id.strip() and s.oidc_client_secret.strip())


async def discover_oidc_endpoints() -> dict[str, Any]:
    s = get_settings()
    issuer = s.oidc_issuer_url.strip().rstrip("/")
    if not issuer:
        raise ValueError("OIDC issuer URL is not configured")
    discovery_url = f"{issuer}/.well-known/openid-configuration"
    async with httpx.AsyncClient(timeout=10.0) as client:
        resp = await client.get(discovery_url)
        resp.raise_for_status()
        return resp.json()


def build_oidc_authorize_url(authorization_endpoint: str, *, state: str) -> str:
    s = get_settings()
    redirect_uri = f"{s.base_url.rstrip('/')}/api/v1/auth/oidc/callback"
    params = urlencode(
        {
            "response_type": "code",
            "client_id": s.oidc_client_id.strip(),
            "redirect_uri": redirect_uri,
            "scope": s.oidc_scopes.strip() or "openid email profile",
            "state": state,
        }
    )
    return f"{authorization_endpoint}?{params}"


async def exchange_oidc_code_for_userinfo(code: str) -> dict[str, Any]:
    s = get_settings()
    doc = await discover_oidc_endpoints()
    token_endpoint = doc["token_endpoint"]
    userinfo_endpoint = doc["userinfo_endpoint"]
    redirect_uri = f"{s.base_url.rstrip('/')}/api/v1/auth/oidc/callback"

    async with httpx.AsyncClient(timeout=15.0) as client:
        tok_resp = await client.post(
            token_endpoint,
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": redirect_uri,
                "client_id": s.oidc_client_id.strip(),
                "client_secret": s.oidc_client_secret.strip(),
            },
            headers={"Accept": "application/json"},
        )
        tok_resp.raise_for_status()
        access_token = tok_resp.json().get("access_token")
        if not access_token:
            raise ValueError("OIDC token exchange did not return an access_token")

        ui_resp = await client.get(
            userinfo_endpoint,
            headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json"},
        )
        ui_resp.raise_for_status()
        return ui_resp.json()
