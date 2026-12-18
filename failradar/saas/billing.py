"""SaaS subscription plans, usage metering, quota enforcement, and multi-gateway billing.

Supports:
- Stripe (global cards)
- Razorpay (India + international subscriptions)
- Lemon Squeezy (Global Merchant of Record - handles USD + GST/VAT)
- Dodo Payments (Global Merchant of Record built for Indian & global SaaS)
- Local Sandbox Mode (zero-config testing when no gateway keys are set)
"""

from __future__ import annotations

import base64
import hashlib
import hmac
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

import httpx
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from failradar.config import get_settings
from failradar.saas.models import BuildFailure, Organization, Repository


@dataclass(frozen=True)
class PlanSpec:
    tier: str
    name: str
    monthly_price_usd: int
    monthly_analyses_limit: int  # -1 = unlimited
    max_repositories: int  # -1 = unlimited
    retention_days: int
    pr_bot_enabled: bool
    slack_alerts_enabled: bool
    auto_retry_enabled: bool
    audit_logs_enabled: bool
    custom_rules_enabled: bool
    highlights: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "tier": self.tier,
            "name": self.name,
            "monthly_price_usd": self.monthly_price_usd,
            "monthly_analyses_limit": self.monthly_analyses_limit,
            "max_repositories": self.max_repositories,
            "retention_days": self.retention_days,
            "pr_bot_enabled": self.pr_bot_enabled,
            "slack_alerts_enabled": self.slack_alerts_enabled,
            "auto_retry_enabled": self.auto_retry_enabled,
            "audit_logs_enabled": self.audit_logs_enabled,
            "custom_rules_enabled": self.custom_rules_enabled,
            "highlights": list(self.highlights),
        }


PLANS: dict[str, PlanSpec] = {
    "free": PlanSpec(
        tier="free",
        name="Community Free",
        monthly_price_usd=0,
        monthly_analyses_limit=100,
        max_repositories=2,
        retention_days=7,
        pr_bot_enabled=True,
        slack_alerts_enabled=False,
        auto_retry_enabled=False,
        audit_logs_enabled=False,
        custom_rules_enabled=False,
        highlights=(
            "100 CI failure analyses / month",
            "Up to 2 connected repositories",
            "Open-source CLI & GitHub Action",
            "7-day failure history",
        ),
    ),
    "pro": PlanSpec(
        tier="pro",
        name="Pro",
        monthly_price_usd=49,
        monthly_analyses_limit=2500,
        max_repositories=15,
        retention_days=90,
        pr_bot_enabled=True,
        slack_alerts_enabled=True,
        auto_retry_enabled=False,
        audit_logs_enabled=False,
        custom_rules_enabled=False,
        highlights=(
            "2,500 CI failure analyses / month",
            "Up to 15 repositories (GitHub, GitLab, Jenkins)",
            "PR Auto-Triage Bot & Slack Alerts",
            "90-day flaky test & cluster intelligence",
        ),
    ),
    "team": PlanSpec(
        tier="team",
        name="Team",
        monthly_price_usd=199,
        monthly_analyses_limit=15000,
        max_repositories=100,
        retention_days=365,
        pr_bot_enabled=True,
        slack_alerts_enabled=True,
        auto_retry_enabled=True,
        audit_logs_enabled=True,
        custom_rules_enabled=True,
        highlights=(
            "15,000 CI failure analyses / month",
            "Up to 100 repositories + cross-repo clusters",
            "Automatic Safe-Retry for infra & flaky failures",
            "Weekly CI summary reports, Custom Rules & Audit Logs",
        ),
    ),
    "enterprise": PlanSpec(
        tier="enterprise",
        name="Enterprise",
        monthly_price_usd=999,
        monthly_analyses_limit=-1,
        max_repositories=-1,
        retention_days=1095,
        pr_bot_enabled=True,
        slack_alerts_enabled=True,
        auto_retry_enabled=True,
        audit_logs_enabled=True,
        custom_rules_enabled=True,
        highlights=(
            "Unlimited analyses & repositories",
            "Self-hosted Docker/Kubernetes VPC deployment",
            "Custom internal failure classifier rules",
            "SAML SSO, 3-year audit retention & 99.9% SLA",
        ),
    ),
}


def get_plan(tier: str) -> PlanSpec:
    return PLANS.get(tier, PLANS["free"])


def get_active_billing_provider() -> str:
    """Resolve which payment gateway is active based on env vars."""
    s = get_settings()
    explicit = (s.billing_provider or "auto").strip().lower()
    if explicit != "auto":
        return explicit

    if s.dodo_api_key:
        return "dodo"
    if s.lemonsqueezy_api_key and s.lemonsqueezy_store_id:
        return "lemonsqueezy"
    if s.razorpay_key_id and s.razorpay_key_secret:
        return "razorpay"
    if s.stripe_secret_key:
        return "stripe"
    return "sandbox"


def get_org_usage(db: Session, org: Organization) -> dict[str, Any]:
    plan = get_plan(org.plan_tier)
    now = datetime.now(timezone.utc)
    month_start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)

    monthly_count = (
        db.scalar(
            select(func.count(BuildFailure.id)).where(
                BuildFailure.org_id == org.id,
                BuildFailure.created_at >= month_start,
            )
        )
        or 0
    )
    repo_count = db.scalar(select(func.count(Repository.id)).where(Repository.org_id == org.id)) or 0

    limit = plan.monthly_analyses_limit
    pct = 0.0 if limit <= 0 else min(100.0, round((monthly_count / limit) * 100.0, 1))
    provider = get_active_billing_provider()

    return {
        "plan": plan.to_dict(),
        "monthly_analyses_used": monthly_count,
        "monthly_analyses_limit": limit,
        "usage_percent": pct,
        "repositories_used": repo_count,
        "repositories_limit": plan.max_repositories,
        "quota_exceeded": (limit > 0 and monthly_count >= limit),
        "billing_provider": provider,
        "stripe_connected": provider != "sandbox",
    }


def check_analysis_quota(db: Session, org: Organization) -> tuple[bool, str]:
    usage = get_org_usage(db, org)
    if usage["quota_exceeded"]:
        plan = get_plan(org.plan_tier)
        return (
            False,
            f"Monthly quota exceeded ({usage['monthly_analyses_used']}/{plan.monthly_analyses_limit} on {plan.name}). "
            "Upgrade your plan in Billing to continue automatic ingestion.",
        )
    return True, ""


def check_repo_quota(db: Session, org: Organization) -> tuple[bool, str]:
    usage = get_org_usage(db, org)
    plan = get_plan(org.plan_tier)
    if plan.max_repositories > 0 and usage["repositories_used"] >= plan.max_repositories:
        return (
            False,
            f"Repository limit reached ({usage['repositories_used']}/{plan.max_repositories} on {plan.name}). Upgrade your plan.",
        )
    return True, ""


async def create_checkout_session(org: Organization, target_tier: str, user_email: str) -> dict[str, Any]:
    """Create a live checkout link via Dodo Payments, Lemon Squeezy, Razorpay, or Stripe; else Sandbox."""
    if target_tier not in PLANS:
        raise ValueError(f"Unknown plan tier: {target_tier}")

    if target_tier == "free":
        return {
            "mode": "sandbox_instant",
            "provider": get_active_billing_provider(),
            "checkout_url": None,
            "session_id": f"downgrade_free_{org.id}",
            "target_tier": "free",
        }

    provider = get_active_billing_provider()
    settings = get_settings()
    base_url = settings.base_url.rstrip("/")

    # 1. Dodo Payments (Merchant of Record — great for India + global USD)
    if provider == "dodo" and settings.dodo_api_key:
        product_map = {
            "pro": settings.dodo_product_pro,
            "team": settings.dodo_product_team,
            "enterprise": settings.dodo_product_enterprise,
        }
        product_id = product_map.get(target_tier, "")
        if not product_id:
            raise RuntimeError(f"Missing FAILRADAR_DODO_PRODUCT_{target_tier.upper()} env var.")
        is_test = settings.dodo_test_mode or settings.dodo_api_key.startswith("dodo_test_")
        dodo_base = "https://test.dodopayments.com" if is_test else "https://live.dodopayments.com"
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(
                f"{dodo_base}/checkouts",
                headers={
                    "Authorization": f"Bearer {settings.dodo_api_key}",
                    "Content-Type": "application/json",
                },
                json={
                    "product_cart": [{"product_id": product_id, "quantity": 1}],
                    "customer": {"email": user_email, "name": org.name},
                    "return_url": f"{base_url}/?billing=success&tier={target_tier}",
                    "metadata": {"org_id": org.id, "target_tier": target_tier},
                },
            )
            if resp.status_code in (200, 201):
                data = resp.json()
                return {
                    "mode": "dodo_live",
                    "provider": "dodo",
                    "checkout_url": data.get("checkout_url") or data.get("payment_link"),
                    "session_id": data.get("session_id") or data.get("id"),
                    "target_tier": target_tier,
                }
            raise RuntimeError(f"Dodo Payments API error ({resp.status_code}): {resp.text[:240]}")

    # 2. Lemon Squeezy (Global Merchant of Record)
    if provider == "lemonsqueezy" and settings.lemonsqueezy_api_key and settings.lemonsqueezy_store_id:
        variant_map = {
            "pro": settings.lemonsqueezy_variant_pro,
            "team": settings.lemonsqueezy_variant_team,
            "enterprise": settings.lemonsqueezy_variant_enterprise,
        }
        variant_id = variant_map.get(target_tier, "")
        if not variant_id:
            raise RuntimeError(f"Missing FAILRADAR_LEMONSQUEEZY_VARIANT_{target_tier.upper()} env var.")
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(
                "https://api.lemonsqueezy.com/v1/checkouts",
                headers={
                    "Authorization": f"Bearer {settings.lemonsqueezy_api_key}",
                    "Accept": "application/vnd.api+json",
                    "Content-Type": "application/vnd.api+json",
                },
                json={
                    "data": {
                        "type": "checkouts",
                        "attributes": {
                            "checkout_data": {
                                "email": user_email,
                                "name": org.name,
                                "custom": {"org_id": org.id, "target_tier": target_tier},
                            },
                            "product_options": {
                                "redirect_url": f"{base_url}/?billing=success&tier={target_tier}",
                            },
                        },
                        "relationships": {
                            "store": {"data": {"type": "stores", "id": str(settings.lemonsqueezy_store_id)}},
                            "variant": {"data": {"type": "variants", "id": str(variant_id)}},
                        },
                    }
                },
            )
            if resp.status_code in (200, 201):
                data = resp.json().get("data", {})
                return {
                    "mode": "lemonsqueezy_live",
                    "provider": "lemonsqueezy",
                    "checkout_url": data.get("attributes", {}).get("url"),
                    "session_id": data.get("id"),
                    "target_tier": target_tier,
                }
            raise RuntimeError(f"Lemon Squeezy API error ({resp.status_code}): {resp.text[:240]}")

    # 3. Razorpay Subscriptions (India + International Cards / UPI)
    if provider == "razorpay" and settings.razorpay_key_id and settings.razorpay_key_secret:
        plan_map = {
            "pro": settings.razorpay_plan_pro,
            "team": settings.razorpay_plan_team,
            "enterprise": settings.razorpay_plan_enterprise,
        }
        plan_id = plan_map.get(target_tier, "")
        if not plan_id:
            raise RuntimeError(f"Missing FAILRADAR_RAZORPAY_PLAN_{target_tier.upper()} env var.")
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(
                "https://api.razorpay.com/v1/subscriptions",
                auth=(settings.razorpay_key_id, settings.razorpay_key_secret),
                json={
                    "plan_id": plan_id,
                    "total_count": 120,
                    "customer_notify": 1,
                    "notes": {
                        "org_id": org.id,
                        "target_tier": target_tier,
                        "org_name": org.name,
                        "email": user_email,
                    },
                },
            )
            if resp.status_code in (200, 201):
                data = resp.json()
                return {
                    "mode": "razorpay_live",
                    "provider": "razorpay",
                    "checkout_url": data.get("short_url"),
                    "session_id": data.get("id"),
                    "target_tier": target_tier,
                }
            raise RuntimeError(f"Razorpay API error ({resp.status_code}): {resp.text[:240]}")

    # 4. Stripe Checkout
    if provider == "stripe" and settings.stripe_secret_key:
        price_map = {
            "pro": settings.stripe_price_pro,
            "team": settings.stripe_price_team,
            "enterprise": settings.stripe_price_enterprise,
        }
        form_data = {
            "mode": "subscription",
            "customer_email": user_email,
            "line_items[0][price]": price_map[target_tier],
            "line_items[0][quantity]": "1",
            "success_url": f"{base_url}/?billing=success&tier={target_tier}",
            "cancel_url": f"{base_url}/?billing=canceled",
            "metadata[org_id]": org.id,
            "metadata[target_tier]": target_tier,
        }
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(
                "https://api.stripe.com/v1/checkout/sessions",
                auth=(settings.stripe_secret_key, ""),
                data=form_data,
            )
            if resp.status_code in (200, 201):
                data = resp.json()
                return {
                    "mode": "stripe_live",
                    "provider": "stripe",
                    "checkout_url": data.get("url"),
                    "session_id": data.get("id"),
                    "target_tier": target_tier,
                }
            raise RuntimeError(f"Stripe API error ({resp.status_code}): {resp.text[:240]}")

    # 5. Local / Sandbox fallback (zero friction for testing & demos)
    return {
        "mode": "sandbox_instant",
        "provider": "sandbox",
        "checkout_url": None,
        "session_id": f"cs_sandbox_{org.id}_{target_tier}",
        "target_tier": target_tier,
    }


# ==================== WEBHOOK SIGNATURE VERIFIERS (FAIL-CLOSED + REPLAY GUARD) ====================

def _is_fresh_timestamp(ts_str: str) -> bool:
    tolerance = get_settings().webhook_replay_tolerance_seconds
    if tolerance <= 0:
        return True
    try:
        ts_val = int(ts_str)
    except (TypeError, ValueError):
        return False
    now_ts = int(datetime.now(timezone.utc).timestamp())
    return abs(now_ts - ts_val) <= tolerance


def verify_stripe_webhook_signature(payload: bytes, sig_header: str, secret: str) -> bool:
    """Verify Stripe's `Stripe-Signature: t=...,v1=...` HMAC-SHA256 header with replay protection."""
    if not secret or not sig_header:
        return False
    parts = {}
    for item in sig_header.split(","):
        if "=" in item:
            k, v = item.strip().split("=", 1)
            parts[k] = v
    timestamp = parts.get("t")
    signature = parts.get("v1")
    if not timestamp or not signature or not _is_fresh_timestamp(timestamp):
        return False
    signed_payload = f"{timestamp}.".encode("utf-8") + payload
    expected = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)


def verify_razorpay_webhook_signature(payload: bytes, sig_header: str, secret: str) -> bool:
    """Verify Razorpay's `X-Razorpay-Signature` HMAC-SHA256 hex digest."""
    if not secret or not sig_header:
        return False
    expected = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, sig_header.strip())


def verify_lemonsqueezy_webhook_signature(payload: bytes, sig_header: str, secret: str) -> bool:
    """Verify Lemon Squeezy's `X-Signature` HMAC-SHA256 hex digest."""
    if not secret or not sig_header:
        return False
    expected = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, sig_header.strip())


def verify_dodo_webhook_signature(
    payload: bytes,
    webhook_id: str,
    webhook_timestamp: str,
    sig_header: str,
    secret: str,
) -> bool:
    """Verify Dodo Payments Standard Webhooks signature (`webhook-id`, `webhook-timestamp`, `webhook-signature`)."""
    if not secret or not webhook_id or not webhook_timestamp or not sig_header:
        return False
    if not _is_fresh_timestamp(webhook_timestamp):
        return False
    # Standard Webhooks secrets are often prefixed with `whsec_` and base64-encoded
    raw_secret = secret[len("whsec_") :] if secret.startswith("whsec_") else secret
    try:
        key_bytes = base64.b64decode(raw_secret)
    except Exception:
        key_bytes = raw_secret.encode("utf-8")

    signed_content = f"{webhook_id}.{webhook_timestamp}.".encode("utf-8") + payload
    expected_b64 = base64.b64encode(hmac.new(key_bytes, signed_content, hashlib.sha256).digest()).decode("utf-8")

    for token in sig_header.split():
        if token.startswith("v1,"):
            candidate = token.split(",", 1)[1].strip()
            if hmac.compare_digest(expected_b64, candidate):
                return True
    return False
