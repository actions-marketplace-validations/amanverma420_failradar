"""Central application configuration backed by environment variables."""

from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="FAILRADAR_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "FailRadar"
    env: str = "development"
    base_url: str = "http://localhost:8000"
    secret_key: str = "dev-insecure-secret-key-change-in-production-32chars"
    access_token_expire_minutes: int = 60 * 24  # 24 hours (revocable via token_version)
    cors_origins: str = ""  # Optional comma-separated extra origins
    rate_limit_enabled: bool = True
    trust_proxy_headers: bool = False  # Enable behind Render/Nginx/Cloudflare
    redis_url: str = ""  # Optional redis://host:6379/0 for distributed rate limiting
    webhook_replay_tolerance_seconds: int = 300  # 5 minutes
    default_max_auto_retries: int = 2
    auto_retry_cooldown_seconds: int = 120

    # Database
    database_url: str = "sqlite:///./failradar.db"

    # GitHub (App / PAT + OAuth Sign-In + Hosted GitHub App RS256 Auth)
    github_token: str = ""
    github_webhook_secret: str = ""
    github_client_id: str = ""
    github_client_secret: str = ""
    github_app_id: str = ""
    github_app_private_key: str = ""  # Raw PEM or base64-encoded PEM
    github_app_slug: str = "failradar"

    # Enterprise OIDC SSO (Okta, Google Workspace, Microsoft Entra ID, Auth0, Keycloak)
    oidc_provider_name: str = "SSO"
    oidc_issuer_url: str = ""
    oidc_client_id: str = ""
    oidc_client_secret: str = ""
    oidc_scopes: str = "openid email profile"

    # Prometheus /metrics optional bearer token protection
    metrics_token: str = ""

    # Optional LLM Fallback (only invoked when deterministic rules return 'unknown')
    llm_provider: str = ""  # openai | anthropic | gemini | openai_compatible
    llm_api_key: str = ""
    llm_model: str = ""
    llm_base_url: str = ""

    # GitLab
    gitlab_token: str = ""
    gitlab_webhook_token: str = ""
    gitlab_url: str = "https://gitlab.com"

    # Jenkins
    jenkins_user: str = ""
    jenkins_token: str = ""
    jenkins_webhook_token: str = ""

    # Slack
    default_slack_webhook: str = ""

    # Billing Provider: auto | stripe | razorpay | lemonsqueezy | dodo | sandbox
    billing_provider: str = "auto"

    # Stripe Billing
    stripe_secret_key: str = ""
    stripe_webhook_secret: str = ""
    stripe_price_pro: str = "price_pro_monthly"
    stripe_price_team: str = "price_team_monthly"
    stripe_price_enterprise: str = "price_enterprise_monthly"

    # Razorpay Billing (India & International Subscriptions)
    razorpay_key_id: str = ""
    razorpay_key_secret: str = ""
    razorpay_webhook_secret: str = ""
    razorpay_plan_pro: str = ""
    razorpay_plan_team: str = ""
    razorpay_plan_enterprise: str = ""

    # Lemon Squeezy (Global Merchant of Record - USD/VAT/GST handled automatically)
    lemonsqueezy_api_key: str = ""
    lemonsqueezy_store_id: str = ""
    lemonsqueezy_webhook_secret: str = ""
    lemonsqueezy_variant_pro: str = ""
    lemonsqueezy_variant_team: str = ""
    lemonsqueezy_variant_enterprise: str = ""

    # Dodo Payments (Global Merchant of Record built for Indian & global SaaS)
    dodo_api_key: str = ""
    dodo_webhook_secret: str = ""
    dodo_test_mode: bool = False
    dodo_product_pro: str = ""
    dodo_product_team: str = ""
    dodo_product_enterprise: str = ""


@lru_cache
def get_settings() -> Settings:
    return Settings()
