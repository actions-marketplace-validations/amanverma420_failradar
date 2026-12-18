"""Multi-tenant SQLAlchemy ORM models for FailRadar SaaS."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from failradar.saas.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def new_id(prefix: str = "") -> str:
    uid = uuid.uuid4().hex[:12]
    return f"{prefix}_{uid}" if prefix else uid


class Organization(Base):
    __tablename__ = "organizations"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=lambda: new_id("org"))
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    slug: Mapped[str] = mapped_column(String(120), unique=True, index=True, nullable=False)
    plan_tier: Mapped[str] = mapped_column(String(32), default="free", nullable=False)
    stripe_customer_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    stripe_subscription_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    webhook_secret: Mapped[str] = mapped_column(String(128), default=lambda: f"whsec_{uuid.uuid4().hex}")
    engineer_hourly_rate: Mapped[float] = mapped_column(Float, default=95.0)
    retention_days_override: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    memberships: Mapped[list["Membership"]] = relationship(back_populates="organization", cascade="all, delete-orphan")
    api_keys: Mapped[list["ApiKey"]] = relationship(back_populates="organization", cascade="all, delete-orphan")
    repositories: Mapped[list["Repository"]] = relationship(back_populates="organization", cascade="all, delete-orphan")


class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=lambda: new_id("usr"))
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    full_name: Mapped[str] = mapped_column(String(120), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    token_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    memberships: Mapped[list["Membership"]] = relationship(back_populates="user", cascade="all, delete-orphan")


class Membership(Base):
    __tablename__ = "memberships"
    __table_args__ = (UniqueConstraint("user_id", "org_id", name="uq_user_org"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=lambda: new_id("mem"))
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    org_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    role: Mapped[str] = mapped_column(String(32), default="owner", nullable=False)  # owner | admin | member
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    user: Mapped["User"] = relationship(back_populates="memberships")
    organization: Mapped["Organization"] = relationship(back_populates="memberships")


class ApiKey(Base):
    __tablename__ = "api_keys"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=lambda: new_id("key"))
    org_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    key_prefix: Mapped[str] = mapped_column(String(24), nullable=False)
    key_hash: Mapped[str] = mapped_column(String(128), unique=True, index=True, nullable=False)
    scopes: Mapped[str] = mapped_column(String(255), default="analyze,ingest,read")
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    organization: Mapped["Organization"] = relationship(back_populates="api_keys")


class Repository(Base):
    __tablename__ = "repositories"
    __table_args__ = (UniqueConstraint("org_id", "provider", "full_name", name="uq_org_repo"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=lambda: new_id("repo"))
    org_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    provider: Mapped[str] = mapped_column(String(32), default="github_actions")
    full_name: Mapped[str] = mapped_column(String(255), nullable=False)
    default_branch: Mapped[str] = mapped_column(String(120), default="main")
    auto_comment_pr: Mapped[bool] = mapped_column(Boolean, default=True)
    auto_retry_safe_failures: Mapped[bool] = mapped_column(Boolean, default=False)
    max_auto_retries: Mapped[int] = mapped_column(Integer, default=2)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    organization: Mapped["Organization"] = relationship(back_populates="repositories")


class FailureCluster(Base):
    __tablename__ = "failure_clusters"
    __table_args__ = (UniqueConstraint("org_id", "fingerprint", name="uq_org_fingerprint"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=lambda: new_id("clu"))
    org_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    fingerprint: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    signature: Mapped[str] = mapped_column(String(255), nullable=False)
    category: Mapped[str] = mapped_column(String(48), index=True, nullable=False)
    subcategory: Mapped[str] = mapped_column(String(80), nullable=False)
    root_cause: Mapped[str] = mapped_column(String(255), nullable=False)
    owner_team: Mapped[str] = mapped_column(String(80), default="Application Dev")
    occurrence_count: Mapped[int] = mapped_column(Integer, default=1)
    affected_repos_json: Mapped[str] = mapped_column(Text, default="[]")
    is_flaky: Mapped[bool] = mapped_column(Boolean, default=False)
    flakiness_score: Mapped[float] = mapped_column(Float, default=0.0)
    status: Mapped[str] = mapped_column(String(32), default="open")  # open | muted | resolved
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class BuildFailure(Base):
    __tablename__ = "build_failures"
    __table_args__ = (
        Index("ix_bf_org_created", "org_id", "created_at"),
        Index("ix_bf_org_fingerprint", "org_id", "fingerprint"),
        Index("ix_bf_org_repo_job", "org_id", "repo_name", "job_name"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=lambda: new_id("fail"))
    org_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    repo_id: Mapped[str | None] = mapped_column(ForeignKey("repositories.id", ondelete="SET NULL"), nullable=True)
    cluster_id: Mapped[str | None] = mapped_column(ForeignKey("failure_clusters.id", ondelete="SET NULL"), nullable=True)

    provider: Mapped[str] = mapped_column(String(32), default="github_actions", index=True)
    repo_name: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    run_id: Mapped[str] = mapped_column(String(128), default="", index=True)
    job_id: Mapped[str] = mapped_column(String(128), default="")
    job_name: Mapped[str] = mapped_column(String(160), default="build")
    branch: Mapped[str] = mapped_column(String(120), default="main")
    commit_sha: Mapped[str] = mapped_column(String(64), default="")
    pr_number: Mapped[int | None] = mapped_column(Integer, nullable=True)
    actor: Mapped[str] = mapped_column(String(120), default="")
    run_url: Mapped[str] = mapped_column(String(500), default="")

    fingerprint: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    signature: Mapped[str] = mapped_column(String(255), nullable=False)
    category: Mapped[str] = mapped_column(String(48), index=True, nullable=False)
    subcategory: Mapped[str] = mapped_column(String(80), nullable=False)
    root_cause: Mapped[str] = mapped_column(String(255), nullable=False)
    summary: Mapped[str] = mapped_column(Text, default="")
    confidence: Mapped[float] = mapped_column(Float, default=0.8)
    retry_safe: Mapped[bool] = mapped_column(Boolean, default=False)
    retry_reason: Mapped[str] = mapped_column(Text, default="")
    owner_team: Mapped[str] = mapped_column(String(80), default="Application Dev")
    rule_id: Mapped[str] = mapped_column(String(80), default="")
    exit_code: Mapped[int | None] = mapped_column(Integer, nullable=True)

    failing_tests_json: Mapped[str] = mapped_column(Text, default="[]")
    evidence_json: Mapped[str] = mapped_column(Text, default="[]")
    suggested_actions_json: Mapped[str] = mapped_column(Text, default="[]")
    is_flaky: Mapped[bool] = mapped_column(Boolean, default=False)
    flakiness_score: Mapped[float] = mapped_column(Float, default=0.0)
    estimated_minutes_saved: Mapped[float] = mapped_column(Float, default=20.0)
    raw_log_excerpt: Mapped[str] = mapped_column(Text, default="")

    pr_commented: Mapped[bool] = mapped_column(Boolean, default=False)
    auto_retried: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


class AlertRule(Base):
    __tablename__ = "alert_rules"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=lambda: new_id("alrt"))
    org_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    channel_type: Mapped[str] = mapped_column(String(32), default="slack")  # slack | webhook
    webhook_url: Mapped[str] = mapped_column(String(500), nullable=False)
    categories_json: Mapped[str] = mapped_column(Text, default='["infrastructure","flaky_test","security"]')
    min_confidence: Mapped[float] = mapped_column(Float, default=0.75)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class CustomRule(Base):
    __tablename__ = "custom_rules"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=lambda: new_id("rule"))
    org_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    pattern: Mapped[str] = mapped_column(String(500), nullable=False)
    category: Mapped[str] = mapped_column(String(48), default="infrastructure", nullable=False)
    subcategory: Mapped[str] = mapped_column(String(80), default="custom_rule", nullable=False)
    root_cause: Mapped[str] = mapped_column(String(255), nullable=False)
    retry_safe: Mapped[bool] = mapped_column(Boolean, default=False)
    retry_reason: Mapped[str] = mapped_column(String(255), default="Defined by organization custom rule.")
    owner_team: Mapped[str] = mapped_column(String(80), default="Platform / SRE")
    suggested_action: Mapped[str] = mapped_column(Text, default="Follow internal runbook for this failure.")
    priority: Mapped[int] = mapped_column(Integer, default=105)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class TestExecution(Base):
    """Stores both PASS and FAIL individual test executions (from JUnit XML or CI pings) for true flaky-rate math."""

    __tablename__ = "test_executions"
    __table_args__ = (
        Index("ix_tex_org_test_created", "org_id", "test_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=lambda: new_id("tex"))
    org_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    repo_name: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    branch: Mapped[str] = mapped_column(String(120), default="main")
    commit_sha: Mapped[str] = mapped_column(String(64), default="", index=True)
    run_id: Mapped[str] = mapped_column(String(128), default="", index=True)
    test_id: Mapped[str] = mapped_column(String(320), index=True, nullable=False)
    status: Mapped[str] = mapped_column(String(24), index=True, nullable=False)  # passed | failed | error | skipped
    duration_seconds: Mapped[float] = mapped_column(Float, default=0.0)
    error_message: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


class OrgInvite(Base):
    """Multi-user team invitation tokens (hashed at rest)."""

    __tablename__ = "org_invites"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=lambda: new_id("inv"))
    org_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    email: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    role: Mapped[str] = mapped_column(String(32), default="member", nullable=False)  # admin | member
    token_hash: Mapped[str] = mapped_column(String(128), unique=True, index=True, nullable=False)
    invited_by_email: Mapped[str] = mapped_column(String(255), default="")
    accepted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class GitHubInstallation(Base):
    """Maps a hosted FailRadar GitHub App installation_id to a tenant Organization."""

    __tablename__ = "github_installations"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=lambda: new_id("ghi"))
    org_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    installation_id: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    account_login: Mapped[str] = mapped_column(String(160), default="")
    account_type: Mapped[str] = mapped_column(String(48), default="Organization")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ProcessedWebhookEvent(Base):
    """Idempotency ledger preventing duplicate webhook processing across CI & billing retries."""

    __tablename__ = "processed_webhook_events"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=lambda: new_id("whe"))
    provider: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    event_key: Mapped[str] = mapped_column(String(160), unique=True, index=True, nullable=False)
    event_type: Mapped[str] = mapped_column(String(80), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


class DiagnosisFeedback(Base):
    """Developer feedback on classification accuracy for confidence calibration."""

    __tablename__ = "diagnosis_feedback"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=lambda: new_id("fbk"))
    org_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    failure_id: Mapped[str] = mapped_column(ForeignKey("build_failures.id", ondelete="CASCADE"), index=True)
    actor_email: Mapped[str] = mapped_column(String(255), default="")
    verdict: Mapped[str] = mapped_column(String(24), nullable=False)  # correct | incorrect
    corrected_category: Mapped[str] = mapped_column(String(48), default="")
    note: Mapped[str] = mapped_column(Text, default="")
    predicted_category: Mapped[str] = mapped_column(String(48), default="")
    predicted_confidence: Mapped[float] = mapped_column(Float, default=0.0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=lambda: new_id("aud"))
    org_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    actor_email: Mapped[str] = mapped_column(String(255), default="system")
    action: Mapped[str] = mapped_column(String(120), nullable=False)
    resource_type: Mapped[str] = mapped_column(String(64), default="")
    resource_id: Mapped[str] = mapped_column(String(64), default="")
    detail_json: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
