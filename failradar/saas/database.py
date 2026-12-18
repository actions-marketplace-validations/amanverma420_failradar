"""SQLAlchemy 2.0 database engine and session lifecycle (SQLite dev / PostgreSQL prod)."""

from __future__ import annotations

from collections.abc import Generator

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from failradar.config import get_settings


class Base(DeclarativeBase):
    pass


def _normalize_database_url(url: str) -> str:
    """Ensure Render/Neon/Railway postgres:// or postgresql:// URLs use psycopg v3 driver."""
    if url.startswith("postgres://"):
        return "postgresql+psycopg://" + url[len("postgres://") :]
    if url.startswith("postgresql://") and "+psycopg" not in url.split("://", 1)[0]:
        return "postgresql+psycopg://" + url[len("postgresql://") :]
    return url


def _build_engine(database_url: str | None = None):
    url = _normalize_database_url(database_url or get_settings().database_url)
    connect_args = {"check_same_thread": False} if url.startswith("sqlite") else {}
    return create_engine(url, connect_args=connect_args, pool_pre_ping=True, future=True)


engine = _build_engine()
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def configure_database(database_url: str) -> None:
    """Reconfigure engine and session factory (used in tests or runtime overrides)."""
    global engine, SessionLocal
    engine = _build_engine(database_url)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def init_db() -> None:
    import failradar.saas.models  # noqa: F401

    Base.metadata.create_all(bind=engine)
    _ensure_column_migrations()


def _ensure_column_migrations() -> None:
    """Idempotently add newly introduced columns on existing SQLite/PostgreSQL databases."""
    inspector = inspect(engine)
    tables = set(inspector.get_table_names())
    if "users" in tables:
        cols = {c["name"] for c in inspector.get_columns("users")}
        if "token_version" not in cols:
            with engine.begin() as conn:
                conn.execute(text("ALTER TABLE users ADD COLUMN token_version INTEGER NOT NULL DEFAULT 1"))
    if "repositories" in tables:
        cols = {c["name"] for c in inspector.get_columns("repositories")}
        if "max_auto_retries" not in cols:
            with engine.begin() as conn:
                conn.execute(text("ALTER TABLE repositories ADD COLUMN max_auto_retries INTEGER NOT NULL DEFAULT 2"))
    if "organizations" in tables:
        cols = {c["name"] for c in inspector.get_columns("organizations")}
        if "retention_days_override" not in cols:
            with engine.begin() as conn:
                conn.execute(text("ALTER TABLE organizations ADD COLUMN retention_days_override INTEGER"))


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
