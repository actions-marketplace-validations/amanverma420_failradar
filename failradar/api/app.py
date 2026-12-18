"""FastAPI application factory with security middleware, strict CORS, and SPA hosting."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlparse

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text

from failradar import __version__
from failradar.api.routes_analyze import router as analyze_router
from failradar.api.routes_auth import router as auth_router
from failradar.api.routes_management import router as management_router
from failradar.api.routes_v2 import router as v2_router
from failradar.api.routes_webhooks import router as webhooks_router
from failradar.api.security_middleware import RateLimitMiddleware, SecurityHeadersMiddleware
from failradar.config import get_settings
import failradar.saas.database as db_mod
from failradar.saas.database import init_db
from failradar.saas.security import validate_runtime_security_config


def _resolve_web_dir() -> Path:
    # Check package-bundled web assets first (works inside installed wheels), then repo root `web/`
    pkg_web = Path(__file__).resolve().parent.parent / "web_assets"
    if pkg_web.exists():
        return pkg_web
    return Path(__file__).resolve().parent.parent.parent / "web"


WEB_DIR = _resolve_web_dir()


def _allowed_cors_origins() -> list[str]:
    settings = get_settings()
    origins: list[str] = []
    parsed = urlparse(settings.base_url)
    if parsed.scheme and parsed.netloc:
        origins.append(f"{parsed.scheme}://{parsed.netloc}")
    if settings.cors_origins:
        for item in settings.cors_origins.split(","):
            val = item.strip().rstrip("/")
            if val and val not in origins:
                origins.append(val)
    if settings.env.lower() != "production":
        for dev_origin in ("http://localhost:8000", "http://127.0.0.1:8000"):
            if dev_origin not in origins:
                origins.append(dev_origin)
    return origins


@asynccontextmanager
async def lifespan(_app: FastAPI):
    validate_runtime_security_config()
    init_db()
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="FailRadar API",
        description="Universal CI/CD Failure Intelligence & Auto-Triage Platform (Open-Core + SaaS)",
        version=__version__,
        lifespan=lifespan,
    )

    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(RateLimitMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=_allowed_cors_origins(),
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-API-Key"],
    )

    app.include_router(auth_router)
    app.include_router(analyze_router)
    app.include_router(webhooks_router)
    app.include_router(management_router)
    app.include_router(v2_router)

    @app.get("/health", tags=["System"])
    def health():
        return {"status": "ok", "service": settings.app_name, "version": __version__}

    @app.get("/health/ready", tags=["System"])
    def health_ready():
        try:
            with db_mod.engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            return {"status": "ready", "database": "ok", "version": __version__}
        except Exception as exc:
            return JSONResponse(
                status_code=503,
                content={"status": "degraded", "database": "unavailable", "detail": str(exc)[:120]},
            )

    if WEB_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(WEB_DIR)), name="static")

        @app.get("/", include_in_schema=False)
        def serve_index():
            return FileResponse(str(WEB_DIR / "index.html"))

        @app.get("/terms", include_in_schema=False)
        def serve_terms():
            return FileResponse(str(WEB_DIR / "terms.html"))

        @app.get("/privacy", include_in_schema=False)
        def serve_privacy():
            return FileResponse(str(WEB_DIR / "privacy.html"))

        @app.get("/refund", include_in_schema=False)
        def serve_refund():
            return FileResponse(str(WEB_DIR / "refund.html"))

        @app.get("/security", include_in_schema=False)
        def serve_security():
            return FileResponse(str(WEB_DIR / "security.html"))

    return app


app = create_app()
