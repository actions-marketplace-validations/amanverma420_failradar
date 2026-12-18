"""FastAPI application factory with lifespan initialization and SaaS SPA hosting."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from failradar import __version__
from failradar.api.routes_analyze import router as analyze_router
from failradar.api.routes_auth import router as auth_router
from failradar.api.routes_management import router as management_router
from failradar.api.routes_webhooks import router as webhooks_router
from failradar.config import get_settings
from failradar.saas.database import SessionLocal, init_db
from failradar.saas.seed import seed_demo_data_async

WEB_DIR = Path(__file__).resolve().parent.parent.parent / "web"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    settings = get_settings()
    if settings.auto_seed_demo:
        db = SessionLocal()
        try:
            await seed_demo_data_async(db)
        finally:
            db.close()
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="FailRadar API",
        description="Universal CI/CD Failure Intelligence & Auto-Triage Platform (Open-Core + SaaS)",
        version=__version__,
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    app.include_router(auth_router)
    app.include_router(analyze_router)
    app.include_router(webhooks_router)
    app.include_router(management_router)

    @app.get("/health", tags=["System"])
    def health():
        return {"status": "ok", "service": settings.app_name, "version": __version__}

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

    return app


app = create_app()
