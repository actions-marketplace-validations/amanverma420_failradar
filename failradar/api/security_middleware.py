"""OWASP security headers middleware and sliding-window IP rate limiter."""

from __future__ import annotations

import threading
import time
from collections import deque

from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from failradar.api.metrics import record_http_request
from failradar.config import get_settings

_RL_LOCK = threading.Lock()
_RL_BUCKETS: dict[str, deque[float]] = {}
_MAX_TRACKED_KEYS = 10_000


def reset_rate_limiter() -> None:
    """Clear in-memory rate limit buckets (used in tests)."""
    with _RL_LOCK:
        _RL_BUCKETS.clear()


def _client_ip(request: Request) -> str:
    xff = request.headers.get("x-forwarded-for", "")
    if xff:
        return xff.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def _rate_limit_rule(path: str) -> tuple[str, int, int] | None:
    if path in ("/api/v1/auth/login", "/api/v1/auth/register", "/api/v1/auth/change-password"):
        return ("auth", 15, 60)
    if path == "/api/v1/public/analyze":
        return ("public_sandbox", 30, 60)
    if path.startswith("/api/v1/"):
        return ("api", 240, 60)
    return None


class RateLimitMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        settings = get_settings()
        if not settings.rate_limit_enabled:
            return await call_next(request)

        rule = _rate_limit_rule(request.url.path)
        if rule is None:
            return await call_next(request)

        bucket_name, max_requests, window_seconds = rule
        key = f"{bucket_name}:{_client_ip(request)}"
        now = time.monotonic()

        with _RL_LOCK:
            if len(_RL_BUCKETS) > _MAX_TRACKED_KEYS:
                _RL_BUCKETS.clear()
            dq = _RL_BUCKETS.setdefault(key, deque())
            cutoff = now - window_seconds
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= max_requests:
                retry_after = max(1, int(window_seconds - (now - dq[0])))
                return JSONResponse(
                    status_code=429,
                    content={"detail": "Too many requests. Please slow down and try again shortly."},
                    headers={"Retry-After": str(retry_after), "X-RateLimit-Remaining": "0"},
                )
            dq.append(now)
            remaining = max(0, max_requests - len(dq))

        response = await call_next(request)
        response.headers["X-RateLimit-Remaining"] = str(remaining)
        return response


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        record_http_request(request.method, response.status_code)
        settings = get_settings()
        path = request.url.path

        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"

        is_https = (
            settings.base_url.startswith("https://")
            or request.headers.get("x-forwarded-proto", "").lower() == "https"
        )
        if is_https:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"

        if not path.startswith(("/docs", "/redoc", "/openapi.json")):
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; "
                "script-src 'self' 'unsafe-inline'; "
                "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
                "font-src 'self' https://fonts.gstatic.com; "
                "img-src 'self' data: https:; "
                "connect-src 'self'; "
                "frame-ancestors 'none'; "
                "object-src 'none'; "
                "base-uri 'self'"
            )

        if path.startswith(("/api/v1/auth/", "/api/v1/api-keys")):
            response.headers["Cache-Control"] = "no-store"

        return response
