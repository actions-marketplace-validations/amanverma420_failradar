"""Security utilities: scrypt hashing, hardened JWTs, API keys, SSRF/ReDoS guards, secret redaction."""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import re
import secrets
import socket
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlparse

import jwt

from failradar.config import get_settings

JWT_ISSUER = "failradar"
JWT_AUDIENCE = "failradar-api"

# Precomputed dummy scrypt hash for constant-time login mitigation against email enumeration
_DUMMY_SCRYPT_HASH = (
    "scrypt$AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
)

# Common credential / secret token patterns scrubbed from logs before DB persistence or LLM calls
LOG_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"), "<REDACTED_PRIVATE_KEY>"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b"), "<REDACTED_GITHUB_TOKEN>"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "<REDACTED_GITHUB_PAT>"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{12,}\b"), "<REDACTED_SLACK_TOKEN>"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "<REDACTED_GOOGLE_KEY>"),
    (re.compile(r"\bsk-(?:live|test|proj)?-?[A-Za-z0-9_-]{16,}\b"), "<REDACTED_API_KEY>"),
    (re.compile(r"\b(?:dodo_live|dodo_test|rzp_live|rzp_test)_[A-Za-z0-9_.-]{10,}\b"), "<REDACTED_PAYMENT_KEY>"),
    (re.compile(r"\bfr_live_[A-Za-z0-9_-]{16,}\b"), "<REDACTED_FAILRADAR_KEY>"),
    (re.compile(r"\bpypi-[A-Za-z0-9_-]{20,}\b"), "<REDACTED_PYPI_TOKEN>"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "<REDACTED_AWS_KEY>"),
    (re.compile(r"\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{12,}\b", re.IGNORECASE), "Bearer <REDACTED_TOKEN>"),
    (re.compile(r"(?i)(https?|postgres(?:ql)?|mysql|redis|mongodb(?:\+srv)?)://([^:\s/@]+):([^@\s/]+)@"), r"\1://\2:<REDACTED>@"),
    (
        re.compile(r"(?i)(\b(?:password|passwd|secret|token|api[_-]?key|private[_-]?key)\s*[=:]\s*['\"]?)([^\s'\"]{6,})"),
        r"\1<REDACTED>",
    ),
)

# Detect nested quantifiers prone to catastrophic regex backtracking (ReDoS)
_NESTED_QUANTIFIER_RE = re.compile(r"\([^)]*[+*][^)]*\)[+*?]|\([^)]*\{\d+,\}[^)]*\)[+*?{]")

# One-time OAuth exchange code store (prevents leaking JWTs in URLs/logs/Referer headers)
_OAUTH_CODE_LOCK = threading.Lock()
_OAUTH_CODES: dict[str, tuple[float, dict[str, Any]]] = {}


def redact_log_secrets(text: str) -> str:
    """Scrub common API tokens, cloud keys, and inline secrets from CI logs."""
    if not text:
        return ""
    cleaned = text
    for pat, repl in LOG_SECRET_PATTERNS:
        cleaned = pat.sub(repl, cleaned)
    return cleaned


def validate_password_strength(password: str) -> tuple[bool, str]:
    if len(password) < 8:
        return False, "Password must be at least 8 characters long."
    if len(password) > 128:
        return False, "Password must be at most 128 characters long."
    if not re.search(r"[A-Za-z]", password) or not re.search(r"\d", password):
        return False, "Password must include at least one letter and one number."
    return True, ""


def hash_password(password: str) -> str:
    """Hash password with salted scrypt (N=16384, r=8, p=1, dklen=32)."""
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return f"scrypt${base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        scheme, salt_b64, dk_b64 = stored_hash.split("$", 2)
        if scheme != "scrypt":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(dk_b64)
        actual = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=len(expected))
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def dummy_password_check(password: str) -> None:
    """Constant-time mitigation so unknown emails take the same time as wrong passwords."""
    verify_password(password, _DUMMY_SCRYPT_HASH)


def validate_runtime_security_config() -> None:
    """Fail fast in production if an insecure or weak JWT signing secret is configured."""
    settings = get_settings()
    if settings.env.lower() == "production":
        if "dev-insecure" in settings.secret_key or "change-me" in settings.secret_key or len(settings.secret_key) < 32:
            raise RuntimeError(
                "CRITICAL SECURITY ERROR: FAILRADAR_SECRET_KEY must be a random string of at least 32 characters in production."
            )


def create_access_token(
    user_id: str,
    org_id: str,
    email: str,
    role: str,
    token_version: int = 1,
) -> str:
    settings = get_settings()
    now = datetime.now(timezone.utc)
    payload: dict[str, Any] = {
        "sub": user_id,
        "org_id": org_id,
        "email": email,
        "role": role,
        "tv": token_version,
        "type": "access",
        "jti": secrets.token_hex(12),
        "iss": JWT_ISSUER,
        "aud": JWT_AUDIENCE,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=settings.access_token_expire_minutes)).timestamp()),
    }
    return jwt.encode(payload, settings.secret_key, algorithm="HS256")


def decode_access_token(token: str) -> dict[str, Any] | None:
    settings = get_settings()
    try:
        payload = jwt.decode(
            token,
            settings.secret_key,
            algorithms=["HS256"],
            issuer=JWT_ISSUER,
            audience=JWT_AUDIENCE,
            options={"require": ["sub", "org_id", "exp", "iat", "type"]},
        )
        if payload.get("type") != "access":
            return None
        return payload
    except jwt.PyJWTError:
        return None


def issue_oauth_exchange_code(token_payload: dict[str, Any], ttl_seconds: int = 60) -> str:
    """Create a short-lived one-time code so OAuth callbacks never put JWTs in URLs."""
    code = secrets.token_urlsafe(32)
    expires_at = time.time() + ttl_seconds
    with _OAUTH_CODE_LOCK:
        # Prune expired entries
        now = time.time()
        expired = [k for k, (exp, _) in _OAUTH_CODES.items() if exp <= now]
        for k in expired:
            _OAUTH_CODES.pop(k, None)
        _OAUTH_CODES[code] = (expires_at, token_payload)
    return code


def consume_oauth_exchange_code(code: str) -> dict[str, Any] | None:
    with _OAUTH_CODE_LOCK:
        entry = _OAUTH_CODES.pop(code, None)
    if not entry:
        return None
    expires_at, payload = entry
    if time.time() > expires_at:
        return None
    return payload


def generate_api_key() -> tuple[str, str, str]:
    """Return (plaintext_key, key_prefix, sha256_hash). Plaintext is shown only once."""
    secret_part = secrets.token_urlsafe(32)
    full_key = f"fr_live_{secret_part}"
    prefix = full_key[:16]
    key_hash = hash_api_key(full_key)
    return full_key, prefix, key_hash


def hash_api_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def validate_safe_regex(pattern: str) -> tuple[bool, str]:
    """Reject syntactically invalid or ReDoS-prone custom regex patterns."""
    if len(pattern) > 250:
        return False, "Regex pattern must be 250 characters or fewer."
    if _NESTED_QUANTIFIER_RE.search(pattern):
        return False, "Regex pattern contains nested quantifiers that may cause catastrophic backtracking (ReDoS)."
    try:
        re.compile(pattern)
    except re.error as exc:
        return False, f"Invalid regex pattern: {exc}"
    return True, ""


def _is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_outbound_webhook_url(url: str, *, resolve_dns: bool = False) -> tuple[bool, str]:
    """Prevent SSRF by enforcing HTTPS and blocking loopback, RFC1918, and cloud metadata IPs."""
    raw = (url or "").strip()
    try:
        parsed = urlparse(raw)
    except Exception:
        return False, "Invalid URL format."

    if parsed.scheme != "https":
        return False, "Outbound webhook URLs must use https://."
    if not parsed.hostname or parsed.username or parsed.password:
        return False, "Webhook URL must contain a valid public hostname without embedded credentials."

    host = parsed.hostname.lower().strip(".")
    blocked_hosts = {"localhost", "localhost.localdomain", "metadata.google.internal", "metadata"}
    if host in blocked_hosts or host.endswith(".local") or host.endswith(".internal"):
        return False, f"Blocked internal/private webhook hostname: {host}"

    # Check literal IP addresses directly
    try:
        ip_obj = ipaddress.ip_address(host)
        if _is_forbidden_ip(ip_obj):
            return False, "Webhook URL cannot target private, loopback, or metadata IP addresses."
        return True, ""
    except ValueError:
        pass

    if resolve_dns:
        try:
            infos = socket.getaddrinfo(host, parsed.port or 443, type=socket.SOCK_STREAM)
            for info in infos:
                ip_str = info[4][0]
                ip_obj = ipaddress.ip_address(ip_str)
                if _is_forbidden_ip(ip_obj):
                    return False, "Webhook hostname resolves to a restricted internal IP address."
        except OSError:
            return False, "Could not resolve webhook hostname."

    return True, ""
