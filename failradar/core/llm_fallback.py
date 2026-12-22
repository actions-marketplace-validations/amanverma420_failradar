"""Optional LLM fallback classifier for unclassified ('unknown') CI/CD logs.

Design principles:
- Deterministic rules ALWAYS run first (<50ms, $0 cost, 100% predictable).
- This fallback ONLY runs when deterministic classification returns `unknown`
  AND the operator explicitly configured `FAILRADAR_LLM_PROVIDER` + `FAILRADAR_LLM_API_KEY`.
- Redacts common secret patterns before sending log excerpts to any external LLM.
- Uses stdlib + httpx directly (no heavy vendor SDK bloat).
"""

from __future__ import annotations

import json
import re
from typing import Any

from failradar.core.models import AnalysisReport, FailureCategory

SECRET_REDACT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"), "<REDACTED_PRIVATE_KEY>"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b"), "<REDACTED_GITHUB_TOKEN>"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "<REDACTED_GITHUB_TOKEN>"),
    (re.compile(r"\bpypi-[A-Za-z0-9_-]{24,}\b"), "<REDACTED_PYPI_TOKEN>"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{12,}\b"), "<REDACTED_SLACK_TOKEN>"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "<REDACTED_GOOGLE_KEY>"),
    (re.compile(r"\bsk-(?:live|test|proj)?-?[A-Za-z0-9_-]{16,}\b"), "<REDACTED_API_KEY>"),
    (re.compile(r"\bfr_live_[A-Za-z0-9_-]{16,}\b"), "<REDACTED_FAILRADAR_KEY>"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "<REDACTED_AWS_KEY>"),
    (re.compile(r"(?i)\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{12,}"), "<REDACTED_AUTH_HEADER>"),
    (re.compile(r"(?i)(https?|postgres(?:ql)?|mysql|redis|mongodb(?:\+srv)?)://([^:\s/@]+):([^@\s/]+)@"), r"\1://\2:<REDACTED_PASSWORD>@"),
    (re.compile(r"(?i)(?:password|secret|token|api[_-]?key)\s*[=:]\s*['\"]?[^\s'\"]{6,}"), "<REDACTED_SECRET>"),
)

SYSTEM_PROMPT = (
    "You are FailRadar, a senior SRE & CI/CD failure triage engine. "
    "Given a truncated CI failure log, return ONLY valid JSON with these exact keys:\n"
    '{"category": "infrastructure|flaky_test|dependency|configuration|code_defect|security|unknown", '
    '"subcategory": "short_snake_case", '
    '"root_cause": "concise 1-line root cause", '
    '"summary": "2-sentence evidence-backed technical explanation referencing exact log lines", '
    '"confidence": 0.78, '
    '"retry_safe": true_or_false, '
    '"retry_reason": "why retrying is or is not safe", '
    '"owner_team": "Platform / SRE|Application Dev|QA / Test Infra|Security / AppSec|Build / Release", '
    '"suggested_actions": ["step 1", "step 2"], '
    '"remediation_patch": "optional minimal config/code diff for human review or empty string"}'
)


def redact_secrets(text: str) -> str:
    cleaned = text
    for pat, repl in SECRET_REDACT_PATTERNS:
        cleaned = pat.sub(repl, cleaned)
    return cleaned


def _parse_json_object(raw_text: str) -> dict[str, Any] | None:
    text = raw_text.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text)
        text = re.sub(r"\s*```$", "", text)
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end == -1 or end <= start:
        return None
    try:
        obj = json.loads(text[start : end + 1])
        return obj if isinstance(obj, dict) else None
    except json.JSONDecodeError:
        return None


def _apply_llm_payload(report: AnalysisReport, data: dict[str, Any], provider: str) -> AnalysisReport:
    valid_cats = {c.value for c in FailureCategory}
    cat_val = str(data.get("category", "unknown")).lower().strip()
    if cat_val not in valid_cats:
        cat_val = "unknown"

    report.category = FailureCategory(cat_val)
    report.subcategory = str(data.get("subcategory") or "llm_classified")[:80]
    report.root_cause = redact_secrets(str(data.get("root_cause") or report.root_cause))[:240]
    report.summary = redact_secrets(str(data.get("summary") or report.summary))[:600]
    try:
        conf = float(data.get("confidence", 0.75))
        report.confidence = max(0.5, min(0.95, conf))
    except (TypeError, ValueError):
        report.confidence = 0.75
    report.retry_safe = bool(data.get("retry_safe", False))
    report.retry_reason = redact_secrets(str(data.get("retry_reason") or report.retry_reason))[:240]
    report.owner_team = str(data.get("owner_team") or report.owner_team)[:80]
    actions = data.get("suggested_actions")
    if isinstance(actions, list) and actions:
        report.suggested_actions = [redact_secrets(str(a))[:240] for a in actions[:4]]
    patch = data.get("remediation_patch")
    if isinstance(patch, str) and patch.strip():
        report.remediation_patch = redact_secrets(patch.strip())[:2000]
    report.rule_id = f"llm_fallback_{provider}"
    report.metadata["llm_enriched"] = True
    report.metadata["llm_provider"] = provider
    return report


async def enrich_unknown_with_llm(report: AnalysisReport, raw_log: str) -> AnalysisReport:
    """If report is UNKNOWN and an LLM provider is configured, enrich it via REST API."""
    if report.category != FailureCategory.UNKNOWN:
        return report

    from failradar.config import get_settings

    settings = get_settings()
    provider = settings.llm_provider.strip().lower()
    api_key = settings.llm_api_key.strip()
    if not provider or not api_key:
        return report

    excerpt = redact_secrets(raw_log[-4500:])
    user_prompt = f"CI job: {report.metadata.get('job_name', 'build')}\n\nLog tail:\n{excerpt}"

    try:
        raw_reply = await _call_llm_provider(
            provider=provider,
            api_key=api_key,
            model=settings.llm_model.strip(),
            base_url=settings.llm_base_url.strip(),
            user_prompt=user_prompt,
        )
    except Exception:
        return report

    parsed = _parse_json_object(raw_reply or "")
    if not parsed:
        return report
    return _apply_llm_payload(report, parsed, provider)


async def _call_llm_provider(
    *,
    provider: str,
    api_key: str,
    model: str,
    base_url: str,
    user_prompt: str,
) -> str:
    import httpx

    async with httpx.AsyncClient(timeout=20.0) as client:
        if provider in ("openai", "openai_compatible"):
            url = (base_url or "https://api.openai.com/v1").rstrip("/") + "/chat/completions"
            resp = await client.post(
                url,
                headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
                json={
                    "model": model or "gpt-4o-mini",
                    "temperature": 0.1,
                    "response_format": {"type": "json_object"},
                    "messages": [
                        {"role": "system", "content": SYSTEM_PROMPT},
                        {"role": "user", "content": user_prompt},
                    ],
                },
            )
            resp.raise_for_status()
            return resp.json()["choices"][0]["message"]["content"]

        if provider == "anthropic":
            url = (base_url or "https://api.anthropic.com/v1").rstrip("/") + "/messages"
            resp = await client.post(
                url,
                headers={
                    "x-api-key": api_key,
                    "anthropic-version": "2023-06-01",
                    "Content-Type": "application/json",
                },
                json={
                    "model": model or "claude-3-5-haiku-latest",
                    "max_tokens": 500,
                    "system": SYSTEM_PROMPT,
                    "messages": [{"role": "user", "content": user_prompt}],
                },
            )
            resp.raise_for_status()
            return resp.json()["content"][0]["text"]

        if provider == "gemini":
            gem_model = model or "gemini-2.0-flash"
            url = (
                base_url
                or f"https://generativelanguage.googleapis.com/v1beta/models/{gem_model}:generateContent"
            )
            resp = await client.post(
                url,
                params={"key": api_key},
                headers={"Content-Type": "application/json"},
                json={
                    "system_instruction": {"parts": [{"text": SYSTEM_PROMPT}]},
                    "contents": [{"parts": [{"text": user_prompt}]}],
                    "generationConfig": {"temperature": 0.1, "responseMimeType": "application/json"},
                },
            )
            resp.raise_for_status()
            return resp.json()["candidates"][0]["content"]["parts"][0]["text"]

    return ""
