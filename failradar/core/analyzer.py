"""Main FailRadar Failure Analysis Engine."""

from __future__ import annotations

import re
from functools import lru_cache

from failradar.core.fingerprint import (
    compute_fingerprint,
    extract_evidence,
    extract_exit_code,
    extract_failing_tests,
)
from failradar.core.flakiness import evaluate_flakiness
from failradar.core.llm_fallback import redact_secrets
from failradar.core.models import AnalysisReport, EvidenceSnippet, FailureCategory, HistoricalContext
from failradar.core.normalizer import normalize_log
from failradar.core.rules import CLASSIFICATION_RULES, ClassificationRule

MAX_SCAN_LINES = 6000

_TS_PREFIX_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?|\[\d{2}:\d{2}:\d{2}\])\s*(.*)$")
_STAGE_EVENT_RE = re.compile(
    r"(?:##\[group\]|##\[error\]|Step\s+\d+/\d+|^\s*\$\s+|^\s*>\s+|ERROR|FATAL|FAIL\b|Exception|Traceback|exit code\s+[1-9])",
    re.IGNORECASE,
)


@lru_cache(maxsize=512)
def compile_cached_regex(pattern: str) -> re.Pattern[str]:
    """Cache compiled regular expressions for custom organization and repository rules."""
    return re.compile(pattern, re.IGNORECASE | re.DOTALL)


def extract_root_cause_timeline(
    raw_log: str,
    normalized_lines: list[str],
    primary_line_idx: int | None = None,
    max_events: int = 10,
) -> list[dict[str, object]]:
    """Build a chronological sequence of key CI stages, warnings, and failure events."""
    raw_lines = raw_log.splitlines()
    if len(raw_lines) > MAX_SCAN_LINES:
        raw_lines = raw_lines[:1000] + raw_lines[-(MAX_SCAN_LINES - 1000) :]

    events: list[dict[str, object]] = []
    seen_msgs: set[str] = set()
    for idx, line in enumerate(raw_lines):
        stripped = line.strip()
        if not stripped:
            continue
        is_primary = primary_line_idx is not None and idx == primary_line_idx
        if not is_primary and not _STAGE_EVENT_RE.search(stripped):
            continue

        ts = ""
        msg = stripped
        m = _TS_PREFIX_RE.match(stripped)
        if m:
            ts = m.group(1).strip("[]")
            msg = m.group(2).strip()
        msg = redact_secrets(msg)[:200]
        if not msg or msg in seen_msgs:
            continue
        seen_msgs.add(msg)

        kind = "error" if (is_primary or re.search(r"error|fatal|fail|exception|traceback|exit code", msg, re.I)) else "stage"
        events.append(
            {
                "line_number": idx + 1,
                "timestamp": ts,
                "kind": kind,
                "message": msg,
                "is_primary": is_primary,
            }
        )
        if len(events) >= max_events and primary_line_idx is None:
            break

    # Ensure primary failure line is always included if present
    if primary_line_idx is not None and primary_line_idx < len(normalized_lines):
        if not any(e["is_primary"] for e in events):
            events.append(
                {
                    "line_number": primary_line_idx + 1,
                    "timestamp": "",
                    "kind": "error",
                    "message": redact_secrets(normalized_lines[primary_line_idx])[:200],
                    "is_primary": True,
                }
            )
    return events[:max_events]


class FailureAnalyzer:
    """Deterministic, zero-external-dependency CI/CD failure intelligence engine."""

    def __init__(self, custom_rules: tuple[ClassificationRule, ...] | None = None) -> None:
        self.rules = tuple(custom_rules) + CLASSIFICATION_RULES if custom_rules else CLASSIFICATION_RULES

    def analyze(
        self,
        raw_log: str,
        *,
        job_name: str = "ci-job",
        provider: str = "generic",
        history: HistoricalContext | None = None,
    ) -> AnalysisReport:
        all_lines = normalize_log(raw_log)
        total_line_count = len(all_lines)
        # Keep scanning fast and bounded on massive logs (preserve head + tail where errors live)
        if total_line_count > MAX_SCAN_LINES:
            lines = all_lines[:1000] + all_lines[-(MAX_SCAN_LINES - 1000) :]
        else:
            lines = all_lines

        joined = "\n".join(lines)
        exit_code = extract_exit_code(lines)
        failing_tests = extract_failing_tests(lines)

        matches: list[tuple[int, ClassificationRule, int | None]] = []
        for rule in self.rules:
            line_idx = self._find_rule_match_line(lines, joined, rule)
            code_match = exit_code is not None and exit_code in rule.exit_codes
            if line_idx is not None or code_match:
                score = rule.priority + (3 if line_idx is not None else 0)
                matches.append((score, rule, line_idx))

        matches.sort(key=lambda item: item[0], reverse=True)
        matched_rule = matches[0][1] if matches else None
        matched_line_idx = matches[0][2] if matches else None

        # Multi-error detection: capture distinct secondary failure modes in the same build
        secondary_findings: list[dict[str, object]] = []
        if len(matches) > 1 and matched_rule is not None:
            seen_subcats = {matched_rule.subcategory}
            for _sc, rule, lidx in matches[1:]:
                if rule.subcategory in seen_subcats:
                    continue
                seen_subcats.add(rule.subcategory)
                secondary_findings.append(
                    {
                        "rule_id": rule.rule_id,
                        "category": rule.category.value,
                        "subcategory": rule.subcategory,
                        "root_cause": rule.root_cause,
                        "retry_safe": rule.retry_safe,
                        "line_number": (lidx + 1) if lidx is not None else None,
                    }
                )
                if len(secondary_findings) >= 4:
                    break

        raw_evidence = extract_evidence(lines, primary_line_idx=matched_line_idx)
        evidence = [
            EvidenceSnippet(
                line_number=e.line_number,
                content=redact_secrets(e.content),
                highlight=e.highlight,
            )
            for e in raw_evidence
        ]

        if matched_rule is not None:
            primary_line = (
                lines[matched_line_idx]
                if matched_line_idx is not None and matched_line_idx < len(lines)
                else (evidence[0].content if evidence else matched_rule.root_cause)
            )
            category = matched_rule.category
            subcategory = matched_rule.subcategory
            root_cause = matched_rule.root_cause
            summary = matched_rule.summary_template
            confidence = matched_rule.confidence
            retry_safe = matched_rule.retry_safe
            retry_reason = matched_rule.retry_reason
            owner_team = matched_rule.owner_team
            rule_id = matched_rule.rule_id
            actions = list(matched_rule.suggested_actions)
            est_saved = matched_rule.estimated_minutes_saved
        else:
            primary_line = evidence[-1].content if evidence else "Unknown CI failure"
            category = FailureCategory.UNKNOWN
            subcategory = "unclassified_failure"
            root_cause = "Unclassified CI build failure"
            summary = (
                "FailRadar could not match a known transient/infrastructure signature. "
                "Inspect the highlighted error lines below to triage."
            )
            confidence = 0.45
            retry_safe = False
            retry_reason = "Unknown root cause; inspect logs before retrying."
            owner_team = "Application Dev"
            rule_id = "fallback_unclassified"
            actions = [
                "Inspect the extracted error lines from the tail of the build log.",
                "If this is a recurring company-specific error, register a custom FailRadar rule for automatic triage.",
            ]
            est_saved = 10.0

        is_flaky, flakiness_score = evaluate_flakiness(category, history)

        # Upgrade classification if a code_defect test exhibits strong historical flakiness
        if (
            category == FailureCategory.CODE_DEFECT
            and is_flaky
            and flakiness_score >= 65.0
        ):
            category = FailureCategory.FLAKY_TEST
            retry_safe = True
            retry_reason = (
                f"Historical data shows intermittent pass/fail flips ({flakiness_score:.0f}% flakiness score); "
                "safe to retry while scheduling test stabilization."
            )
            confidence = min(0.96, confidence + 0.05)
            actions.insert(0, "Quarantine or stabilize this historically flaky test to protect CI signal.")

        # Boost confidence when historical cluster matches exist
        similar_count = history.similar_failure_count if history else 0
        similar_runs = list(history.similar_run_ids) if history else []
        if similar_count >= 2:
            confidence = min(0.99, confidence + 0.03)

        fingerprint, raw_signature = compute_fingerprint(
            rule_id=rule_id,
            primary_error_line=primary_line,
            failing_tests=failing_tests,
            category=category.value,
        )
        signature = redact_secrets(raw_signature)

        # Conservative multi-error retry safety: if a secondary code/security failure also fired, do NOT mark retry_safe
        if retry_safe and any(
            sf["category"] in ("code_defect", "security", "dependency", "configuration")
            for sf in secondary_findings
        ):
            retry_safe = False
            retry_reason = (
                "Primary error looks transient, but a secondary deterministic failure was also detected in this build."
            )

        timeline = extract_root_cause_timeline(raw_log, lines, primary_line_idx=matched_line_idx)

        return AnalysisReport(
            fingerprint=fingerprint,
            signature=signature,
            category=category,
            subcategory=subcategory,
            root_cause=root_cause,
            summary=summary,
            confidence=confidence,
            retry_safe=retry_safe,
            retry_reason=retry_reason,
            owner_team=owner_team,
            rule_id=rule_id,
            failing_tests=failing_tests,
            exit_code=exit_code,
            evidence=evidence,
            suggested_actions=actions,
            is_flaky=is_flaky,
            flakiness_score=flakiness_score,
            similar_failures_count=similar_count,
            similar_run_ids=similar_runs,
            estimated_minutes_saved=est_saved,
            log_line_count=total_line_count,
            secondary_findings=secondary_findings,
            timeline=timeline,
            metadata={"job_name": job_name, "provider": provider},
        )

    @staticmethod
    def _find_rule_match_line(
        lines: list[str],
        joined: str,
        rule: ClassificationRule,
    ) -> int | None:
        for pat in rule.patterns:
            # First check single lines (fast and exact line pointer)
            for idx, line in enumerate(lines):
                if pat.search(line):
                    return idx
            # Multi-line fallback
            m = pat.search(joined)
            if m:
                return joined[: m.start()].count("\n")
        return None


_DEFAULT_ANALYZER = FailureAnalyzer()


def analyze_log(
    raw_log: str,
    *,
    job_name: str = "ci-job",
    provider: str = "generic",
    history: HistoricalContext | None = None,
) -> AnalysisReport:
    """Convenience helper using the default FailRadar engine."""
    return _DEFAULT_ANALYZER.analyze(
        raw_log,
        job_name=job_name,
        provider=provider,
        history=history,
    )
