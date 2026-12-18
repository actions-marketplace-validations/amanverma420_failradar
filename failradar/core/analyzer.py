"""Main FailRadar Failure Analysis Engine."""

from __future__ import annotations

from failradar.core.fingerprint import (
    compute_fingerprint,
    extract_evidence,
    extract_exit_code,
    extract_failing_tests,
)
from failradar.core.flakiness import evaluate_flakiness
from failradar.core.models import AnalysisReport, FailureCategory, HistoricalContext
from failradar.core.normalizer import normalize_log
from failradar.core.rules import CLASSIFICATION_RULES, ClassificationRule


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
        lines = normalize_log(raw_log)
        joined = "\n".join(lines)
        exit_code = extract_exit_code(lines)
        failing_tests = extract_failing_tests(lines)

        matched_rule: ClassificationRule | None = None
        matched_line_idx: int | None = None
        best_score = -1

        for rule in self.rules:
            line_idx = self._find_rule_match_line(lines, joined, rule)
            code_match = exit_code is not None and exit_code in rule.exit_codes
            if line_idx is not None or code_match:
                score = rule.priority + (3 if line_idx is not None else 0)
                if score > best_score:
                    best_score = score
                    matched_rule = rule
                    matched_line_idx = line_idx

        evidence = extract_evidence(lines, primary_line_idx=matched_line_idx)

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

        fingerprint, signature = compute_fingerprint(
            rule_id=rule_id,
            primary_error_line=primary_line,
            failing_tests=failing_tests,
            category=category.value,
        )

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
            log_line_count=len(lines),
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
