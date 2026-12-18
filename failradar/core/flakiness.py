"""Historical flakiness scoring and recurring failure intelligence."""

from __future__ import annotations

from failradar.core.models import FailureCategory, HistoricalContext


def evaluate_flakiness(
    category: FailureCategory,
    history: HistoricalContext | None,
) -> tuple[bool, float]:
    """
    Compute (is_flaky, flakiness_score 0..100) from classification + historical patterns.
    """
    score = 0.0

    if category == FailureCategory.FLAKY_TEST:
        score += 55.0

    if history:
        if history.pass_fail_flips >= 1:
            score += min(45.0, history.pass_fail_flips * 18.0)
        if history.seen_across_commits >= 2 and category in (
            FailureCategory.FLAKY_TEST,
            FailureCategory.CODE_DEFECT,
        ):
            # Same exact test failing intermittently across unrelated commits
            score += min(30.0, history.seen_across_commits * 9.0)
        if history.total_recent_runs_for_test >= 3 and history.similar_failure_count > 0:
            fail_ratio = history.similar_failure_count / max(history.total_recent_runs_for_test, 1)
            # Flaky tests typically fail intermittently (between 10% and 80% of runs)
            if 0.08 <= fail_ratio <= 0.85:
                score += 20.0

    score = max(0.0, min(99.0, score))
    is_flaky = score >= 50.0
    return is_flaky, round(score, 1)
