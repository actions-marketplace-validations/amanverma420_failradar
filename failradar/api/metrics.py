"""Lightweight Prometheus metrics registry (zero external dependency)."""

from __future__ import annotations

import threading
from collections import Counter

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from failradar.saas.models import BuildFailure, Organization, TestExecution

_METRICS_LOCK = threading.Lock()
_HTTP_COUNTER: Counter[tuple[str, str]] = Counter()
_ANALYSIS_COUNTER: Counter[tuple[str, str]] = Counter()
_ANALYSIS_MS_SUM: float = 0.0
_ANALYSIS_MS_COUNT: int = 0


def record_http_request(method: str, status_code: int) -> None:
    with _METRICS_LOCK:
        _HTTP_COUNTER[(method.upper(), str(status_code))] += 1


def record_analysis_metric(category: str, retry_safe: bool, duration_ms: float) -> None:
    global _ANALYSIS_MS_SUM, _ANALYSIS_MS_COUNT
    with _METRICS_LOCK:
        _ANALYSIS_COUNTER[(category, "true" if retry_safe else "false")] += 1
        _ANALYSIS_MS_SUM += max(0.0, duration_ms)
        _ANALYSIS_MS_COUNT += 1


def render_prometheus_metrics(db: Session) -> str:
    org_count = db.scalar(select(func.count(Organization.id))) or 0
    failure_count = db.scalar(select(func.count(BuildFailure.id))) or 0
    test_exec_count = db.scalar(select(func.count(TestExecution.id))) or 0

    lines = [
        "# HELP failradar_organizations_total Total tenant organizations registered",
        "# TYPE failradar_organizations_total gauge",
        f"failradar_organizations_total {org_count}",
        "# HELP failradar_failures_stored_total Total CI failure records persisted",
        "# TYPE failradar_failures_stored_total gauge",
        f"failradar_failures_stored_total {failure_count}",
        "# HELP failradar_test_executions_total Total pass/fail test executions persisted",
        "# TYPE failradar_test_executions_total gauge",
        f"failradar_test_executions_total {test_exec_count}",
    ]

    with _METRICS_LOCK:
        lines.extend(
            [
                "# HELP failradar_http_requests_total HTTP requests served by method and status code",
                "# TYPE failradar_http_requests_total counter",
            ]
        )
        for (method, code), count in sorted(_HTTP_COUNTER.items()):
            lines.append(f'failradar_http_requests_total{{method="{method}",status="{code}"}} {count}')

        lines.extend(
            [
                "# HELP failradar_analyses_total CI log analyses executed by category and retry safety",
                "# TYPE failradar_analyses_total counter",
            ]
        )
        for (cat, safe), count in sorted(_ANALYSIS_COUNTER.items()):
            lines.append(f'failradar_analyses_total{{category="{cat}",retry_safe="{safe}"}} {count}')

        lines.extend(
            [
                "# HELP failradar_analysis_duration_ms_sum Cumulative analysis duration in milliseconds",
                "# TYPE failradar_analysis_duration_ms_sum counter",
                f"failradar_analysis_duration_ms_sum {_ANALYSIS_MS_SUM:.2f}",
                "# HELP failradar_analysis_duration_ms_count Total timed analysis runs",
                "# TYPE failradar_analysis_duration_ms_count counter",
                f"failradar_analysis_duration_ms_count {_ANALYSIS_MS_COUNT}",
            ]
        )

    return "\n".join(lines) + "\n"
