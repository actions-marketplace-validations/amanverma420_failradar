"""Public deterministic accuracy & latency benchmark for FailRadar's core engine.

Run: python benchmarks/run_benchmark.py
"""

from __future__ import annotations

import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from failradar.core.analyzer import analyze_log  # noqa: E402
from failradar.core.models import FailureCategory  # noqa: E402

BENCHMARK_CASES: list[tuple[str, FailureCategory, bool, str]] = [
    ("docker_429", FailureCategory.INFRASTRUCTURE, True, "toomanyrequests: You have reached your pull rate limit"),
    ("docker_503", FailureCategory.INFRASTRUCTURE, True, "error pulling image: received unexpected HTTP status: 503 Service Unavailable"),
    ("oom_137", FailureCategory.INFRASTRUCTURE, False, "FATAL ERROR: JavaScript heap out of memory\nProcess completed with exit code 137"),
    ("jvm_oom", FailureCategory.INFRASTRUCTURE, False, "Exception in thread main java.lang.OutOfMemoryError: Java heap space"),
    ("disk_full", FailureCategory.INFRASTRUCTURE, True, "OSError: [Errno 28] No space left on device"),
    ("runner_lost", FailureCategory.INFRASTRUCTURE, True, "The runner has received a shutdown signal. This can happen when the runner service is stopped."),
    ("dns_failure", FailureCategory.INFRASTRUCTURE, True, "curl: (6) Could not resolve host: registry.npmjs.org"),
    ("k8s_crashloop", FailureCategory.INFRASTRUCTURE, False, "Warning BackOff pod/api-7f8 CrashLoopBackOff"),
    ("aws_throttle", FailureCategory.INFRASTRUCTURE, True, "An error occurred (ThrottlingException) when calling UpdateService: Rate exceeded"),
    ("git_eof", FailureCategory.INFRASTRUCTURE, True, "fatal: early EOF\nfatal: the remote end hung up unexpectedly"),
    ("playwright_timeout", FailureCategory.FLAKY_TEST, True, "Error: locator.click: Timeout 30000ms exceeded.\nwaiting for locator('#pay')"),
    ("cypress_timeout", FailureCategory.FLAKY_TEST, True, "CypressError: Timed out retrying after 10000ms: Expected to find element"),
    ("jest_async_timeout", FailureCategory.FLAKY_TEST, True, "Exceeded timeout of 5000 ms for a test."),
    ("port_in_use", FailureCategory.FLAKY_TEST, True, "Error: listen EADDRINUSE: address already in use :::3000"),
    ("postgres_race", FailureCategory.FLAKY_TEST, True, "psycopg.OperationalError: connection to server at 127.0.0.1, port 5432 failed: Connection refused"),
    ("npm_eresolve", FailureCategory.DEPENDENCY, False, "npm error code ERESOLVE\nConflicting peer dependency: react@19.0.0"),
    ("pip_conflict", FailureCategory.DEPENDENCY, False, "ERROR: ResolutionImpossible: conflicting dependencies"),
    ("maven_missing", FailureCategory.DEPENDENCY, False, "Could not resolve dependencies for project com.example:api:jar:1.0"),
    ("nuget_missing", FailureCategory.DEPENDENCY, False, "error NU1101: Unable to find package Foo.Bar. No packages exist with this id"),
    ("auth_401", FailureCategory.CONFIGURATION, False, "npm error code E401\n401 Unauthorized - Bad credentials"),
    ("missing_env", FailureCategory.CONFIGURATION, False, "Missing required environment variable STRIPE_API_KEY"),
    ("terraform_lock", FailureCategory.CONFIGURATION, True, "Error: Error acquiring the state lock\nConditionalCheckFailedException: Lock Info:"),
    ("helm_template", FailureCategory.CONFIGURATION, False, "Error: UPGRADE FAILED: template: app/templates/deploy.yaml: nil pointer evaluating"),
    ("trivy_cve", FailureCategory.SECURITY, False, "trivy image app:1.0\nTotal: 3 (HIGH: 1, CRITICAL: 2)"),
    ("gitleaks_hit", FailureCategory.SECURITY, False, "WRN leaks found: 1 (generic-api-key detected)"),
    ("ts_compile", FailureCategory.CODE_DEFECT, False, "src/index.ts(14,5): error TS2322: Type 'string' is not assignable to type 'number'."),
    ("py_import", FailureCategory.CODE_DEFECT, False, "ModuleNotFoundError: No module named 'nonexistent_module'"),
    ("rust_compile", FailureCategory.CODE_DEFECT, False, "error[E0382]: borrow of moved value: `payload`"),
    ("dotnet_compile", FailureCategory.CODE_DEFECT, False, "Program.cs(18,22): error CS1002: ; expected"),
    ("vite_bundle", FailureCategory.CODE_DEFECT, False, "[vite]: Rollup failed to resolve import './MissingCard'"),
    ("pytest_assert", FailureCategory.CODE_DEFECT, False, "FAILED tests/test_math.py::test_add - AssertionError: assert 3 == 4"),
]


def main() -> int:
    latencies_ms: list[float] = []
    cat_hits = 0
    retry_hits = 0

    for name, expected_cat, expected_retry, log in BENCHMARK_CASES:
        t0 = time.perf_counter()
        rep = analyze_log(log, job_name=name)
        dt_ms = (time.perf_counter() - t0) * 1000.0
        latencies_ms.append(dt_ms)

        cat_ok = rep.category == expected_cat
        retry_ok = rep.retry_safe == expected_retry
        if cat_ok:
            cat_hits += 1
        if retry_ok:
            retry_hits += 1
        if not (cat_ok and retry_ok):
            print(f"MISMATCH [{name}]: got ({rep.category.value}, retry={rep.retry_safe}) expected ({expected_cat.value}, retry={expected_retry})")

    total = len(BENCHMARK_CASES)
    lat_sorted = sorted(latencies_ms)
    p50 = statistics.median(lat_sorted)
    p95 = lat_sorted[int(len(lat_sorted) * 0.95)]
    p99 = lat_sorted[-1]

    print("=" * 64)
    print(f"FailRadar Deterministic Benchmark ({total} CI failure cases)")
    print("=" * 64)
    print(f"Category Accuracy : {cat_hits}/{total} ({(cat_hits / total) * 100:.1f}%)")
    print(f"Retry-Safe Match  : {retry_hits}/{total} ({(retry_hits / total) * 100:.1f}%)")
    print(f"Latency p50 / p95 / p99 : {p50:.2f}ms / {p95:.2f}ms / {p99:.2f}ms")
    print("=" * 64)
    return 0 if cat_hits == total and retry_hits == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
