"""Expanded 50-case deterministic accuracy, noise-tolerance & large-log latency benchmark.

Includes:
- Standard multi-language / multi-CI failure logs
- Noisy multi-hundred-line logs with ANSI escape sequences & timestamps
- Multi-error builds (e.g., transient infra + deterministic code error -> conservative retry_safe=False)
- Truly unknown / malformed / empty logs (validating zero false-positive retry_safe decisions)

Run: python benchmarks/run_benchmark.py
"""

from __future__ import annotations

import statistics
import sys
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from failradar.core.analyzer import analyze_log  # noqa: E402
from failradar.core.models import FailureCategory  # noqa: E402

NOISE_PREFIX = "\n".join(
    f"2026-12-18T05:00:{i % 60:02d}.123Z [info] Downloading layer {i}/250 sha256:{i:016x}"
    for i in range(250)
)

BENCHMARK_CASES: list[tuple[str, FailureCategory, bool, str]] = [
    # --- Infrastructure ---
    ("docker_429", FailureCategory.INFRASTRUCTURE, True, "toomanyrequests: You have reached your pull rate limit"),
    ("docker_429_noisy", FailureCategory.INFRASTRUCTURE, True, NOISE_PREFIX + "\n\x1b[31m429 Too Many Requests registry-1.docker.io\x1b[0m"),
    ("docker_503", FailureCategory.INFRASTRUCTURE, True, "error pulling image: received unexpected HTTP status: 503 Service Unavailable"),
    ("docker_tls_timeout", FailureCategory.INFRASTRUCTURE, True, "docker build failed: TLS handshake timeout"),
    ("oom_137", FailureCategory.INFRASTRUCTURE, False, "FATAL ERROR: JavaScript heap out of memory\nProcess completed with exit code 137"),
    ("jvm_oom", FailureCategory.INFRASTRUCTURE, False, "Exception in thread main java.lang.OutOfMemoryError: Java heap space"),
    ("disk_full", FailureCategory.INFRASTRUCTURE, True, "OSError: [Errno 28] No space left on device"),
    ("disk_enospc", FailureCategory.INFRASTRUCTURE, True, "Error: ENOSPC: system limit for file watchers or disk space reached"),
    ("runner_lost", FailureCategory.INFRASTRUCTURE, True, "The runner has received a shutdown signal. This can happen when the runner service is stopped."),
    ("gitlab_sys_fail", FailureCategory.INFRASTRUCTURE, True, "ERROR: Job failed (system failure): prepare environment"),
    ("dns_failure", FailureCategory.INFRASTRUCTURE, True, "curl: (6) Could not resolve host: registry.npmjs.org"),
    ("conn_reset", FailureCategory.INFRASTRUCTURE, True, "urllib3.exceptions.ProtocolError: Connection reset by peer"),
    ("k8s_crashloop", FailureCategory.INFRASTRUCTURE, False, "Warning BackOff pod/api-7f8 CrashLoopBackOff"),
    ("k8s_imagepull", FailureCategory.INFRASTRUCTURE, False, "Failed to pull image: ErrImagePull / ImagePullBackOff"),
    ("aws_throttle", FailureCategory.INFRASTRUCTURE, True, "An error occurred (ThrottlingException) when calling UpdateService: Rate exceeded"),
    ("gcp_quota", FailureCategory.INFRASTRUCTURE, True, "ERROR: (gcloud.run.deploy) RESOURCE_EXHAUSTED: Quota exceeded for quota metric"),
    ("git_eof", FailureCategory.INFRASTRUCTURE, True, "fatal: early EOF\nfatal: the remote end hung up unexpectedly"),
    # --- Flaky Tests ---
    ("playwright_timeout", FailureCategory.FLAKY_TEST, True, "Error: locator.click: Timeout 30000ms exceeded.\nwaiting for locator('#pay')"),
    ("cypress_timeout", FailureCategory.FLAKY_TEST, True, "CypressError: Timed out retrying after 10000ms: Expected to find element"),
    ("selenium_timeout", FailureCategory.FLAKY_TEST, True, "selenium.common.exceptions.TimeoutException: Message: timed out"),
    ("jest_async_timeout", FailureCategory.FLAKY_TEST, True, "Exceeded timeout of 5000 ms for a test."),
    ("go_test_timeout", FailureCategory.FLAKY_TEST, True, "panic: test timed out after 10m0s"),
    ("port_in_use", FailureCategory.FLAKY_TEST, True, "Error: listen EADDRINUSE: address already in use :::3000"),
    ("db_deadlock", FailureCategory.FLAKY_TEST, True, "psycopg2.errors.DeadlockDetected: deadlock detected"),
    ("go_data_race", FailureCategory.FLAKY_TEST, True, "==================\nWARNING: DATA RACE\nWrite at 0x00c00012a080"),
    ("postgres_race", FailureCategory.FLAKY_TEST, True, "psycopg.OperationalError: connection to server at 127.0.0.1, port 5432 failed: Connection refused"),
    ("redis_race", FailureCategory.FLAKY_TEST, True, "redis.exceptions.ConnectionError: Error 111 connecting to localhost:6379. Connection refused."),
    # --- Dependencies ---
    ("npm_eresolve", FailureCategory.DEPENDENCY, False, "npm error code ERESOLVE\nConflicting peer dependency: react@19.0.0"),
    ("pnpm_lockfile", FailureCategory.DEPENDENCY, False, "ERR_PNPM_OUTDATED_LOCKFILE Cannot install with frozen-lockfile"),
    ("pip_conflict", FailureCategory.DEPENDENCY, False, "ERROR: ResolutionImpossible: conflicting dependencies"),
    ("pip_wheel", FailureCategory.DEPENDENCY, False, "ERROR: Could not build wheels for cryptography"),
    ("maven_missing", FailureCategory.DEPENDENCY, False, "Could not resolve dependencies for project com.example:api:jar:1.0"),
    ("nuget_missing", FailureCategory.DEPENDENCY, False, "error NU1101: Unable to find package Foo.Bar. No packages exist with this id"),
    ("bundler_conflict", FailureCategory.DEPENDENCY, False, "Bundler::VersionConflict: rack version conflict"),
    ("composer_lock", FailureCategory.DEPENDENCY, False, "Your requirements could not be resolved to an installable set of packages."),
    # --- Configuration ---
    ("auth_401", FailureCategory.CONFIGURATION, False, "npm error code E401\n401 Unauthorized - Bad credentials"),
    ("gh_403_perm", FailureCategory.CONFIGURATION, False, "HttpError: Resource not accessible by integration (403 Forbidden)"),
    ("missing_env", FailureCategory.CONFIGURATION, False, "Missing required environment variable STRIPE_API_KEY"),
    ("terraform_lock", FailureCategory.CONFIGURATION, True, "Error: Error acquiring the state lock\nConditionalCheckFailedException: Lock Info:"),
    ("helm_template", FailureCategory.CONFIGURATION, False, "Error: UPGRADE FAILED: template: app/templates/deploy.yaml: nil pointer evaluating"),
    ("dockerfile_copy", FailureCategory.CONFIGURATION, False, "COPY failed: file not found in build context or excluded by .dockerignore"),
    # --- Security ---
    ("trivy_cve", FailureCategory.SECURITY, False, "trivy image app:1.0\nTotal: 3 (HIGH: 1, CRITICAL: 2)"),
    ("gitleaks_hit", FailureCategory.SECURITY, False, "WRN leaks found: 1 (generic-api-key detected)"),
    # --- Code Defects ---
    ("ts_compile", FailureCategory.CODE_DEFECT, False, "src/index.ts(14,5): error TS2322: Type 'string' is not assignable to type 'number'."),
    ("py_import", FailureCategory.CODE_DEFECT, False, "ModuleNotFoundError: No module named 'nonexistent_module'"),
    ("rust_compile", FailureCategory.CODE_DEFECT, False, "error[E0382]: borrow of moved value: `payload`"),
    ("dotnet_compile", FailureCategory.CODE_DEFECT, False, "Program.cs(18,22): error CS1002: ; expected"),
    ("vite_bundle", FailureCategory.CODE_DEFECT, False, "[vite]: Rollup failed to resolve import './MissingCard'"),
    ("pytest_assert", FailureCategory.CODE_DEFECT, False, "FAILED tests/test_math.py::test_add - AssertionError: assert 3 == 4"),
    # --- Edge Cases: Multi-Error & Unknown (zero false-positive retry_safe!) ---
    (
        "multi_error_conservative_retry",
        FailureCategory.INFRASTRUCTURE,
        False,  # Secondary TS error must force retry_safe=False!
        "toomanyrequests: You have reached your pull rate limit\nsrc/app.ts(10,3): error TS2322: Type 'string' is not assignable to type 'number'.",
    ),
    ("unknown_proprietary_exit", FailureCategory.UNKNOWN, False, "proprietary-tool exited unexpectedly with internal code Z-9182"),
    ("empty_malformed_log", FailureCategory.UNKNOWN, False, "   \n\x00\x1b[0m   "),
]


def main() -> int:
    latencies_ms: list[float] = []
    cat_hits = 0
    retry_hits = 0
    per_cat_total: Counter[str] = Counter()
    per_cat_hits: Counter[str] = Counter()

    for name, expected_cat, expected_retry, log in BENCHMARK_CASES:
        t0 = time.perf_counter()
        rep = analyze_log(log, job_name=name)
        dt_ms = (time.perf_counter() - t0) * 1000.0
        latencies_ms.append(dt_ms)

        per_cat_total[expected_cat.value] += 1
        cat_ok = rep.category == expected_cat
        retry_ok = rep.retry_safe == expected_retry
        if cat_ok:
            cat_hits += 1
            per_cat_hits[expected_cat.value] += 1
        if retry_ok:
            retry_hits += 1
        if not (cat_ok and retry_ok):
            print(
                f"MISMATCH [{name}]: got ({rep.category.value}, retry={rep.retry_safe}) "
                f"expected ({expected_cat.value}, retry={expected_retry})"
            )

    # Large log stress check (10,000 lines)
    huge_log = "\n".join(f"2026-12-18T00:00:00Z step line {i}" for i in range(10000)) + "\nNo space left on device"
    t_huge = time.perf_counter()
    huge_rep = analyze_log(huge_log, job_name="large-log")
    huge_ms = (time.perf_counter() - t_huge) * 1000.0
    assert huge_rep.category == FailureCategory.INFRASTRUCTURE and huge_rep.log_line_count == 10001

    total = len(BENCHMARK_CASES)
    lat_sorted = sorted(latencies_ms)
    p50 = statistics.median(lat_sorted)
    p95 = lat_sorted[int(len(lat_sorted) * 0.95)]
    p99 = lat_sorted[-1]

    print("=" * 68)
    print(f"FailRadar Deterministic Benchmark ({total} diverse CI failure cases)")
    print("=" * 68)
    print(f"Category Accuracy      : {cat_hits}/{total} ({(cat_hits / total) * 100:.1f}%)")
    print(f"Retry-Safe Precision   : {retry_hits}/{total} ({(retry_hits / total) * 100:.1f}%)")
    print(f"Latency p50 / p95 / p99: {p50:.2f}ms / {p95:.2f}ms / {p99:.2f}ms")
    print(f"10,000-Line Stress Log : {huge_ms:.2f}ms ({huge_rep.category.value})")
    print("-" * 68)
    for cat, tot in sorted(per_cat_total.items()):
        print(f"  {cat:<16}: {per_cat_hits[cat]}/{tot}")
    print("=" * 68)
    return 0 if cat_hits == total and retry_hits == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
