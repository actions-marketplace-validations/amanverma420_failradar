"""Concurrent performance & latency benchmark for FailRadar deterministic engine.

Run:
    python benchmarks/load_test.py --workers 8 --iterations 200
"""

from __future__ import annotations

import argparse
import concurrent.futures
import time

from failradar.core.analyzer import FailureAnalyzer

WORKLOAD_LOGS = [
    "2026-12-18T05:11:02Z ##[group]Docker build\nERROR: unexpected status code 429 Too Many Requests\ntoomanyrequests: You have reached your pull rate limit.\nProcess completed with exit code 1",
    "FATAL ERROR: Reached heap limit Allocation failed - JavaScript heap out of memory\nProcess completed with exit code 137",
    "FAIL src/e2e/checkout.spec.ts\nError: locator.click: Timeout 30000ms exceeded.\nProcess completed with exit code 1",
    "src/services/billing.ts(47,12): error TS2322: Type 'string' is not assignable to type 'number'.\nProcess completed with exit code 2",
    "npm error code ERESOLVE\nnpm error Conflicting peer dependency: react@19.0.0\nProcess completed with exit code 1",
    "gitleaks: 2 leaks found in commit diff\nProcess completed with exit code 1",
]


def _worker(idx: int) -> float:
    analyzer = FailureAnalyzer()
    log = WORKLOAD_LOGS[idx % len(WORKLOAD_LOGS)]
    t0 = time.perf_counter()
    rep = analyzer.analyze(log, job_name=f"job-{idx % 12}")
    assert rep.fingerprint
    return (time.perf_counter() - t0) * 1000.0


def main() -> None:
    parser = argparse.ArgumentParser(description="FailRadar concurrent engine load benchmark")
    parser.add_argument("--workers", type=int, default=8)
    parser.add_argument("--iterations", type=int, default=200)
    args = parser.parse_args()

    t_start = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
        latencies = sorted(pool.map(_worker, range(args.iterations)))
    total_sec = time.perf_counter() - t_start

    n = len(latencies)
    p50 = latencies[int(n * 0.50)]
    p95 = latencies[min(n - 1, int(n * 0.95))]
    p99 = latencies[min(n - 1, int(n * 0.99))]
    rps = n / total_sec if total_sec > 0 else 0.0

    print("=" * 64)
    print(f"FailRadar Concurrent Load Benchmark ({args.workers} workers, {n} runs)")
    print("=" * 64)
    print(f"Throughput        : {rps:.1f} analyses/sec")
    print(f"Latency p50/p95/99: {p50:.2f}ms / {p95:.2f}ms / {p99:.2f}ms")
    print(f"Total wall time   : {total_sec:.2f}s")
    print("=" * 64)


if __name__ == "__main__":
    main()
