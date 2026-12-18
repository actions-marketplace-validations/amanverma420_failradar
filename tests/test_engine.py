"""Unit tests for FailRadar's open-source failure intelligence engine."""

from failradar.core.analyzer import analyze_log
from failradar.core.models import FailureCategory, HistoricalContext
from failradar.core.normalizer import canonicalize_for_fingerprint


def test_normalizer_strips_ansi_and_volatile_tokens():
    line_a = "\x1b[31m2026-12-18T05:11:05.123Z Error at 10.0.4.12:5432 req=550e8400-e29b-41d4-a716-446655440000 in 124ms\x1b[0m"
    line_b = "2026-12-19T14:22:01.999Z Error at 192.168.1.9:6379 req=11111111-2222-3333-4444-555555555555 in 980ms"
    assert canonicalize_for_fingerprint(line_a) == canonicalize_for_fingerprint(line_b)


def test_docker_rate_limit_classified_as_retry_safe_infra():
    log = """
    2026-12-18T05:11:05Z #4 ERROR: failed to copy: 429 Too Many Requests
    2026-12-18T05:11:05Z ##[error]toomanyrequests: You have reached your pull rate limit.
    Process completed with exit code 1.
    """
    report = analyze_log(log, job_name="docker-build", provider="github_actions")
    assert report.category == FailureCategory.INFRASTRUCTURE
    assert report.retry_safe is True
    assert report.confidence >= 0.9
    assert report.exit_code == 1
    assert report.fingerprint.startswith("fp_")


def test_oom_killed_detected_via_exit_137_and_heap_message():
    log = """
    FATAL ERROR: Reached heap limit Allocation failed - JavaScript heap out of memory
    Process completed with exit code 137
    """
    report = analyze_log(log, job_name="build-web")
    assert report.category == FailureCategory.INFRASTRUCTURE
    assert report.subcategory == "out_of_memory"
    assert report.retry_safe is False
    assert report.exit_code == 137


def test_playwright_timeout_detected_as_flaky_and_extracts_test():
    log = """
    FAIL src/e2e/checkout.spec.ts
    Error: locator.click: Timeout 30000ms exceeded.
      - waiting for locator('[data-testid="pay-btn"]')
    """
    report = analyze_log(log, job_name="e2e")
    assert report.category == FailureCategory.FLAKY_TEST
    assert report.retry_safe is True
    assert report.is_flaky is True
    assert "src/e2e/checkout.spec.ts" in report.failing_tests


def test_typescript_compile_error_is_code_defect_not_retry_safe():
    log = """
    src/billing.ts(42,10): error TS2322: Type 'string' is not assignable to type 'number'.
    Process completed with exit code 2
    """
    report = analyze_log(log, job_name="typecheck")
    assert report.category == FailureCategory.CODE_DEFECT
    assert report.retry_safe is False
    assert report.owner_team == "Application Dev"


def test_npm_eresolve_detected_as_dependency_failure():
    log = """
    npm error code ERESOLVE
    npm error Conflicting peer dependency: react@19.0.0
    """
    report = analyze_log(log)
    assert report.category == FailureCategory.DEPENDENCY
    assert report.retry_safe is False


def test_auth_401_detected_as_configuration():
    log = """
    npm error code E401
    401 Unauthorized - Bad credentials
    """
    report = analyze_log(log)
    assert report.category == FailureCategory.CONFIGURATION
    assert report.retry_safe is False


def test_security_trivy_gate_detected():
    log = """
    trivy image --exit-code 1 --severity CRITICAL app:latest
    Total: 2 (HIGH: 0, CRITICAL: 2)
    """
    report = analyze_log(log)
    assert report.category == FailureCategory.SECURITY
    assert report.owner_team == "Security / AppSec"


def test_historical_flakiness_upgrades_intermittent_test_defect():
    log = """
    FAILED tests/test_checkout.py::test_race_condition - AssertionError: assert 1 == 2
    """
    history = HistoricalContext(
        similar_failure_count=4,
        similar_run_ids=["gh-100", "gh-104", "gh-109", "gh-112"],
        seen_across_commits=4,
        pass_fail_flips=3,
        total_recent_runs_for_test=10,
    )
    report = analyze_log(log, history=history)
    assert report.category == FailureCategory.FLAKY_TEST
    assert report.is_flaky is True
    assert report.retry_safe is True
    assert report.similar_failures_count == 4


def test_fingerprint_stability_across_two_different_runs():
    log_1 = "2026-12-18T01:00:00Z FAILED tests/test_api.py::test_create - ConnectionRefusedError: [Errno 111] 127.0.0.1:5432"
    log_2 = "2026-12-19T19:44:12Z FAILED tests/test_api.py::test_create - ConnectionRefusedError: [Errno 111] 10.0.2.8:5432"
    r1 = analyze_log(log_1)
    r2 = analyze_log(log_2)
    assert r1.fingerprint == r2.fingerprint


def test_pr_markdown_contains_key_sections():
    report = analyze_log("toomanyrequests: You have reached your pull rate limit")
    md = report.to_pr_markdown(provider="GitHub Actions", job_name="docker-build", run_url="https://github.com/org/repo/actions/runs/1")
    assert "FailRadar CI Triage" in md
    assert "docker-build" in md
    assert "YES - Safe to retry" in md
    assert "Recommended Next Steps" in md


def test_expanded_rules_cloud_terraform_dotnet_frontend():
    # Cloud throttling
    r_aws = analyze_log("An error occurred (ThrottlingException) when calling CreateStack: Rate exceeded")
    assert r_aws.category == FailureCategory.INFRASTRUCTURE
    assert r_aws.retry_safe is True

    # Terraform state lock
    r_tf = analyze_log("Error: Error acquiring the state lock\nConditionalCheckFailedException: Lock Info:")
    assert r_tf.category == FailureCategory.CONFIGURATION
    assert r_tf.subcategory == "terraform_iac_error"

    # .NET C# compiler error
    r_cs = analyze_log("Services/Billing.cs(42,10): error CS1002: ; expected")
    assert r_cs.category == FailureCategory.CODE_DEFECT

    # Frontend Vite/Webpack bundler error
    r_fe = analyze_log("Module not found: Error: Can't resolve './InvoiceCard' in '/src/pages'")
    assert r_fe.category == FailureCategory.CODE_DEFECT
    assert r_fe.subcategory == "frontend_bundle_error"


def test_llm_secret_redaction_and_fallback_payload_application():
    from failradar.core.llm_fallback import _apply_llm_payload, redact_secrets

    dirty = "Authorization: ghp_1234567890abcdefghijklmno AWS=AKIAIOSFODNN7EXAMPLE api_key=supersecret99"
    clean = redact_secrets(dirty)
    assert "ghp_" not in clean
    assert "AKIAIOSFODNN7EXAMPLE" not in clean
    assert "supersecret99" not in clean

    unknown_rep = analyze_log("custom internal frobnicator failed with code Z99")
    assert unknown_rep.category == FailureCategory.UNKNOWN
    enriched = _apply_llm_payload(
        unknown_rep,
        {
            "category": "infrastructure",
            "subcategory": "internal_queue_timeout",
            "root_cause": "Internal job queue timed out",
            "summary": "Custom worker queue timed out transiently.",
            "confidence": 0.84,
            "retry_safe": True,
            "retry_reason": "Transient queue saturation",
            "owner_team": "Platform / SRE",
            "suggested_actions": ["Retry the build job", "Check queue worker autoscale"],
        },
        "openai",
    )
    assert enriched.category == FailureCategory.INFRASTRUCTURE
    assert enriched.retry_safe is True
    assert enriched.rule_id == "llm_fallback_openai"
    assert enriched.metadata["llm_enriched"] is True


def test_python_jupyter_nameerror_and_js_java_runtime_exceptions():
    nb_log = """---------------------------------------------------------------------------
NameError                                 Traceback (most recent call last)
Cell In[13], line 8
      7 print(response.json)
----> 8 print(resp)

NameError: name 'resp' is not defined"""
    rep = analyze_log(nb_log, job_name="notebook")
    assert rep.category == FailureCategory.CODE_DEFECT
    assert rep.subcategory == "python_runtime_exception"
    assert rep.retry_safe is False
    assert rep.confidence >= 0.90

    js_rep = analyze_log("ReferenceError: myVar is not defined\n    at app.js:12:5")
    assert js_rep.category == FailureCategory.CODE_DEFECT
    assert js_rep.retry_safe is False

    java_rep = analyze_log("Exception in thread \"main\" java.lang.NullPointerException: Cannot invoke")
    assert java_rep.category == FailureCategory.CODE_DEFECT
    assert java_rep.retry_safe is False
