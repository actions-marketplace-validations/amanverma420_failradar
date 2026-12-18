"""FailRadar CLI — local open-source CI triage, SaaS ingestion, and server launcher."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import click
import httpx

from failradar import __version__
from failradar.core.analyzer import FailureAnalyzer
from failradar.core.repo_config import load_repo_config


@click.group()
@click.version_option(version=__version__, prog_name="failradar")
def cli() -> None:
    """FailRadar — Universal CI/CD Failure Intelligence & Auto-Triage CLI."""


@cli.command()
@click.argument("log_file", required=False, type=click.Path(exists=True, dir_okay=False))
@click.option("--job", default="ci-build", help="CI job name for report context.")
@click.option("--repo", default="", help="Repository name (e.g. org/repo) when pushing to SaaS.")
@click.option("--branch", default="main", help="Git branch name.")
@click.option("--provider", default="github_actions", help="CI provider (github_actions, gitlab_ci, jenkins, generic).")
@click.option("--format", "output_format", type=click.Choice(["text", "json", "markdown"]), default="text")
@click.option("--api-url", envvar="FAILRADAR_API_URL", default="", help="FailRadar SaaS URL to persist failure.")
@click.option("--api-key", envvar="FAILRADAR_API_KEY", default="", help="FailRadar API key (fr_live_...).")
@click.option(
    "--strict-exit",
    is_flag=True,
    default=False,
    help="Exit 0 if retry-safe, 2 if fix required, 3 if security block (for CI automation).",
)
def analyze(
    log_file: str | None,
    job: str,
    repo: str,
    branch: str,
    provider: str,
    output_format: str,
    api_url: str,
    api_key: str,
    strict_exit: bool,
) -> None:
    """Analyze a failed CI log file (or stdin) locally or push it to FailRadar SaaS."""
    if log_file:
        raw_log = Path(log_file).read_text(encoding="utf-8", errors="replace")
    elif not sys.stdin.isatty():
        raw_log = sys.stdin.read()
    else:
        raise click.UsageError("Provide a LOG_FILE path or pipe build logs via stdin.")

    cfg, repo_rules = load_repo_config()
    if job == "ci-build" and cfg.get("default_job"):
        job = str(cfg["default_job"])
    if provider == "github_actions" and cfg.get("provider"):
        provider = str(cfg["provider"])

    if api_url and api_key:
        url = api_url.rstrip("/") + "/api/v1/failures/ingest"
        resp = httpx.post(
            url,
            headers={"X-API-Key": api_key},
            json={
                "raw_log": raw_log,
                "repo_name": repo or cfg.get("repo") or "local/repository",
                "provider": provider,
                "job_name": job,
                "branch": branch,
                "persist": True,
            },
            timeout=20.0,
        )
        if resp.status_code >= 400:
            raise click.ClickException(f"FailRadar SaaS API error ({resp.status_code}): {resp.text}")
        data = resp.json()
        analysis = data["analysis"]
        markdown = data["pr_markdown"]
    else:
        analyzer = FailureAnalyzer(custom_rules=repo_rules) if repo_rules else FailureAnalyzer()
        report = analyzer.analyze(raw_log, job_name=job, provider=provider)
        analysis = report.to_dict()
        markdown = report.to_pr_markdown(provider=provider, job_name=job)

    if output_format == "json":
        click.echo(json.dumps(analysis, indent=2))
    elif output_format == "markdown":
        click.echo(markdown)
    else:
        conf = int(round(analysis["confidence"] * 100))
        retry_str = "YES (safe to retry)" if analysis["retry_safe"] else "NO (fix required)"
        click.echo("=" * 68)
        click.echo(f"FailRadar Triage :: {job}")
        click.echo("=" * 68)
        click.echo(f"Classification : {analysis['category'].upper()} / {analysis['subcategory']} ({conf}% confidence)")
        click.echo(f"Root Cause     : {analysis['root_cause']}")
        click.echo(f"Retry Safe?    : {retry_str} — {analysis['retry_reason']}")
        click.echo(f"Owner Team     : {analysis['owner_team']}")
        click.echo(f"Fingerprint    : {analysis['fingerprint']}")
        if analysis.get("secondary_findings"):
            click.echo(f"Other Signals  : {len(analysis['secondary_findings'])} secondary finding(s) detected")
        if analysis.get("failing_tests"):
            click.echo(f"Failing Tests  : {', '.join(analysis['failing_tests'][:5])}")
        if analysis.get("similar_failures_count", 0) > 0:
            click.echo(f"History        : Seen {analysis['similar_failures_count']} time(s) previously")
        click.echo("\nRecommended Next Steps:")
        for idx, act in enumerate(analysis.get("suggested_actions", []), 1):
            click.echo(f"  {idx}. {act}")
        if analysis.get("evidence"):
            click.echo("\nKey Log Evidence:")
            for ev in analysis["evidence"][:6]:
                prefix = ">>>" if ev.get("highlight") else "   "
                click.echo(f"  {prefix} L{ev['line_number']}: {ev['content']}")
        click.echo("=" * 68)

    if strict_exit:
        if analysis["category"] == "security":
            raise SystemExit(3)
        if not analysis["retry_safe"]:
            raise SystemExit(2)


@cli.command()
@click.option("--host", default="0.0.0.0", help="Bind host.")
@click.option("--port", default=8000, type=int, help="Bind port.")
@click.option("--reload", is_flag=True, default=False, help="Enable auto-reload for development.")
def server(host: str, port: int, reload: bool) -> None:
    """Launch the FailRadar SaaS API & Web Dashboard server."""
    import uvicorn

    click.echo(f"Starting FailRadar SaaS Control Plane at http://{host}:{port}")
    uvicorn.run("failradar.api.app:app", host=host, port=port, reload=reload)


@cli.command("init-action")
@click.option("--output", default=".github/workflows/failradar.yml", help="Workflow file path to create.")
def init_action(output: str) -> None:
    """Generate a starter GitHub Actions workflow integrating FailRadar."""
    workflow = """name: CI with FailRadar Triage

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  pull-requests: write

jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run Tests (capture log)
        id: tests
        continue-on-error: true
        run: |
          set -o pipefail
          pytest -q 2>&1 | tee ci-build.log

      - name: FailRadar Failure Triage
        if: steps.tests.outcome == 'failure'
        uses: ./action
        with:
          log-file: ci-build.log
          api-url: ${{ vars.FAILRADAR_API_URL }}
          api-key: ${{ secrets.FAILRADAR_API_KEY }}
          post-pr-comment: "true"

      - name: Preserve Failure Exit Status
        if: steps.tests.outcome == 'failure'
        run: exit 1
"""
    target = Path(output)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(workflow, encoding="utf-8")
    click.echo(f"Created {target}")


@cli.command("send-weekly-digest")
@click.option("--days", default=7, type=int, help="Lookback window in days (default: 7).")
def send_weekly_digest(days: int) -> None:
    """Dispatch weekly Executive ROI Digests to all organizations with active Slack/Webhook alerts."""
    import asyncio

    from sqlalchemy import select

    from failradar.saas.database import SessionLocal, init_db
    from failradar.saas.models import Organization
    from failradar.saas.service import send_roi_digest_notifications

    init_db()
    db = SessionLocal()
    try:
        orgs = db.scalars(select(Organization)).all()
        total_sent = 0
        for org in orgs:
            res = asyncio.run(send_roi_digest_notifications(db, org, days=days))
            click.echo(
                f"[{org.slug}] {res['digest']['subject']} -> delivered {res['delivered']}/{res['targets_attempted']}"
            )
            total_sent += res["delivered"]
        click.echo(f"Done. Dispatched {total_sent} digest notification(s) across {len(orgs)} organization(s).")
    finally:
        db.close()


@cli.command("junit")
@click.argument("xml_file", type=click.Path(exists=True, dir_okay=False))
@click.option("--repo", default="local/repository", help="Repository name (e.g. owner/repo).")
@click.option("--branch", default="main", help="Git branch name.")
@click.option("--sha", default="", help="Git commit SHA.")
@click.option("--job", default="tests", help="CI job name.")
@click.option("--api-url", envvar="FAILRADAR_API_URL", default="", help="FailRadar SaaS URL to upload report.")
@click.option("--api-key", envvar="FAILRADAR_API_KEY", default="", help="FailRadar API key.")
def junit_cmd(
    xml_file: str,
    repo: str,
    branch: str,
    sha: str,
    job: str,
    api_url: str,
    api_key: str,
) -> None:
    """Parse a JUnit XML report locally or upload pass/fail results to FailRadar SaaS."""
    from failradar.core.junit import parse_junit_xml

    xml_content = Path(xml_file).read_text(encoding="utf-8", errors="replace")
    if api_url and api_key:
        resp = httpx.post(
            api_url.rstrip("/") + "/api/v1/reports/junit",
            headers={"X-API-Key": api_key},
            json={
                "xml_content": xml_content,
                "repo_name": repo,
                "branch": branch,
                "commit_sha": sha,
                "job_name": job,
            },
            timeout=25.0,
        )
        if resp.status_code >= 400:
            raise click.ClickException(f"FailRadar JUnit API error ({resp.status_code}): {resp.text}")
        data = resp.json()
        click.echo(
            f"Uploaded JUnit report: {data['total_tests']} tests "
            f"({data['passed']} passed, {data['failed']} failed, {data['skipped']} skipped)"
        )
        return

    cases = parse_junit_xml(xml_content)
    passed = sum(1 for c in cases if c.status == "passed")
    failed = sum(1 for c in cases if c.status in ("failed", "error"))
    skipped = sum(1 for c in cases if c.status == "skipped")
    click.echo(f"Parsed {len(cases)} test cases: {passed} passed, {failed} failed, {skipped} skipped")
    for c in cases:
        if c.status in ("failed", "error"):
            click.echo(f"  FAILED {c.test_id} ({c.duration_seconds:.2f}s)")


@cli.command("purge-retention")
def purge_retention_cmd() -> None:
    """Enforce subscription data retention windows across all organizations."""
    from sqlalchemy import select

    from failradar.saas.database import SessionLocal, init_db
    from failradar.saas.models import Organization
    from failradar.saas.v2_service import purge_org_expired_data

    init_db()
    db = SessionLocal()
    try:
        orgs = db.scalars(select(Organization)).all()
        total_f = 0
        total_t = 0
        for org in orgs:
            res = purge_org_expired_data(db, org)
            total_f += res["failures_deleted"]
            total_t += res["test_executions_deleted"]
            click.echo(
                f"[{org.slug}] retention={res['retention_days']}d -> "
                f"deleted {res['failures_deleted']} failures, {res['test_executions_deleted']} test runs"
            )
        click.echo(f"Retention purge complete: {total_f} failures, {total_t} test executions removed.")
    finally:
        db.close()


@cli.command("replay")
@click.argument("directory", type=click.Path(exists=True, file_okay=False, dir_okay=True))
@click.option("--format", "output_format", type=click.Choice(["text", "json"]), default="text")
@click.option("--config", "config_path", default="", help="Optional path to .failradar.yml/.json directory")
def replay_cmd(directory: str, output_format: str, config_path: str) -> None:
    """Replay and classify all local .log/.txt CI files inside a directory."""
    from failradar.core.repo_config import load_repo_config

    base = Path(directory)
    cfg_dir = Path(config_path).parent if (config_path and Path(config_path).is_file()) else (Path(config_path) if config_path else base)
    _cfg_data, custom_rules = load_repo_config(cfg_dir)
    analyzer = FailureAnalyzer(custom_rules=custom_rules) if custom_rules else FailureAnalyzer()
    log_files = sorted([p for p in base.rglob("*") if p.is_file() and p.suffix.lower() in (".log", ".txt")])
    if not log_files:
        click.echo(f"No .log or .txt files found in {base}")
        return

    results = []
    for p in log_files:
        raw = p.read_text(encoding="utf-8", errors="replace")
        rep = analyzer.analyze(raw, job_name=p.stem)
        results.append(
            {
                "file": str(p.relative_to(base)),
                "category": rep.category.value,
                "subcategory": rep.subcategory,
                "root_cause": rep.root_cause,
                "retry_safe": rep.retry_safe,
                "confidence": round(rep.confidence, 3),
                "fingerprint": rep.fingerprint,
            }
        )

    if output_format == "json":
        click.echo(json.dumps({"count": len(results), "results": results}, indent=2))
        return

    for item in results:
        retry_lbl = "RETRY-SAFE" if item["retry_safe"] else "FIX-REQ"
        click.echo(f"[{item['category']:14s}] [{retry_lbl:10s}] {item['file']} -> {item['root_cause']}")


@cli.command("validate-config")
@click.option("--config", "config_path", default="", help="Path to .failradar.yml or .failradar.json")
def validate_config_cmd(config_path: str) -> None:
    """Validate repository .failradar.yml / .failradar.json custom rules and regex safety."""
    from failradar.core.repo_config import load_repo_config
    from failradar.saas.security import validate_safe_regex

    target = Path(config_path) if config_path else Path.cwd()
    cfg_dir = target.parent if target.is_file() else target
    cfg_data, custom_rules = load_repo_config(cfg_dir)
    if not cfg_data and not custom_rules:
        click.echo("No .failradar.yml or .failradar.json found.")
        return
    for r in custom_rules:
        for pat in r.patterns:
            ok, err = validate_safe_regex(pat.pattern)
            if not ok:
                raise click.ClickException(f"Unsafe regex in rule '{r.rule_id}': {err}")
    click.echo(f"Valid FailRadar config ({cfg_dir}): {len(custom_rules)} custom rule(s) verified.")


if __name__ == "__main__":
    cli()
