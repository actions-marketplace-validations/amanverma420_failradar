"""FailRadar CLI — local open-source CI triage, SaaS ingestion, and server launcher."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import click
import httpx

from failradar import __version__
from failradar.core.analyzer import analyze_log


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
def analyze(
    log_file: str | None,
    job: str,
    repo: str,
    branch: str,
    provider: str,
    output_format: str,
    api_url: str,
    api_key: str,
) -> None:
    """Analyze a failed CI log file (or stdin) locally or push it to FailRadar SaaS."""
    if log_file:
        raw_log = Path(log_file).read_text(encoding="utf-8", errors="replace")
    elif not sys.stdin.isatty():
        raw_log = sys.stdin.read()
    else:
        raise click.UsageError("Provide a LOG_FILE path or pipe build logs via stdin.")

    if api_url and api_key:
        url = api_url.rstrip("/") + "/api/v1/failures/ingest"
        resp = httpx.post(
            url,
            headers={"X-API-Key": api_key},
            json={
                "raw_log": raw_log,
                "repo_name": repo or "local/repository",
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
        report = analyze_log(raw_log, job_name=job, provider=provider)
        analysis = report.to_dict()
        markdown = report.to_pr_markdown(provider=provider, job_name=job)

    if output_format == "json":
        click.echo(json.dumps(analysis, indent=2))
        return

    if output_format == "markdown":
        click.echo(markdown)
        return

    # Crisp terminal output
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


@cli.command()
@click.option("--host", default="0.0.0.0", help="Bind host.")
@click.option("--port", default=8000, type=int, help="Bind port.")
@click.option("--reload", is_flag=True, default=False, help="Enable auto-reload for development.")
def server(host: str, port: int, reload: bool) -> None:
    """Launch the FailRadar SaaS API & Web Dashboard server."""
    import uvicorn

    click.echo(f"Starting FailRadar SaaS Control Plane at http://{host}:{port}")
    uvicorn.run("failradar.api.app:app", host=host, port=port, reload=reload)


@cli.command()
def seed() -> None:
    """Initialize the database and seed the Acme Cloud Corp demo workspace."""
    from failradar.saas.database import SessionLocal, init_db
    from failradar.saas.seed import DEMO_API_KEY, DEMO_EMAIL, DEMO_PASSWORD, seed_demo_data

    init_db()
    db = SessionLocal()
    try:
        created = seed_demo_data(db)
        if created:
            click.echo("Seeded Acme Cloud Corp demo workspace!")
        else:
            click.echo("Demo workspace already exists.")
        click.echo(f"  Dashboard Login : {DEMO_EMAIL} / {DEMO_PASSWORD}")
        click.echo(f"  Demo API Key    : {DEMO_API_KEY}")
    finally:
        db.close()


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


if __name__ == "__main__":
    cli()
