"""FailRadar CLI — local open-source CI triage, SaaS ingestion, and server launcher."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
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
@click.option("--format", "output_format", type=click.Choice(["text", "json", "markdown", "prompt"]), default="text")
@click.option("--api-url", envvar="FAILRADAR_API_URL", default="", help="FailRadar SaaS URL to persist failure.")
@click.option("--api-key", envvar="FAILRADAR_API_KEY", default="", help="FailRadar API key (fr_live_...).")
@click.option(
    "--ai-prompt",
    is_flag=True,
    default=False,
    help="Append a copy-ready Cursor/Claude/Copilot fix prompt to text output.",
)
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
    ai_prompt: bool,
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
    elif output_format == "prompt":
        click.echo(analysis.get("ai_fix_prompt", ""))
    else:
        _echo_triage_report(job, analysis, show_ai_prompt=ai_prompt)

    if strict_exit:
        if analysis["category"] == "security":
            raise SystemExit(3)
        if not analysis["retry_safe"]:
            raise SystemExit(2)


def _echo_triage_report(job: str, analysis: dict, *, show_ai_prompt: bool = False) -> None:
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
    if show_ai_prompt and analysis.get("ai_fix_prompt"):
        click.echo("\n--- AI Fix Prompt (copy into Cursor / Claude / Copilot) ---")
        click.echo(analysis["ai_fix_prompt"])
    click.echo("=" * 68)


def _detect_git_repo_and_branch() -> tuple[str, str]:
    """Infer owner/repo and current git branch from the local working tree."""
    repo = ""
    branch = ""
    try:
        remote = subprocess.check_output(
            ["git", "config", "--get", "remote.origin.url"],
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
        m = re.search(r"github\.com[:/]([^/]+/[^/\s]+?)(?:\.git)?$", remote)
        if m:
            repo = m.group(1)
    except Exception:
        pass
    try:
        branch = subprocess.check_output(
            ["git", "rev-parse", "--abbrev-ref", "HEAD"],
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
    except Exception:
        pass
    return repo, branch


@cli.command("watch")
@click.option("--repo", default="", help="GitHub repository (owner/repo). Auto-detected from git remote if omitted.")
@click.option("--branch", default="", help="Git branch to watch. Auto-detected from current git branch if omitted.")
@click.option("--run-id", default="", help="Specific GitHub Actions workflow run ID to inspect.")
@click.option("--token", envvar="GITHUB_TOKEN", default="", help="GitHub token (falls back to GITHUB_TOKEN env var).")
@click.option("--interval", default=10, type=int, help="Polling interval in seconds while run is in progress.")
@click.option("--once", is_flag=True, default=False, help="Inspect latest run immediately without polling.")
@click.option("--ai-prompt", is_flag=True, default=True, help="Print copy-ready AI Fix Prompt on failure.")
@click.option("--api-url", envvar="FAILRADAR_API_URL", default="", help="Optional FailRadar SaaS URL to persist failure.")
@click.option("--api-key", envvar="FAILRADAR_API_KEY", default="", help="Optional FailRadar API key (fr_live_...).")
@click.option("--github-api", default="https://api.github.com", help="GitHub REST API base URL.")
def watch_cmd(
    repo: str,
    branch: str,
    run_id: str,
    token: str,
    interval: int,
    once: bool,
    ai_prompt: bool,
    api_url: str,
    api_key: str,
    github_api: str,
) -> None:
    """Watch the current branch's GitHub Actions run and diagnose failed jobs right in your terminal."""
    detected_repo, detected_branch = _detect_git_repo_and_branch()
    repo = (repo or detected_repo).strip()
    branch = (branch or detected_branch or "main").strip()
    if not repo or "/" not in repo:
        raise click.UsageError("Could not detect GitHub repo from git remote. Pass --repo owner/repo.")

    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "FailRadar-CLI/2.3",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    api_base = github_api.rstrip("/")
    click.echo(f"FailRadar watch :: {repo} (branch: {branch})")

    with httpx.Client(timeout=20.0, follow_redirects=True) as client:
        run_obj: dict | None = None
        while True:
            if run_id:
                r = client.get(f"{api_base}/repos/{repo}/actions/runs/{run_id}", headers=headers)
                if r.status_code >= 400:
                    raise click.ClickException(f"GitHub API error ({r.status_code}): {r.text[:200]}")
                run_obj = r.json()
            else:
                r = client.get(
                    f"{api_base}/repos/{repo}/actions/runs",
                    params={"branch": branch, "per_page": 5},
                    headers=headers,
                )
                if r.status_code >= 400:
                    hint = " Set GITHUB_TOKEN for private repos." if r.status_code in (401, 403, 404) else ""
                    raise click.ClickException(f"GitHub API error ({r.status_code}): {r.text[:200]}{hint}")
                runs = r.json().get("workflow_runs") or []
                if not runs:
                    click.echo(f"No workflow runs found for {repo} on branch '{branch}'.")
                    return
                run_obj = runs[0]
                run_id = str(run_obj["id"])

            status = (run_obj.get("status") or "").lower()
            conclusion = (run_obj.get("conclusion") or "").lower()
            wf_name = run_obj.get("name") or "workflow"
            click.echo(f"Run #{run_id} ({wf_name}) — status={status} conclusion={conclusion or 'pending'}")

            if status == "completed" or once:
                break
            time.sleep(max(3, interval))

        if (run_obj.get("conclusion") or "").lower() == "success":
            click.echo(f"CI passed cleanly! ({run_obj.get('html_url', '')})")
            return

        if (run_obj.get("status") or "").lower() != "completed":
            click.echo("Run is still in progress (use without --once to keep watching).")
            return

        jobs_resp = client.get(
            f"{api_base}/repos/{repo}/actions/runs/{run_id}/jobs",
            params={"per_page": 100},
            headers=headers,
        )
        if jobs_resp.status_code >= 400:
            raise click.ClickException(f"Could not fetch jobs ({jobs_resp.status_code}): {jobs_resp.text[:200]}")

        jobs = jobs_resp.json().get("jobs") or []
        failed_jobs = [j for j in jobs if (j.get("conclusion") or "").lower() in ("failure", "timed_out")]
        if not failed_jobs:
            click.echo(f"Run ended with conclusion '{run_obj.get('conclusion')}' and no failed jobs.")
            return

        cfg, repo_rules = load_repo_config()
        analyzer = FailureAnalyzer(custom_rules=repo_rules) if repo_rules else FailureAnalyzer()

        for job in failed_jobs[:5]:
            jname = str(job.get("name") or "ci-job")
            jid = str(job.get("id") or "")
            log_resp = client.get(f"{api_base}/repos/{repo}/actions/jobs/{jid}/logs", headers=headers)
            if log_resp.status_code == 200 and log_resp.text.strip():
                raw_log = log_resp.text
            else:
                failed_steps = [
                    s.get("name", "step")
                    for s in (job.get("steps") or [])
                    if (s.get("conclusion") or "").lower() in ("failure", "timed_out")
                ]
                raw_log = (
                    f"##[error] Job '{jname}' failed in step(s): {', '.join(failed_steps) or 'unknown'} "
                    f"(HTTP {log_resp.status_code} downloading logs; set GITHUB_TOKEN with actions:read)."
                )

            if api_url and api_key:
                ingest_r = client.post(
                    api_url.rstrip("/") + "/api/v1/failures/ingest",
                    headers={"X-API-Key": api_key},
                    json={
                        "raw_log": raw_log,
                        "repo_name": repo,
                        "provider": "github_actions",
                        "run_id": run_id,
                        "job_id": jid,
                        "job_name": jname,
                        "branch": branch,
                        "commit_sha": run_obj.get("head_sha") or "",
                        "run_url": job.get("html_url") or run_obj.get("html_url") or "",
                        "persist": True,
                    },
                )
                if ingest_r.status_code in (200, 201):
                    analysis = ingest_r.json()["analysis"]
                else:
                    rep = analyzer.analyze(raw_log, job_name=jname, provider="github_actions")
                    rep.metadata["repo_name"] = repo
                    analysis = rep.to_dict()
            else:
                rep = analyzer.analyze(raw_log, job_name=jname, provider="github_actions")
                rep.metadata["repo_name"] = repo
                analysis = rep.to_dict()

            _echo_triage_report(jname, analysis, show_ai_prompt=ai_prompt)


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
    """Generate a zero-config GitHub Actions workflow integrating FailRadar."""
    workflow = """name: CI with FailRadar Triage

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  actions: read
  pull-requests: write

jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run Tests
        run: pytest -q

  failradar-triage:
    needs: [test]
    if: failure()
    runs-on: ubuntu-latest
    steps:
      - name: FailRadar Failure Triage
        uses: amanverma420/failradar@main
        with:
          api-url: ${{ vars.FAILRADAR_API_URL }}
          api-key: ${{ secrets.FAILRADAR_API_KEY }}
          post-pr-comment: "true"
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
