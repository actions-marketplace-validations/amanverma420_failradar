"""Zero-dependency GitHub Action entrypoint: auto-fetches failed job logs, diagnoses root cause,
writes GitHub Step Summary, and posts an idempotent PR comment with AI Fix Prompt.

Uses ONLY the Python standard library + failradar.core so it runs reliably on any
ubuntu-latest / macos-latest / windows-latest runner without pip install overhead.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

# Allow running directly from repository checkout without pre-installing package
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from failradar.core.analyzer import analyze_log  # noqa: E402

PR_COMMENT_MARKER = "<!-- failradar-triage-comment -->"


def _http_request(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    json_body: dict[str, Any] | None = None,
    timeout: float = 20.0,
) -> tuple[int, str]:
    req_headers = dict(headers or {})
    data: bytes | None = None
    if json_body is not None:
        data = json.dumps(json_body).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read().decode("utf-8", errors="replace")
        except Exception:
            pass
        return exc.code, body
    except Exception as exc:
        return 0, str(exc)


def _github_headers(token: str) -> dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "FailRadar-Action/2.3",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _extract_pr_number() -> int | None:
    event_path = os.environ.get("GITHUB_EVENT_PATH", "")
    if event_path and Path(event_path).exists():
        try:
            data = json.loads(Path(event_path).read_text(encoding="utf-8"))
            pr = data.get("pull_request") or {}
            if pr.get("number"):
                return int(pr["number"])
            wf_run = data.get("workflow_run") or {}
            prs = wf_run.get("pull_requests") or []
            if prs and prs[0].get("number"):
                return int(prs[0]["number"])
        except Exception:
            pass
    return None


def _auto_fetch_github_logs(
    *,
    api_base: str,
    repo: str,
    run_id: str,
    current_job: str,
    token: str,
) -> tuple[str, str]:
    """Fetch failed job logs from the GitHub Actions API when no log-file is supplied.

    Returns (raw_log, resolved_job_name).
    """
    if not token or not repo or not run_id:
        return "", current_job

    headers = _github_headers(token)
    jobs_url = f"{api_base.rstrip('/')}/repos/{repo}/actions/runs/{run_id}/jobs?per_page=100"
    status, body = _http_request("GET", jobs_url, headers=headers, timeout=15.0)
    if status != 200:
        return "", current_job

    try:
        jobs = json.loads(body).get("jobs") or []
    except Exception:
        return "", current_job

    # Priority 1: completed failed/timed_out jobs (e.g. when running in a separate triage job)
    failed_jobs = [j for j in jobs if (j.get("conclusion") or "").lower() in ("failure", "timed_out")]
    # Priority 2: in-progress job that already has a failed step (e.g. running inside `if: failure()`)
    if not failed_jobs:
        failed_jobs = [
            j
            for j in jobs
            if any((s.get("conclusion") or "").lower() in ("failure", "timed_out") for s in (j.get("steps") or []))
        ]
    # Priority 3: match by current job name
    if not failed_jobs and current_job:
        failed_jobs = [j for j in jobs if j.get("name") == current_job]

    collected_logs: list[str] = []
    resolved_job = current_job
    step_summaries: list[str] = []

    for job in failed_jobs[:3]:
        job_id = job.get("id")
        jname = str(job.get("name") or current_job)
        resolved_job = jname
        failed_steps = [
            s.get("name", "unknown step")
            for s in (job.get("steps") or [])
            if (s.get("conclusion") or "").lower() in ("failure", "timed_out")
        ]
        if failed_steps:
            step_summaries.append(f"Job '{jname}' failed in step(s): {', '.join(failed_steps)}")

        if job_id:
            log_url = f"{api_base.rstrip('/')}/repos/{repo}/actions/jobs/{job_id}/logs"
            l_status, l_body = _http_request("GET", log_url, headers=headers, timeout=20.0)
            if l_status == 200 and l_body.strip():
                collected_logs.append(f"=== Job: {jname} ===\n{l_body[-60000:]}")

    if collected_logs:
        return "\n\n".join(collected_logs), resolved_job
    if step_summaries:
        return (
            "##[error] " + " | ".join(step_summaries)
            + "\nNote: Full job log was still finalizing on GitHub; run FailRadar in a separate `needs:` job or pass `log-file` for full stack trace extraction.",
            resolved_job,
        )
    return "", resolved_job


def _upsert_pr_comment(
    *,
    api_base: str,
    repo: str,
    pr_number: int,
    token: str,
    markdown_body: str,
) -> bool:
    if not token or not repo or not pr_number:
        return False
    headers = _github_headers(token)
    body_text = f"{PR_COMMENT_MARKER}\n{markdown_body}"
    comments_url = f"{api_base.rstrip('/')}/repos/{repo}/issues/{pr_number}/comments?per_page=50"

    status, resp_body = _http_request("GET", comments_url, headers=headers, timeout=15.0)
    if status == 200:
        try:
            for comment in json.loads(resp_body):
                if PR_COMMENT_MARKER in (comment.get("body") or ""):
                    patch_url = f"{api_base.rstrip('/')}/repos/{repo}/issues/comments/{comment['id']}"
                    p_status, _ = _http_request(
                        "PATCH", patch_url, headers=headers, json_body={"body": body_text}, timeout=15.0
                    )
                    return p_status in (200, 201)
        except Exception:
            pass

    c_status, _ = _http_request(
        "POST",
        f"{api_base.rstrip('/')}/repos/{repo}/issues/{pr_number}/comments",
        headers=headers,
        json_body={"body": body_text},
        timeout=15.0,
    )
    return c_status in (200, 201)


def main() -> int:
    log_file_input = os.environ.get("INPUT_LOG_FILE", "").strip()
    repo = os.environ.get("GITHUB_REPOSITORY", "unknown/repo")
    job_name = os.environ.get("GITHUB_JOB", "ci-job")
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    branch = os.environ.get("GITHUB_REF_NAME", "main")
    sha = os.environ.get("GITHUB_SHA", "")
    actor = os.environ.get("GITHUB_ACTOR", "")
    server_url = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
    github_api_url = os.environ.get("GITHUB_API_URL", "https://api.github.com")
    run_url = f"{server_url}/{repo}/actions/runs/{run_id}" if run_id else ""
    pr_number = _extract_pr_number()
    gh_token = os.environ.get("GITHUB_TOKEN", "").strip()
    include_ai_prompt = os.environ.get("INPUT_INCLUDE_AI_PROMPT", "true").lower() == "true"

    raw_log = ""
    if log_file_input:
        log_path = Path(log_file_input)
        if log_path.exists():
            raw_log = log_path.read_text(encoding="utf-8", errors="replace")
        else:
            print(f"::warning::FailRadar log-file '{log_path}' not found; attempting automatic GitHub log fetch.")

    if not raw_log.strip():
        raw_log, job_name = _auto_fetch_github_logs(
            api_base=github_api_url,
            repo=repo,
            run_id=run_id,
            current_job=job_name,
            token=gh_token,
        )

    if not raw_log.strip():
        print("::warning::FailRadar could not locate a log file or fetch failed job logs from GitHub Actions API.")
        return 0

    api_url = os.environ.get("INPUT_API_URL", "").strip()
    api_key = os.environ.get("INPUT_API_KEY", "").strip()

    analysis: dict[str, Any] | None = None
    pr_markdown = ""

    if api_url and api_key:
        status, body = _http_request(
            "POST",
            api_url.rstrip("/") + "/api/v1/failures/ingest",
            headers={"X-API-Key": api_key, "User-Agent": "FailRadar-Action/2.3"},
            json_body={
                "raw_log": raw_log,
                "repo_name": repo,
                "provider": "github_actions",
                "run_id": run_id,
                "job_name": job_name,
                "branch": branch,
                "commit_sha": sha,
                "pr_number": pr_number,
                "actor": actor,
                "run_url": run_url,
                "persist": True,
            },
            timeout=25.0,
        )
        if status in (200, 201):
            try:
                payload = json.loads(body)
                analysis = payload["analysis"]
                pr_markdown = payload["pr_markdown"]
            except Exception as exc:
                print(f"::warning::FailRadar SaaS response parse failed ({exc}); falling back to local analysis.")
        else:
            print(f"::warning::FailRadar SaaS API returned {status}; falling back to local offline analysis.")

    if analysis is None:
        report = analyze_log(raw_log, job_name=job_name, provider="github_actions")
        report.metadata["repo_name"] = repo
        analysis = report.to_dict()
        pr_markdown = report.to_pr_markdown(
            provider="GitHub Actions",
            job_name=job_name,
            run_url=run_url or None,
            include_ai_prompt=include_ai_prompt,
        )

    # Write GitHub Step Summary
    summary_file = os.environ.get("GITHUB_STEP_SUMMARY", "")
    if summary_file:
        with open(summary_file, "a", encoding="utf-8") as f:
            f.write(pr_markdown + "\n")

    # Export GitHub Action Outputs
    output_file = os.environ.get("GITHUB_OUTPUT", "")
    if output_file:
        safe_rc = str(analysis.get("root_cause", "")).replace("\n", " ").strip()
        with open(output_file, "a", encoding="utf-8") as f:
            f.write(f"category={analysis['category']}\n")
            f.write(f"retry_safe={str(analysis['retry_safe']).lower()}\n")
            f.write(f"fingerprint={analysis['fingerprint']}\n")
            f.write(f"root_cause={safe_rc}\n")

    # Optionally post idempotent PR comment
    post_comment = os.environ.get("INPUT_POST_PR_COMMENT", "true").lower() == "true"
    if post_comment and gh_token and pr_number:
        posted = _upsert_pr_comment(
            api_base=github_api_url,
            repo=repo,
            pr_number=pr_number,
            token=gh_token,
            markdown_body=pr_markdown,
        )
        if not posted:
            print("::warning::Could not post PR comment (ensure `pull-requests: write` permission is granted).")

    print(f"FailRadar Triage: [{analysis['category']}] {analysis['root_cause']} (retry_safe={analysis['retry_safe']})")

    if os.environ.get("INPUT_FAIL_ON_FIX_REQUIRED", "false").lower() == "true":
        if analysis["category"] == "security":
            return 3
        if not analysis["retry_safe"]:
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
