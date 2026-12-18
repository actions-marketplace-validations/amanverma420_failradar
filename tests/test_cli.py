"""CLI tests for `failradar`."""

import json

from click.testing import CliRunner

from failradar.cli.main import cli


def test_cli_analyze_file_json(tmp_path):
    log_file = tmp_path / "build.log"
    log_file.write_text(
        "ERROR: No matching distribution found for nonexistent-pkg==9.9.9\nProcess completed with exit code 1",
        encoding="utf-8",
    )
    runner = CliRunner()
    res = runner.invoke(cli, ["analyze", str(log_file), "--job", "pip-install", "--format", "json"])
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert data["category"] == "dependency"
    assert data["retry_safe"] is False


def test_cli_analyze_stdin_markdown():
    runner = CliRunner()
    res = runner.invoke(
        cli,
        ["analyze", "--job", "e2e", "--format", "markdown"],
        input="CypressError: Timed out retrying after 10000ms\n",
    )
    assert res.exit_code == 0
    assert "FailRadar CI Triage" in res.output
    assert "flaky_test" in res.output


def test_cli_init_action(tmp_path):
    out = tmp_path / ".github" / "workflows" / "failradar.yml"
    runner = CliRunner()
    res = runner.invoke(cli, ["init-action", "--output", str(out)])
    assert res.exit_code == 0
    assert out.exists()
    assert "FailRadar Failure Triage" in out.read_text(encoding="utf-8")
