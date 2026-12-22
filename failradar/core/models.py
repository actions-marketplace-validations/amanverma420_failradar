"""Pure domain models for FailRadar's open-source analysis engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class FailureCategory(str, Enum):
    INFRASTRUCTURE = "infrastructure"
    FLAKY_TEST = "flaky_test"
    DEPENDENCY = "dependency"
    CONFIGURATION = "configuration"
    CODE_DEFECT = "code_defect"
    SECURITY = "security"
    UNKNOWN = "unknown"


@dataclass
class EvidenceSnippet:
    line_number: int
    content: str
    highlight: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "line_number": self.line_number,
            "content": self.content,
            "highlight": self.highlight,
        }


@dataclass
class HistoricalContext:
    """Historical context injected by the SaaS store or local cache."""

    similar_failure_count: int = 0
    similar_run_ids: list[str] = field(default_factory=list)
    seen_across_commits: int = 0
    pass_fail_flips: int = 0
    total_recent_runs_for_test: int = 0
    first_seen_at: str | None = None
    last_seen_at: str | None = None


@dataclass
class AnalysisReport:
    fingerprint: str
    signature: str
    category: FailureCategory
    subcategory: str
    root_cause: str
    summary: str
    confidence: float
    retry_safe: bool
    retry_reason: str
    owner_team: str
    rule_id: str
    failing_tests: list[str] = field(default_factory=list)
    exit_code: int | None = None
    evidence: list[EvidenceSnippet] = field(default_factory=list)
    suggested_actions: list[str] = field(default_factory=list)
    is_flaky: bool = False
    flakiness_score: float = 0.0
    similar_failures_count: int = 0
    similar_run_ids: list[str] = field(default_factory=list)
    estimated_minutes_saved: float = 20.0
    log_line_count: int = 0
    secondary_findings: list[dict[str, Any]] = field(default_factory=list)
    timeline: list[dict[str, Any]] = field(default_factory=list)
    remediation_patch: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "fingerprint": self.fingerprint,
            "signature": self.signature,
            "category": self.category.value,
            "subcategory": self.subcategory,
            "root_cause": self.root_cause,
            "summary": self.summary,
            "confidence": round(self.confidence, 3),
            "retry_safe": self.retry_safe,
            "retry_reason": self.retry_reason,
            "owner_team": self.owner_team,
            "rule_id": self.rule_id,
            "failing_tests": self.failing_tests,
            "exit_code": self.exit_code,
            "evidence": [e.to_dict() for e in self.evidence],
            "suggested_actions": self.suggested_actions,
            "is_flaky": self.is_flaky,
            "flakiness_score": round(self.flakiness_score, 1),
            "similar_failures_count": self.similar_failures_count,
            "similar_run_ids": self.similar_run_ids,
            "estimated_minutes_saved": self.estimated_minutes_saved,
            "log_line_count": self.log_line_count,
            "secondary_findings": self.secondary_findings,
            "timeline": self.timeline,
            "remediation_patch": self.remediation_patch,
            "ai_fix_prompt": self.build_ai_fix_prompt(
                job_name=str(self.metadata.get("job_name") or "build"),
                repo_name=str(self.metadata.get("repo_name") or ""),
            ),
            "metadata": self.metadata,
        }

    def build_ai_fix_prompt(self, *, job_name: str = "build", repo_name: str = "") -> str:
        """Build a concise, copy-ready prompt for Cursor, Claude, or Copilot to fix this CI failure."""
        header = f"Fix this CI failure in job `{job_name}`"
        if repo_name:
            header += f" ({repo_name})"
        parts = [
            f"{header}:",
            f"- Category: {self.category.value} / {self.subcategory}",
            f"- Root cause: {self.root_cause}",
            f"- Retry safe: {'yes' if self.retry_safe else 'no'} ({self.retry_reason})",
        ]
        if self.failing_tests:
            parts.append(f"- Failing tests: {', '.join(self.failing_tests[:5])}")
        if self.suggested_actions:
            parts.append("- Suggested direction: " + "; ".join(self.suggested_actions[:2]))
        if self.evidence:
            parts.append("\nKey CI log evidence:")
            parts.append("```text")
            for snippet in self.evidence[:6]:
                marker = ">>> " if snippet.highlight else "    "
                parts.append(f"{marker}L{snippet.line_number}: {snippet.content}")
            parts.append("```")
        parts.append(
            "\nIdentify the exact cause in the codebase and propose the minimal, safe fix "
            "(or test stabilization if this is a timing/flaky issue)."
        )
        return "\n".join(parts)

    def to_pr_markdown(
        self,
        *,
        provider: str = "CI",
        job_name: str = "build",
        run_url: str | None = None,
        dashboard_url: str | None = None,
        include_ai_prompt: bool = True,
    ) -> str:
        badge_map = {
            FailureCategory.INFRASTRUCTURE: "INFRASTRUCTURE",
            FailureCategory.FLAKY_TEST: "FLAKY TEST",
            FailureCategory.DEPENDENCY: "DEPENDENCY",
            FailureCategory.CONFIGURATION: "CONFIGURATION",
            FailureCategory.CODE_DEFECT: "CODE DEFECT",
            FailureCategory.SECURITY: "SECURITY GATE",
            FailureCategory.UNKNOWN: "NEEDS TRIAGE",
        }
        cat_label = badge_map.get(self.category, self.category.value.upper())
        retry_badge = "YES - Safe to retry" if self.retry_safe else "NO - Fix required before retry"
        conf_pct = int(round(self.confidence * 100))

        lines = [
            f"### FailRadar CI Triage — `{job_name}` ({cat_label})",
            "",
            "| Field | Diagnosis |",
            "| :--- | :--- |",
            f"| **Root Cause** | {self.root_cause} |",
            f"| **Classification** | `{self.category.value}` / `{self.subcategory}` ({conf_pct}% confidence) |",
            f"| **Safe to Retry?** | **{retry_badge}** — {self.retry_reason} |",
            f"| **Likely Owner** | `{self.owner_team}` |",
            f"| **Fingerprint** | `{self.fingerprint}` |",
        ]

        if self.similar_failures_count > 0:
            recent = ", ".join(f"`{r}`" for r in self.similar_run_ids[:4])
            extra = f" ({recent})" if recent else ""
            lines.append(
                f"| **Historical Matches** | Seen **{self.similar_failures_count}** time(s) previously{extra} |"
            )

        if self.is_flaky:
            lines.append(
                f"| **Flakiness Signal** | Likely flaky (**{self.flakiness_score:.0f}%** flakiness score) |"
            )

        if self.failing_tests:
            test_list = ", ".join(f"`{t}`" for t in self.failing_tests[:5])
            lines.append(f"| **Failing Tests** | {test_list} |")

        if self.secondary_findings:
            extra_issues = "; ".join(f"`{sf['category']}`: {sf['root_cause']}" for sf in self.secondary_findings[:3])
            lines.append(f"| **Additional Signals** | {extra_issues} |")

        lines.extend(["", f"**Summary:** {self.summary}", ""])

        if self.suggested_actions:
            lines.append("**Recommended Next Steps:**")
            for idx, action in enumerate(self.suggested_actions, 1):
                lines.append(f"{idx}. {action}")
            lines.append("")

        if self.evidence:
            lines.append("<details><summary>Key Log Evidence</summary>")
            lines.append("")
            lines.append("```text")
            for snippet in self.evidence[:8]:
                marker = ">>> " if snippet.highlight else "    "
                lines.append(f"{marker}L{snippet.line_number}: {snippet.content}")
            lines.append("```")
            lines.append("</details>")
            lines.append("")

        if self.remediation_patch:
            lines.append("<details><summary>Proposed Remediation (Human Review Required)</summary>")
            lines.append("")
            lines.append("```diff")
            lines.append(self.remediation_patch)
            lines.append("```")
            lines.append("</details>")
            lines.append("")

        if include_ai_prompt:
            ai_prompt = self.build_ai_fix_prompt(
                job_name=job_name,
                repo_name=str(self.metadata.get("repo_name") or ""),
            )
            lines.append("<details><summary>Copy AI Fix Prompt (Cursor / Claude / Copilot)</summary>")
            lines.append("")
            lines.append("~~~~markdown")
            lines.append(ai_prompt)
            lines.append("~~~~")
            lines.append("</details>")
            lines.append("")

        footer_links = []
        if run_url:
            footer_links.append(f"[View {provider} Run]({run_url})")
        if dashboard_url:
            footer_links.append(f"[Open in FailRadar]({dashboard_url})")
        footer = " · ".join(footer_links)
        if footer:
            lines.append(f"<sub>Automated by **FailRadar** · {footer}</sub>")
        else:
            lines.append("<sub>Automated by **FailRadar** — Universal CI/CD Failure Intelligence</sub>")

        return "\n".join(lines)
