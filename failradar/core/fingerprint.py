"""Error extraction, failing-test discovery, and deterministic SHA-256 fingerprinting."""

from __future__ import annotations

import hashlib
import re

from failradar.core.models import EvidenceSnippet
from failradar.core.normalizer import canonicalize_for_fingerprint, strip_gha_prefix

EXIT_CODE_RE = re.compile(
    r"(?:Process completed with exit code|exited with (?:code|status)|exit status|return code|ExitCode:)\s*(-?\d+)",
    re.IGNORECASE,
)

# Test runner failure patterns (pytest, jest, vitest, go test, junit/maven, rspec, cargo)
FAILING_TEST_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"^FAILED\s+([^\s]+::[^\s]+)"),  # pytest: FAILED tests/a.py::test_x
    re.compile(r"^ERROR\s+([^\s]+::[^\s]+)"),  # pytest collection/fixture error
    re.compile(r"^\s*FAIL\s+([^\s]+\.(?:test|spec)\.[jt]sx?)\b"),  # jest / vitest
    re.compile(r"^\s*[✕×●]\s+(.+?)(?:\s+\(\d+\s*m?s\))?$"),  # jest/vitest test case
    re.compile(r"^---\s+FAIL:\s+([A-Za-z0-9_./-]+)"),  # go test
    re.compile(r"^test\s+([A-Za-z0-9_:.-]+)\s+\.\.\.\s+FAILED"),  # cargo test
    re.compile(r"\[ERROR\]\s+([A-Za-z0-9_.$#]+)\s+Time elapsed:.*<<<\s+(?:FAILURE|ERROR)!"),  # maven surefire
    re.compile(r"^\s*([A-Za-z0-9_.$]+)\s+>\s+([A-Za-z0-9_().]+)\s+FAILED$"),  # gradle
]

# High-signal error line detectors
HIGH_SIGNAL_ERROR_RE = re.compile(
    r"(?:##\[error\]|"
    r"\b(?:ERROR|FATAL|CRITICAL|PANIC|FAIL(?:ED)?|EXCEPTION)\b|"
    r"Traceback \(most recent call last\)|"
    r"(?:[A-Z][A-Za-z0-9_]+(?:Error|Exception|Failure)):|"
    r"\berror TS\d+:|\berror\[E\d+\]:|"
    r"OOMKilled|Cannot allocate memory|No space left on device|"
    r"toomanyrequests|ERR!|ERESOLVE|ResolutionImpossible|"
    r"ConnectionRefused|ECONNREFUSED|ETIMEDOUT|TimeoutError|Timed out|"
    r"Process completed with exit code [1-9]\d*|"
    r"Permission denied|401 Unauthorized|403 Forbidden|429 Too Many Requests)",
    re.IGNORECASE,
)

NOISE_LINE_RE = re.compile(
    r"^(?:\s*$|\[info\]|info\s|debug\s|Downloading\s|Pulling\s|Waiting\s|"
    r"Extracting\s|Verifying\s|Step \d+/\d+|Run\s|shell:\s|env:\s)",
    re.IGNORECASE,
)


def extract_exit_code(lines: list[str]) -> int | None:
    for line in reversed(lines):
        match = EXIT_CODE_RE.search(line)
        if match:
            try:
                return int(match.group(1))
            except ValueError:
                continue
    return None


def extract_failing_tests(lines: list[str]) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    for line in lines:
        cleaned = strip_gha_prefix(line).strip()
        for pat in FAILING_TEST_PATTERNS:
            m = pat.search(cleaned)
            if m:
                test_name = " > ".join(g.strip() for g in m.groups() if g)
                if test_name and test_name not in seen and len(test_name) < 200:
                    seen.add(test_name)
                    found.append(test_name)
                break
        if len(found) >= 15:
            break
    return found


def extract_evidence(lines: list[str], primary_line_idx: int | None = None, max_lines: int = 8) -> list[EvidenceSnippet]:
    """Extract focused evidence lines around the primary match or highest-signal errors."""
    if not lines:
        return []

    snippets: list[EvidenceSnippet] = []
    added_indices: set[int] = set()

    if primary_line_idx is not None and 0 <= primary_line_idx < len(lines):
        start = max(0, primary_line_idx - 2)
        end = min(len(lines), primary_line_idx + 4)
        for idx in range(start, end):
            text = lines[idx].strip()
            if not text:
                continue
            snippets.append(
                EvidenceSnippet(
                    line_number=idx + 1,
                    content=text[:280],
                    highlight=(idx == primary_line_idx),
                )
            )
            added_indices.add(idx)

    # Supplement with other high-signal lines (prioritizing the tail of the log where failures surface)
    if len(snippets) < max_lines:
        high_signal_indices = [
            i
            for i, line in enumerate(lines)
            if i not in added_indices and not NOISE_LINE_RE.match(line) and HIGH_SIGNAL_ERROR_RE.search(line)
        ]
        # Take the most recent high-signal lines
        for idx in high_signal_indices[-(max_lines - len(snippets)) :]:
            snippets.append(
                EvidenceSnippet(
                    line_number=idx + 1,
                    content=lines[idx].strip()[:280],
                    highlight=(primary_line_idx is None),
                )
            )
            added_indices.add(idx)

    # Fallback: last few non-empty lines
    if not snippets:
        non_empty = [(i, l.strip()) for i, l in enumerate(lines) if l.strip()]
        for idx, text in non_empty[-5:]:
            snippets.append(EvidenceSnippet(line_number=idx + 1, content=text[:280], highlight=False))

    snippets.sort(key=lambda s: s.line_number)
    return snippets[:max_lines]


def compute_fingerprint(
    rule_id: str,
    primary_error_line: str,
    failing_tests: list[str],
    category: str,
) -> tuple[str, str]:
    """Compute a deterministic fingerprint & human-readable canonical signature."""
    canon_error = canonicalize_for_fingerprint(primary_error_line)
    parts = [category, rule_id]
    if failing_tests:
        parts.append(failing_tests[0])
    if canon_error:
        parts.append(canon_error)

    signature = " | ".join(p for p in parts if p)
    digest = hashlib.sha256(signature.encode("utf-8")).hexdigest()[:16]
    return f"fp_{digest}", signature[:240]
