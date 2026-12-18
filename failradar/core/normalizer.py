"""CI log normalization: strips ANSI codes, timestamps, and volatile tokens."""

from __future__ import annotations

import re

# ANSI escape codes (colors, cursor controls)
ANSI_ESCAPE_RE = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")

# Common CI timestamp prefixes (GitHub Actions, GitLab, Jenkins, Docker)
CI_TIMESTAMP_PREFIX_RE = re.compile(
    r"^(?:\xef\xbb\xbf)?(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\s+|"
    r"\[\d{2}:\d{2}:\d{2}(?:\.\d+)?\]\s+|"
    r"\d{2}:\d{2}:\d{2}\s+)"
)

# GitHub Actions annotation wrapper prefix
GHA_ANNOTATION_RE = re.compile(r"^##\[(error|warning|group|endgroup|debug|notice)\]\s*", re.IGNORECASE)

# Volatile patterns replaced when creating stable fingerprints
VOLATILE_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I), "<UUID>"),
    (re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"), "<TIMESTAMP>"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b"), "<IP>"),
    (re.compile(r"\b0x[0-9a-fA-F]{6,16}\b"), "<ADDR>"),
    (re.compile(r"\b[0-9a-f]{12,64}\b"), "<HASH>"),
    (re.compile(r"/tmp/[A-Za-z0-9_.\-/]+"), "<TMP_PATH>"),
    (re.compile(r"/home/runner/work/[^/\s]+/[^/\s]+"), "<WORKSPACE>"),
    (re.compile(r"/builds/[^/\s]+/[^/\s]+"), "<WORKSPACE>"),
    (re.compile(r"C:\\Users\\[^\\\s]+\\[^\\\s]+", re.I), "<WORKSPACE>"),
    (re.compile(r"\b\d+(?:\.\d+)?\s*(?:ms|sec|secs|seconds|s|min|mins|minutes)\b", re.I), "<DURATION>"),
    (re.compile(r"\bport\s+\d{2,5}\b", re.I), "port <PORT>"),
    (re.compile(r":\d{4,5}\b"), ":<PORT>"),
    (re.compile(r"\bpid[=:\s]+\d+\b", re.I), "pid=<PID>"),
    (re.compile(r"\bline\s+\d+\b", re.I), "line <N>"),
]


def clean_line(raw_line: str) -> str:
    """Strip ANSI codes, trailing CR, and CI timestamp prefixes while preserving readable content."""
    line = raw_line.rstrip("\r\n")
    line = ANSI_ESCAPE_RE.sub("", line)
    line = CI_TIMESTAMP_PREFIX_RE.sub("", line)
    return line


def strip_gha_prefix(line: str) -> str:
    return GHA_ANNOTATION_RE.sub("", line)


def normalize_log(raw_log: str) -> list[str]:
    """Normalize raw CI logs into a list of clean lines."""
    if not raw_log:
        return []
    return [clean_line(line) for line in raw_log.splitlines()]


def canonicalize_for_fingerprint(text: str) -> str:
    """Replace ephemeral values (UUIDs, IPs, hashes, durations, paths) to yield a stable signature."""
    cleaned = strip_gha_prefix(clean_line(text)).strip()
    for pattern, replacement in VOLATILE_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned)
    return cleaned[:240]
