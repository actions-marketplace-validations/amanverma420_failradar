"""Repository-level `.failradar.json` / `.failradar.yml` custom rules & CLI config loader."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from failradar.core.models import FailureCategory
from failradar.core.rules import ClassificationRule


def _parse_simple_yaml_rules(text: str) -> dict[str, Any]:
    """Minimal zero-dependency parser for `.failradar.yml` (also accepts JSON)."""
    stripped = text.strip()
    if stripped.startswith("{"):
        return json.loads(stripped)

    result: dict[str, Any] = {"rules": []}
    current_rule: dict[str, Any] | None = None
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        s = line.strip()
        if s == "rules:":
            continue
        if s.startswith("- "):
            current_rule = {}
            result["rules"].append(current_rule)
            s = s[2:].strip()
        if ":" in s:
            key, val = s.split(":", 1)
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if val.lower() in ("true", "false"):
                parsed_val: Any = val.lower() == "true"
            else:
                parsed_val = val
            if current_rule is not None and (raw_line.startswith("  ") or raw_line.lstrip().startswith("- ")):
                current_rule[key] = parsed_val
            else:
                current_rule = None
                result[key] = parsed_val
    return result


def load_repo_config(search_dir: Path | None = None) -> tuple[dict[str, Any], tuple[ClassificationRule, ...]]:
    """Discover `.failradar.yml`, `.failradar.yaml`, or `.failradar.json` and compile custom rules."""
    base = search_dir or Path.cwd()
    config_file: Path | None = None
    for candidate in (".failradar.yml", ".failradar.yaml", ".failradar.json"):
        p = base / candidate
        if p.exists() and p.is_file():
            config_file = p
            break
    if config_file is None:
        return {}, ()

    raw = config_file.read_text(encoding="utf-8", errors="replace")
    data = _parse_simple_yaml_rules(raw)
    compiled: list[ClassificationRule] = []
    valid_cats = {c.value for c in FailureCategory}

    for idx, item in enumerate(data.get("rules") or [], 1):
        pattern = str(item.get("pattern") or "").strip()
        root_cause = str(item.get("root_cause") or "").strip()
        if not pattern or not root_cause:
            continue
        try:
            rx = re.compile(pattern, re.IGNORECASE | re.DOTALL)
        except re.error:
            continue
        cat_val = str(item.get("category") or "infrastructure").lower()
        if cat_val not in valid_cats:
            cat_val = "unknown"
        compiled.append(
            ClassificationRule(
                rule_id=f"repo_rule_{idx}",
                category=FailureCategory(cat_val),
                subcategory=str(item.get("subcategory") or "repo_custom_rule"),
                root_cause=root_cause,
                summary_template=str(item.get("summary") or f"Matched repository rule '{item.get('name', idx)}'."),
                patterns=(rx,),
                priority=110,
                confidence=0.95,
                retry_safe=bool(item.get("retry_safe", False)),
                retry_reason=str(item.get("retry_reason") or "Defined in .failradar.yml"),
                owner_team=str(item.get("owner_team") or "Platform / SRE"),
                suggested_actions=(str(item.get("suggested_action") or "Follow repository runbook."),),
            )
        )
    return data, tuple(compiled)
