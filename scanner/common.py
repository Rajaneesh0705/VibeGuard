"""Shared finding schema, deduplication, severity ranking, and file utilities for VibeGuard Stream A."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

SEVERITY_ORDER: dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
}

IGNORED_DIRS: set[str] = {
    "node_modules",
    ".git",
    "dist",
    "build",
    ".venv",
    "venv",
    "__pycache__",
    ".next",
    ".nuxt",
    "coverage",
    ".pytest_cache",
    "data",
}

SECRET_VALUE_RE = re.compile(
    r"(?i)(sk-[A-Za-z0-9_-]{12,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,}|ghp_[A-Za-z0-9]{20,}|"
    r"xox[baprs]-[A-Za-z0-9-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)"
)


def normalize_severity(raw: str | None) -> str:
    """Normalize severity strings from tools/OSV into critical|high|medium|low."""
    if not raw:
        return "medium"
    val = str(raw).strip().lower()
    if val in ("critical", "crit"):
        return "critical"
    if val in ("high", "error"):
        return "high"
    if val in ("medium", "moderate", "warning", "warn"):
        return "medium"
    if val in ("low", "info", "informational", "note"):
        return "low"
    return "medium"


def redact_snippet(text: str | None, max_len: int = 240) -> str:
    """Redact obvious secret values inside code snippets before saving evidence."""
    if not text:
        return ""
    redacted = SECRET_VALUE_RE.sub(lambda m: f"{m.group(0)[:6]}***REDACTED***", text.strip())
    if len(redacted) > max_len:
        return redacted[:max_len] + "..."
    return redacted


def make_static_finding(
    *,
    finding_id: str,
    category: str,
    severity: str,
    status: str,
    title: str,
    description: str,
    location: str,
    evidence: dict[str, Any],
) -> dict[str, Any]:
    """Create a finding dict matching VibeGuard's shared schema."""
    ev = dict(evidence)
    ev.setdefault("screenshot", None)
    return {
        "id": finding_id,
        "category": category,
        "severity": normalize_severity(severity),
        "status": "confirmed" if status == "confirmed" else "suspected",
        "title": title,
        "description": description,
        "location": location,
        "evidence": ev,
        "fix_prompt": "",
    }


def _dedup_key(finding: dict[str, Any]) -> tuple[str, str, str]:
    ev = finding.get("evidence") or {}
    aliases = [str(a) for a in (ev.get("aliases") or []) if str(a).upper().startswith("CVE-")]
    raw_rule = str(ev.get("rule_id") or "")
    if "vibeguard." in raw_rule:
        raw_rule = raw_rule[raw_rule.index("vibeguard.") :]
    if aliases:
        subkey = sorted(aliases)[0]
    else:
        subkey = (
            str(ev.get("osv_id") or "")
            or raw_rule
            or str(ev.get("package") or "")
            or str(finding.get("title") or "")
        )
    return (
        str(finding.get("category", "")).lower(),
        str(finding.get("location", "")),
        subkey.lower(),
    )


def dedupe_and_rank(findings: list[dict[str, Any]], *, id_prefix: str = "SA") -> list[dict[str, Any]]:
    """Deduplicate findings, prefer confirmed/higher severity, sort, and assign sequential IDs."""
    chosen: dict[tuple[str, str, str], dict[str, Any]] = {}
    for item in findings:
        key = _dedup_key(item)
        existing = chosen.get(key)
        if existing is None:
            chosen[key] = item
            continue
        cur_rank = (1 if item.get("status") == "confirmed" else 0, SEVERITY_ORDER.get(item.get("severity", "low"), 0))
        old_rank = (1 if existing.get("status") == "confirmed" else 0, SEVERITY_ORDER.get(existing.get("severity", "low"), 0))
        if cur_rank > old_rank:
            chosen[key] = item

    ranked = sorted(
        chosen.values(),
        key=lambda f: (
            -SEVERITY_ORDER.get(str(f.get("severity", "low")), 0),
            0 if f.get("status") == "confirmed" else 1,
            str(f.get("category", "")),
            str(f.get("location", "")),
        ),
    )

    out: list[dict[str, Any]] = []
    for idx, f in enumerate(ranked, start=1):
        copy = dict(f)
        copy["id"] = f"{id_prefix}-{idx:03d}"
        out.append(copy)
    return out


def iter_repo_files(repo_path: Path, *, suffixes: set[str] | None = None, filenames: set[str] | None = None) -> list[Path]:
    """Walk repo_path skipping ignored build/dependency directories."""
    results: list[Path] = []
    for path in sorted(repo_path.rglob("*")):
        try:
            rel_parts = path.relative_to(repo_path).parts
        except ValueError:
            continue
        if any(part in IGNORED_DIRS for part in rel_parts[:-1]):
            continue
        if not path.is_file():
            continue
        if filenames is not None and path.name in filenames:
            results.append(path)
        elif suffixes is not None and path.suffix.lower() in suffixes:
            results.append(path)
        elif suffixes is None and filenames is None:
            results.append(path)
    return results


def relative_posix(repo_path: Path, file_path: Path) -> str:
    """Return a clean repo-relative POSIX path string."""
    try:
        return file_path.resolve().relative_to(repo_path.resolve()).as_posix()
    except ValueError:
        return file_path.as_posix()
