"""A2: Static code scanning with Semgrep, Bandit, and custom database/config/secret checks."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from scanner.common import (
    IGNORED_DIRS,
    dedupe_and_rank,
    iter_repo_files,
    make_static_finding,
    normalize_severity,
    redact_snippet,
    relative_posix,
)

DEFAULT_RULES_FILE = Path(__file__).resolve().parent / "rules" / "vibeguard.yml"

PUBLIC_ROUTE_PATHS = re.compile(
    r"^/(health|healthz|ready|ping|api/health|api/login|api/signup|api/register|api/signin|api/log-in|api/sign-up|api/auth/login|api/auth/signup|api/auth/register|auth/login|auth/signup|auth/register|openapi\.json|swagger\.json)$",
    re.IGNORECASE,
)
AUTH_MW_RE = re.compile(r"(auth|jwt|protect|verify|session|guard|login)", re.IGNORECASE)
EXPRESS_ROUTE_NO_MW_RE = re.compile(
    r"\b(?:app|router)\.(get|post|put|patch|delete)\s*\(\s*['\"](/[^'\"]*)['\"]\s*,\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>",
    re.IGNORECASE,
)
EXPRESS_ROUTE_GENERIC_FN_RE = re.compile(
    r"\b(?:app|router)\.(get|post|put|patch|delete)\s*\(\s*['\"](/[^'\"]*)['\"]\s*,\s*(?:async\s+)?function\b",
    re.IGNORECASE,
)
SEMGREP_FALLBACK_PATTERNS: list[tuple[str, str, str, re.Pattern[str], str]] = [
    (
        "vibeguard.sql-injection-template",
        "SQL Injection",
        "high",
        re.compile(r"(?is)(?:\bSELECT\b[^`\n]{0,160}\bFROM\b|\bINSERT\s+INTO\b|\bUPDATE\s+[A-Za-z0-9_.\"`]+\s+SET\b|\bDELETE\s+FROM\b)[^`\n]{0,220}\$\{[^}]+\}"),
        "SQL query built with template literal interpolation; use parameterized placeholders.",
    ),
    (
        "vibeguard.sql-injection-concat",
        "SQL Injection",
        "high",
        re.compile(r"(?i)[\"']\s*(?:SELECT\b[^\"'\n]*\bFROM\b|INSERT\s+INTO\b|UPDATE\s+[A-Za-z0-9_.\"]+\s+SET\b|DELETE\s+FROM\b)[^\"'\n]*[\"']\s*\+\s*[A-Za-z_$][\w$.]*"),
        "SQL query built with string concatenation; use parameterized placeholders.",
    ),
    (
        "vibeguard.hardcoded-secret",
        "Hardcoded Secret",
        "high",
        re.compile(r"(?i)(?:sk-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,}|ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)"),
        "Possible hardcoded API key, token, or private key found in source code.",
    ),
    (
        "vibeguard.hardcoded-jwt-secret",
        "Hardcoded Secret",
        "medium",
        re.compile(r"(?i)\b[A-Za-z0-9_]*(?:jwt_?secret|secret_?key|api_?key|auth_?secret|client_?secret|access_?token|private_?key|_secret|password)\b\s*[:=]\s*[\"'][A-Za-z0-9_\-./+=!@#$%^&*]{8,}[\"']"),
        "Hardcoded secret literal assigned to a secret/key variable.",
    ),
]

AUTH_MOUNT_RE = re.compile(
    r"\b[A-Za-z_$][\w$]*\.use\s*\([^;\n]*(?:auth|jwt|protect|verify|session|guard|login)[^;\n]*,\s*([A-Za-z_$][\w$]*)\s*\)",
    re.IGNORECASE,
)

# Custom config / DB rules (Supabase SQL, Firebase rules, committed .env)
SUPABASE_RLS_OFF_RE = re.compile(r"(?i)\bALTER\s+TABLE\s+([A-Za-z0-9_.\"]+)\s+DISABLE\s+ROW\s+LEVEL\s+SECURITY\b")
SUPABASE_OPEN_POLICY_RE = re.compile(r"(?is)\bCREATE\s+POLICY\b[^;]{0,300}\b(?:USING|WITH\s+CHECK)\s*\(\s*true\s*\)")
FIRESTORE_ALLOW_ALL_RE = re.compile(r"(?i)\ballow\s+(?:read|write|create|update|delete|\s|,)+\s*:\s*if\s+true\b")
RTDB_OPEN_RULE_RE = re.compile(r'(?i)"\.(read|write)"\s*:\s*true\b')
ENV_SECRET_LINE_RE = re.compile(r"^\s*([A-Z0-9_]*(?:SECRET|TOKEN|KEY|PASSWORD|PASS|DATABASE_URL)[A-Z0-9_]*)\s*=\s*(.+?)\s*$")
PLACEHOLDER_VALUES = {"", "change-me", "changeme", "change-me-in-production", "your-secret-here", "replace-me", "xxx", "todo", "example"}

CODE_EXTENSIONS = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".py"}


def _collect_auth_mounted_routers(repo_path: Path) -> set[str]:
    """Find Express router variable names mounted behind auth middleware via .use(..., auth, router)."""
    protected: set[str] = set()
    for path in iter_repo_files(repo_path, suffixes={".js", ".mjs", ".cjs", ".ts"}):
        rel = relative_posix(repo_path, path)
        if rel.startswith(("client/", "frontend/", "public/")):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for m in AUTH_MOUNT_RE.finditer(text):
            protected.add(m.group(1))
    return protected


def _line_number_at(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _snippet_at(text: str, line_no: int) -> str:
    lines = text.splitlines()
    if 1 <= line_no <= len(lines):
        return redact_snippet(lines[line_no - 1])
    return ""


def _read_source_slice(file_path: Path, start_line: int, end_line: int) -> str:
    """Read matched source lines directly from disk (Semgrep OSS returns 'requires login' in extra.lines)."""
    try:
        lines = file_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return ""
    s_idx = max(0, start_line - 1)
    e_idx = min(len(lines), max(start_line, end_line))
    return "\n".join(lines[s_idx:e_idx])


def _map_semgrep_severity(raw: str | None) -> str:
    val = str(raw or "").upper()
    if val == "ERROR":
        return "high"
    if val == "WARNING":
        return "medium"
    if val == "INFO":
        return "low"
    return normalize_severity(raw)


def _is_public_or_static_route(raw_path: str) -> bool:
    if raw_path in ("*", "/"):
        return True
    return bool(PUBLIC_ROUTE_PATHS.match(raw_path))


def _filter_semgrep_finding(
    result: dict[str, Any],
    repo_path: Path,
    protected_routers: set[str] | None = None,
) -> dict[str, Any] | None:
    check_id = str(result.get("check_id", ""))
    path_str = str(result.get("path", ""))
    file_path = Path(path_str)
    rel = relative_posix(repo_path, file_path)
    extra = result.get("extra") or {}
    metadata = extra.get("metadata") or {}
    start = result.get("start") or {}
    end = result.get("end") or {}
    line_no = int(start.get("line") or 1)
    end_line = int(end.get("line") or line_no)
    raw_lines = str(extra.get("lines") or "")
    if not raw_lines or raw_lines.strip().lower() == "requires login":
        lines_text = _read_source_slice(file_path, line_no, min(end_line, line_no + 4))
    else:
        lines_text = raw_lines
    first_line = lines_text.splitlines()[0] if lines_text else ""

    if check_id.endswith("vibeguard.js.missing-input-validation-orm"):
        category = str(metadata.get("category") or "Missing Input Validation")
    else:
        category = str(metadata.get("category") or "Static Analysis Issue")

    if check_id.endswith("vibeguard.js.express-route-no-auth"):
        if rel.startswith(("client/", "frontend/", "public/")):
            return None
        route_match = re.search(
            r"\b([A-Za-z_$][\w$]*)\.(get|post|put|patch|delete)\s*\(\s*['\"]([^'\"]*)['\"]",
            lines_text,
            re.IGNORECASE,
        )
        if route_match:
            target_obj = route_match.group(1)
            raw_route_path = route_match.group(3)
            if protected_routers and target_obj in protected_routers:
                return None
            if _is_public_or_static_route(raw_route_path):
                return None
            if AUTH_MW_RE.search(first_line.split("=>", 1)[0]):
                return None
            method = route_match.group(2).upper()
            title = f"Route {method} {raw_route_path} has no authentication middleware"
        else:
            title = str(extra.get("message") or check_id)
        category = "Missing Authentication"
    else:
        title = str(extra.get("message") or check_id)
        if len(title) > 120:
            title = title[:117] + "..."

    if check_id.endswith("hardcoded-jwt-secret"):
        val_m = re.search(r"[:=]\s*['\"]([^'\"]+)['\"]", lines_text)
        if val_m and val_m.group(1).strip().lower() in PLACEHOLDER_VALUES:
            return None

    return make_static_finding(
        finding_id="SA-000",
        category=category,
        severity=_map_semgrep_severity(extra.get("severity")),
        status="suspected",
        title=title,
        description=str(extra.get("message") or f"Semgrep rule {check_id} matched."),
        location=f"{rel}:{line_no}",
        evidence={
            "source": "semgrep",
            "rule_id": check_id,
            "file": rel,
            "line": line_no,
            "cwe": metadata.get("cwe"),
            "snippet": redact_snippet(first_line or lines_text),
        },
    )


def _find_binary(name: str) -> str | None:
    """Locate a CLI binary on PATH or alongside the active Python executable."""
    found = shutil.which(name)
    if found:
        return found
    candidate = Path(sys.executable).parent / name
    if candidate.is_file() and os.access(candidate, os.X_OK):
        return str(candidate)
    return None


def run_semgrep(
    repo_path: Path,
    *,
    rules_file: Path = DEFAULT_RULES_FILE,
    use_registry_rules: bool = False,
) -> tuple[list[dict[str, Any]], str, list[str]]:
    """Run Semgrep CLI and return (findings, status, errors)."""
    semgrep_bin = _find_binary("semgrep")
    if not semgrep_bin:
        return [], "unavailable", ["semgrep binary not found on PATH"]

    cmd = [
        semgrep_bin,
        "scan",
        "--json",
        "--quiet",
        "--metrics=off",
        "--no-git-ignore",
        "--config",
        str(rules_file),
    ]
    if use_registry_rules:
        cmd.extend(["--config", "p/secrets", "--config", "p/javascript", "--config", "p/python"])

    for ignored in sorted(IGNORED_DIRS):
        cmd.extend(["--exclude", ignored])
    cmd.append(str(repo_path))

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    except (OSError, subprocess.SubprocessError) as exc:
        return [], "failed", [f"semgrep execution failed: {exc}"]

    if not proc.stdout.strip():
        err_msg = (proc.stderr or "").strip()
        return [], "failed", [err_msg or f"semgrep exited with code {proc.returncode}"]

    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return [], "failed", [f"semgrep produced invalid JSON: {exc}"]

    protected_routers = _collect_auth_mounted_routers(repo_path)
    findings: list[dict[str, Any]] = []
    for res in payload.get("results") or []:
        if not isinstance(res, dict):
            continue
        parsed = _filter_semgrep_finding(res, repo_path, protected_routers=protected_routers)
        if parsed is not None:
            findings.append(parsed)

    errors = [
        str(e.get("message") or e)
        for e in (payload.get("errors") or [])
        if isinstance(e, dict)
    ]
    return findings, "passed", errors


def run_bandit(repo_path: Path) -> tuple[list[dict[str, Any]], str, list[str]]:
    """Run Bandit on Python files in repo_path and return (findings, status, errors)."""
    py_files = iter_repo_files(repo_path, suffixes={".py"})
    if not py_files:
        return [], "skipped", []

    bandit_bin = _find_binary("bandit")
    if not bandit_bin:
        return [], "unavailable", ["bandit binary not found on PATH"]

    excludes = ",".join(str(repo_path / d) for d in sorted(IGNORED_DIRS))
    cmd = [bandit_bin, "-r", str(repo_path), "-f", "json", "-x", excludes, "-q"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.SubprocessError) as exc:
        return [], "failed", [f"bandit execution failed: {exc}"]

    if proc.returncode not in (0, 1) and not proc.stdout.strip():
        return [], "failed", [(proc.stderr or "").strip() or f"bandit exited with code {proc.returncode}"]

    try:
        payload = json.loads(proc.stdout) if proc.stdout.strip() else {}
    except json.JSONDecodeError as exc:
        return [], "failed", [f"bandit produced invalid JSON: {exc}"]

    findings: list[dict[str, Any]] = []
    for issue in payload.get("results") or []:
        if not isinstance(issue, dict):
            continue
        rel = relative_posix(repo_path, Path(str(issue.get("filename", ""))))
        line_no = int(issue.get("line_number") or 1)
        test_id = str(issue.get("test_id") or "BANDIT")
        test_name = str(issue.get("test_name") or "security_issue")
        issue_text = str(issue.get("issue_text") or test_name)
        severity = normalize_severity(issue.get("issue_severity"))
        cwe = (issue.get("issue_cwe") or {}).get("id")
        findings.append(
            make_static_finding(
                finding_id="SA-000",
                category=f"Python Security Issue ({test_name})",
                severity=severity,
                status="suspected",
                title=f"{test_id}: {issue_text}"[:120],
                description=f"Bandit {test_id} ({test_name}): {issue_text}",
                location=f"{rel}:{line_no}",
                evidence={
                    "source": "bandit",
                    "rule_id": test_id,
                    "file": rel,
                    "line": line_no,
                    "confidence": issue.get("issue_confidence"),
                    "cwe": f"CWE-{cwe}" if cwe else None,
                    "snippet": redact_snippet(str(issue.get("code") or "")),
                },
            )
        )

    errors = [str(e) for e in (payload.get("errors") or [])]
    return findings, "passed", errors


def run_custom_config_and_route_checks(
    repo_path: Path,
    *,
    include_code_fallbacks: bool = False,
) -> list[dict[str, Any]]:
    """Scan database rules, committed .env secrets, and Express route auth checks."""
    findings: list[dict[str, Any]] = []

    # 1. Supabase SQL files (RLS disabled / overly broad policies)
    for sql_file in iter_repo_files(repo_path, suffixes={".sql"}):
        rel = relative_posix(repo_path, sql_file)
        try:
            text = sql_file.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for match in SUPABASE_RLS_OFF_RE.finditer(text):
            line_no = _line_number_at(text, match.start())
            table = match.group(1)
            findings.append(
                make_static_finding(
                    finding_id="SA-000",
                    category="Open Database Rule",
                    severity="high",
                    status="suspected",
                    title=f"Row Level Security disabled on table {table}",
                    description=f"SQL file {rel} disables Row Level Security on '{table}', exposing rows if accessed via client APIs.",
                    location=f"{rel}:{line_no}",
                    evidence={
                        "source": "custom",
                        "rule_id": "vibeguard.supabase.rls-disabled",
                        "file": rel,
                        "line": line_no,
                        "snippet": _snippet_at(text, line_no),
                    },
                )
            )
        for match in SUPABASE_OPEN_POLICY_RE.finditer(text):
            line_no = _line_number_at(text, match.start())
            findings.append(
                make_static_finding(
                    finding_id="SA-000",
                    category="Open Database Rule",
                    severity="high",
                    status="suspected",
                    title="Overly permissive Supabase RLS policy (USING/WITH CHECK true)",
                    description=f"SQL policy in {rel} allows unrestricted access with condition 'true'.",
                    location=f"{rel}:{line_no}",
                    evidence={
                        "source": "custom",
                        "rule_id": "vibeguard.supabase.open-policy",
                        "file": rel,
                        "line": line_no,
                        "snippet": _snippet_at(text, line_no),
                    },
                )
            )

    # 2. Firebase Firestore / Storage rules
    for rules_file in iter_repo_files(repo_path, suffixes={".rules"}):
        rel = relative_posix(repo_path, rules_file)
        try:
            text = rules_file.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for match in FIRESTORE_ALLOW_ALL_RE.finditer(text):
            line_no = _line_number_at(text, match.start())
            findings.append(
                make_static_finding(
                    finding_id="SA-000",
                    category="Open Database Rule",
                    severity="high",
                    status="suspected",
                    title="Public Firebase rules rule ('if true')",
                    description=f"Rules file {rel} grants public access without authentication or ownership checks.",
                    location=f"{rel}:{line_no}",
                    evidence={
                        "source": "custom",
                        "rule_id": "vibeguard.firebase.public-rules",
                        "file": rel,
                        "line": line_no,
                        "snippet": _snippet_at(text, line_no),
                    },
                )
            )

    # 3. Firebase Realtime DB JSON rules
    for json_file in iter_repo_files(repo_path, suffixes={".json"}):
        if "rules" not in json_file.name.lower() and json_file.name.lower() != "firebase.json":
            continue
        rel = relative_posix(repo_path, json_file)
        try:
            text = json_file.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for match in RTDB_OPEN_RULE_RE.finditer(text):
            line_no = _line_number_at(text, match.start())
            perm = match.group(1)
            findings.append(
                make_static_finding(
                    finding_id="SA-000",
                    category="Open Database Rule",
                    severity="high",
                    status="suspected",
                    title=f"Firebase Realtime Database '.{perm}' set to true",
                    description=f"Database rules file {rel} allows public '.{perm}' access.",
                    location=f"{rel}:{line_no}",
                    evidence={
                        "source": "custom",
                        "rule_id": "vibeguard.firebase.rtdb-public",
                        "file": rel,
                        "line": line_no,
                        "snippet": _snippet_at(text, line_no),
                    },
                )
            )

    # 4. Committed .env files with non-placeholder secret values (skip .env.example/.sample/.template)
    for env_file in iter_repo_files(repo_path):
        name = env_file.name
        if not (name == ".env" or (name.startswith(".env.") and not name.endswith((".example", ".sample", ".template")))):
            continue
        rel = relative_posix(repo_path, env_file)
        try:
            lines = env_file.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        for idx, line in enumerate(lines, start=1):
            if line.strip().startswith("#"):
                continue
            m = ENV_SECRET_LINE_RE.match(line)
            if not m:
                continue
            key, val = m.group(1), m.group(2).strip().strip("\"'")
            if val.lower() in PLACEHOLDER_VALUES or len(val) < 6:
                continue
            findings.append(
                make_static_finding(
                    finding_id="SA-000",
                    category="Exposed Secret",
                    severity="high",
                    status="suspected",
                    title=f"Secret '{key}' present in committed {rel}",
                    description=f"Environment file {rel} contains a non-placeholder value for '{key}'.",
                    location=f"{rel}:{idx}",
                    evidence={
                        "source": "custom",
                        "rule_id": "vibeguard.env.committed-secret",
                        "file": rel,
                        "line": idx,
                        "snippet": f"{key}=***REDACTED***",
                    },
                )
            )

    # 5. Express missing-auth routes (always run on server JS/TS to catch cases regex/Semgrep miss)
    protected_routers = _collect_auth_mounted_routers(repo_path)
    for code_file in iter_repo_files(repo_path, suffixes={".js", ".mjs", ".cjs", ".ts"}):
        rel = relative_posix(repo_path, code_file)
        if rel.startswith(("client/", "frontend/", "public/")):
            continue
        try:
            text = code_file.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for pattern in (EXPRESS_ROUTE_NO_MW_RE, EXPRESS_ROUTE_GENERIC_FN_RE):
            for match in pattern.finditer(text):
                obj_match = re.match(r"\s*([A-Za-z_$][\w$]*)\.", match.group(0))
                if obj_match and obj_match.group(1) in protected_routers:
                    continue
                method = match.group(1).upper()
                raw_path = match.group(2)
                if _is_public_or_static_route(raw_path):
                    continue
                if not raw_path.startswith("/api/"):
                    continue
                line_no = _line_number_at(text, match.start())
                findings.append(
                    make_static_finding(
                        finding_id="SA-000",
                        category="Missing Authentication",
                        severity="medium",
                        status="suspected",
                        title=f"Route {method} {raw_path} has no authentication middleware",
                        description=f"Express route {method} {raw_path} in {rel}:{line_no} defines a handler directly without auth middleware.",
                        location=f"{rel}:{line_no}",
                        evidence={
                            "source": "custom",
                            "rule_id": "vibeguard.js.express-route-no-auth",
                            "file": rel,
                            "line": line_no,
                            "snippet": _snippet_at(text, line_no),
                        },
                    )
                )

    # 6. Fallback code patterns if Semgrep is unavailable
    if include_code_fallbacks:
        for code_file in iter_repo_files(repo_path, suffixes=CODE_EXTENSIONS):
            rel = relative_posix(repo_path, code_file)
            try:
                text = code_file.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for rule_id, category, severity, pat, msg in SEMGREP_FALLBACK_PATTERNS:
                for match in pat.finditer(text):
                    line_no = _line_number_at(text, match.start())
                    if rule_id == "vibeguard.hardcoded-jwt-secret":
                        val_m = re.search(r"[:=]\s*['\"]([^'\"]+)['\"]", match.group(0))
                        if val_m and val_m.group(1).strip().lower() in PLACEHOLDER_VALUES:
                            continue
                    findings.append(
                        make_static_finding(
                            finding_id="SA-000",
                            category=category,
                            severity=severity,
                            status="suspected",
                            title=msg,
                            description=msg,
                            location=f"{rel}:{line_no}",
                            evidence={
                                "source": "custom",
                                "rule_id": rule_id,
                                "file": rel,
                                "line": line_no,
                                "snippet": _snippet_at(text, line_no),
                            },
                        )
                    )

    return findings


def scan_static(
    repo_path: str | Path,
    *,
    skip_semgrep: bool = False,
    skip_bandit: bool = False,
    use_registry_rules: bool = False,
) -> dict[str, Any]:
    """Run A2 static code scanning (Semgrep, Bandit, custom rules) on repo_path."""
    root = Path(repo_path).resolve()
    all_findings: list[dict[str, Any]] = []
    tool_statuses: dict[str, str] = {}
    errors: list[str] = []

    if skip_semgrep:
        tool_statuses["semgrep"] = "skipped"
    else:
        sg_findings, sg_status, sg_errors = run_semgrep(root, use_registry_rules=use_registry_rules)
        tool_statuses["semgrep"] = sg_status
        all_findings.extend(sg_findings)
        errors.extend(sg_errors)

    if skip_bandit:
        tool_statuses["bandit"] = "skipped"
    else:
        bd_findings, bd_status, bd_errors = run_bandit(root)
        tool_statuses["bandit"] = bd_status
        all_findings.extend(bd_findings)
        errors.extend(bd_errors)

    need_fallbacks = tool_statuses["semgrep"] != "passed"
    custom_findings = run_custom_config_and_route_checks(root, include_code_fallbacks=need_fallbacks)
    tool_statuses["custom_rules"] = "passed"
    all_findings.extend(custom_findings)

    ranked = dedupe_and_rank(all_findings, id_prefix="SA")
    return {
        "tool_statuses": tool_statuses,
        "findings": ranked,
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m scanner.static")
    parser.add_argument("repo_path", help="Path to the target repository")
    parser.add_argument("--skip-semgrep", action="store_true", help="Skip Semgrep scan")
    parser.add_argument("--skip-bandit", action="store_true", help="Skip Bandit scan")
    parser.add_argument("--registry-rules", action="store_true", help="Also enable Semgrep registry packs")
    parser.add_argument("--output", help="Optional path to write JSON results")
    args = parser.parse_args(argv)

    result = scan_static(
        args.repo_path,
        skip_semgrep=args.skip_semgrep,
        skip_bandit=args.skip_bandit,
        use_registry_rules=args.registry_rules,
    )
    text = json.dumps(result, indent=2) + "\n"
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(text, encoding="utf-8")
    print(text, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
