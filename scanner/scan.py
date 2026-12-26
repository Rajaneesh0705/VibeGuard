"""Unified Stream A scanner combining A1 dependency checks and A2 static analysis."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from scanner.common import dedupe_and_rank
from scanner.deps import scan_dependencies
from scanner.static import scan_static


def scan(
    repo_path: str | Path,
    *,
    out_dir: str | Path = "output",
    offline: bool = False,
    skip_semgrep: bool = False,
    skip_bandit: bool = False,
    use_registry_rules: bool = False,
) -> dict[str, Any]:
    """Run dependency checks and static scanning on repo_path and write static_findings.json."""
    resolved_repo = Path(repo_path).resolve()
    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    findings_file = out_path / "static_findings.json"

    if not resolved_repo.is_dir():
        report = {
            "status": "failed",
            "repo_path": str(resolved_repo),
            "stage_statuses": {
                "deps": "failed",
                "semgrep": "pending",
                "bandit": "pending",
                "custom_rules": "pending",
            },
            "manifest_files": [],
            "counts": {
                "dependencies": 0,
                "direct_dependencies": 0,
                "total_findings": 0,
                "confirmed": 0,
                "suspected": 0,
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0,
            },
            "findings": [],
            "untested": [],
            "errors": [f"Repository path does not exist: {resolved_repo}"],
            "findings_path": str(findings_file),
            "error": f"Repository path does not exist: {resolved_repo}",
        }
        findings_file.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        return report

    deps_res = scan_dependencies(resolved_repo, offline=offline)
    static_res = scan_static(
        resolved_repo,
        skip_semgrep=skip_semgrep,
        skip_bandit=skip_bandit,
        use_registry_rules=use_registry_rules,
    )

    combined_raw = list(deps_res.get("findings", [])) + list(static_res.get("findings", []))
    findings = dedupe_and_rank(combined_raw, id_prefix="SA")

    stage_statuses = {
        "deps": "passed",
        **static_res.get("tool_statuses", {}),
    }
    errors = list(deps_res.get("errors", [])) + list(static_res.get("errors", []))
    untested = list(deps_res.get("untested", []))
    any_failed = any(v == "failed" for v in stage_statuses.values())

    report = {
        "status": "partial" if any_failed else "completed",
        "repo_path": str(resolved_repo),
        "stage_statuses": stage_statuses,
        "manifest_files": deps_res.get("manifest_files", []),
        "counts": {
            "dependencies": deps_res.get("dependency_count", 0),
            "direct_dependencies": deps_res.get("direct_count", 0),
            "total_findings": len(findings),
            "confirmed": sum(1 for f in findings if f["status"] == "confirmed"),
            "suspected": sum(1 for f in findings if f["status"] == "suspected"),
            "critical": sum(1 for f in findings if f["severity"] == "critical"),
            "high": sum(1 for f in findings if f["severity"] == "high"),
            "medium": sum(1 for f in findings if f["severity"] == "medium"),
            "low": sum(1 for f in findings if f["severity"] == "low"),
        },
        "findings": findings,
        "untested": untested,
        "errors": errors,
        "findings_path": str(findings_file),
        "error": None,
    }
    findings_file.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m scanner.scan")
    parser.add_argument("repo_path", help="Path to the target application repository")
    parser.add_argument("--out", default="output", help="Output directory (default: output)")
    parser.add_argument("--offline", action="store_true", help="Skip npm/PyPI registry and OSV.dev network checks")
    parser.add_argument("--skip-semgrep", action="store_true", help="Skip Semgrep scanning")
    parser.add_argument("--skip-bandit", action="store_true", help="Skip Bandit scanning")
    parser.add_argument("--registry-rules", action="store_true", help="Also enable Semgrep registry rule packs")
    args = parser.parse_args(argv)

    result = scan(
        args.repo_path,
        out_dir=args.out,
        offline=args.offline,
        skip_semgrep=args.skip_semgrep,
        skip_bandit=args.skip_bandit,
        use_registry_rules=args.registry_rules,
    )
    summary_out = {
        "status": result["status"],
        "stage_statuses": result["stage_statuses"],
        "manifest_files": result["manifest_files"],
        "counts": result["counts"],
        "findings_path": result["findings_path"],
        "error": result["error"],
    }
    print(json.dumps(summary_out, indent=2))
    return 0 if result["status"] in ("completed", "partial") else 1


if __name__ == "__main__":
    sys.exit(main())
