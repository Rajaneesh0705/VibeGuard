"""Unified VibeGuard job runner orchestrating scanner, sandbox, and verifier."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Callable

from platform_core.verdict import compute_verdict
from sandbox.runner import stop_app
from sandbox.scan import scan as sandbox_scan
from scanner.scan import scan as static_scan
from verifier.pipeline import verify as verifier_verify


def _emit_progress(
    on_progress: Callable[[str, str], None] | None,
    stage: str,
    message: str,
) -> None:
    if on_progress is not None:
        try:
            on_progress(stage, message)
        except Exception:
            pass


def _merge_findings(
    static_report: dict[str, Any] | None,
    sandbox_report: dict[str, Any] | None,
    verifier_report: dict[str, Any] | None,
) -> list[dict[str, Any]]:
    """Merge findings from all stages into a deduplicated list in shared format."""
    sources: list[dict[str, Any]] = []
    # Verifier's findings already include combined static + sandbox + requirement findings
    # with fix_prompt populated, so process it first to keep populated fix_prompts.
    if isinstance(verifier_report, dict):
        sources.extend(f for f in (verifier_report.get("findings") or []) if isinstance(f, dict))
    if isinstance(static_report, dict):
        sources.extend(f for f in (static_report.get("findings") or []) if isinstance(f, dict))
    if isinstance(sandbox_report, dict):
        sources.extend(f for f in (sandbox_report.get("findings") or []) if isinstance(f, dict))

    merged: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for item in sources:
        key = (
            str(item.get("category") or "").strip().lower(),
            str(item.get("location") or "").strip().lower(),
            str(item.get("title") or "").strip().lower(),
        )
        if key in seen:
            continue
        seen.add(key)
        merged.append(item)
    return merged


def run_job(
    repo_path: str | Path,
    prompt_text: str,
    out_dir: str | Path = "output",
    on_progress: Callable[[str, str], None] | None = None,
) -> dict[str, Any]:
    """Run static scan, sandbox scan, and requirement verification, then write report.json."""
    resolved_repo = Path(repo_path).resolve()
    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    stage_statuses: dict[str, str] = {
        "static": "pending",
        "sandbox": "pending",
        "verifier": "pending",
    }
    errors: list[str] = []

    static_report: dict[str, Any] | None = None
    sandbox_report: dict[str, Any] | None = None
    verifier_report: dict[str, Any] | None = None
    handoff: dict[str, Any] | None = None
    container_id: str | None = None

    try:
        # 1. Static & dependency scan
        _emit_progress(on_progress, "static", "Running static and dependency scan...")
        try:
            static_report = static_scan(resolved_repo, out_dir=out_path)
            st_tools = static_report.get("stage_statuses") or {}
            if (
                static_report.get("status") == "failed"
                or st_tools.get("semgrep") in ("failed", "unavailable")
                or st_tools.get("bandit") in ("failed", "unavailable")
            ):
                stage_statuses["static"] = "failed"
                errors.extend(static_report.get("errors") or [])
            else:
                stage_statuses["static"] = "passed"
        except Exception as exc:
            stage_statuses["static"] = "failed"
            errors.append(f"static stage failed: {exc}")

        # 2. Sandbox runtime scan
        _emit_progress(on_progress, "sandbox", "Booting app and running sandbox security checks...")
        try:
            sandbox_report = sandbox_scan(resolved_repo, out_dir=out_path, keep_running=True)
            handoff_file = out_path / "handoff.json"
            if handoff_file.is_file():
                handoff = json.loads(handoff_file.read_text(encoding="utf-8"))
                container_id = handoff.get("container_id")
            if not container_id:
                container_id = sandbox_report.get("container_id")

            sb_stages = sandbox_report.get("stage_statuses") or {}
            if sandbox_report.get("status") == "failed" or sb_stages.get("boot") == "failed":
                stage_statuses["sandbox"] = "failed"
                if sandbox_report.get("error"):
                    errors.append(str(sandbox_report["error"]))
            else:
                stage_statuses["sandbox"] = "passed"
        except Exception as exc:
            stage_statuses["sandbox"] = "failed"
            errors.append(f"sandbox stage failed: {exc}")

        # 3. Verifier (Playwright requirements + fix prompts)
        if handoff is not None and stage_statuses["sandbox"] == "passed":
            _emit_progress(on_progress, "verifier", "Running requirement verification...")
            try:
                verifier_report = verifier_verify(
                    prompt_text,
                    handoff,
                    security_findings_report=sandbox_report,
                    static_findings_report=static_report,
                    out_dir=out_path,
                    repo_path=str(resolved_repo),
                )
                stage_statuses["verifier"] = "passed"
            except Exception as exc:
                stage_statuses["verifier"] = "failed"
                errors.append(f"verifier stage failed: {exc}")
        else:
            stage_statuses["verifier"] = "skipped"
            _emit_progress(on_progress, "verifier", "Skipped verifier (sandbox handoff unavailable).")
    finally:
        # 4. Always stop the container at the end, even on errors
        if container_id:
            _emit_progress(on_progress, "cleanup", f"Stopping container {container_id}...")
            try:
                stop_app(container_id)
            except Exception as exc:
                errors.append(f"container cleanup failed: {exc}")

    findings = _merge_findings(static_report, sandbox_report, verifier_report)
    verdict, reasons = compute_verdict(
        findings,
        stage_statuses,
        sandbox_report=sandbox_report,
        verifier_report=verifier_report,
    )

    report: dict[str, Any] = {
        "verdict": verdict,
        "reasons": reasons,
        "repo_path": str(resolved_repo),
        "stage_statuses": stage_statuses,
        "counts": {
            "total_findings": len(findings),
            "confirmed": sum(1 for f in findings if f.get("status") == "confirmed"),
            "suspected": sum(1 for f in findings if f.get("status") == "suspected"),
            "requirements_passed": (verifier_report or {}).get("counts", {}).get("passed", 0),
            "requirements_failed": (verifier_report or {}).get("counts", {}).get("failed", 0),
            "requirements_could_not_test": (verifier_report or {}).get("counts", {}).get("could_not_test", 0),
        },
        "findings": findings,
        "errors": errors,
        "report_path": str(out_path / "report.json"),
    }
    (out_path / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    _emit_progress(on_progress, "done", f"Finished with verdict: {verdict}")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m platform_core.pipeline")
    parser.add_argument("repo", help="Path to target repository")
    parser.add_argument("prompt_file", help="Path to app prompt markdown/text file")
    parser.add_argument("--out", default="output", help="Output directory")
    args = parser.parse_args(argv)

    prompt_text = Path(args.prompt_file).read_text(encoding="utf-8")
    report = run_job(
        args.repo,
        prompt_text,
        out_dir=args.out,
        on_progress=lambda stage, msg: print(f"[{stage}] {msg}", file=sys.stderr),
    )
    print(json.dumps({"verdict": report["verdict"], "reasons": report["reasons"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
