"""Unified Stream C CLI and Python API for Vamsi's FastAPI job runner."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from verifier.fix_prompts import populate_fix_prompts
from verifier.playwright_runner import run_requirements
from verifier.requirements import extract_requirements
from verifier.retest import build_run_snapshot, save_run_snapshot


def verify(
    prompt_text: str,
    handoff: dict[str, Any],
    *,
    security_findings_report: dict[str, Any] | None = None,
    static_findings_report: dict[str, Any] | None = None,
    out_dir: str | Path = "output",
    provider: str | None = None,
    use_llm: bool = True,
    allow_fallback: bool = True,
    retries: int = 1,
    label: str = "before",
    repo_path: str | None = None,
) -> dict[str, Any]:
    """Run C1 (extract), C2 (Playwright), C3 (fix prompts), and save C4 baseline snapshot."""
    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    reqs_path = out_path / "requirements.json"
    reqs_doc = extract_requirements(
        prompt_text,
        routes=list(handoff.get("routes") or []),
        provider=provider if use_llm else "__disabled__",
        allow_fallback=allow_fallback,
        out_path=reqs_path,
    )

    req_results = run_requirements(
        handoff,
        reqs_doc,
        out_dir=out_path,
        retries=retries,
    )

    # Combine findings from Streams A, B, and C so C3 populates fix prompts for all of them.
    combined_findings: list[dict[str, Any]] = []
    for source_report in (static_findings_report, security_findings_report, req_results):
        if isinstance(source_report, dict):
            for item in source_report.get("findings") or []:
                if isinstance(item, dict):
                    combined_findings.append(item)

    fixed_combined = populate_fix_prompts(
        {"findings": combined_findings},
        provider=provider,
        use_llm=use_llm,
        out_path=out_path / "findings_with_fixes.json",
    )

    # Also populate fix_prompt directly inside requirement_results.json
    req_results_with_fixes = populate_fix_prompts(
        req_results,
        provider=provider,
        use_llm=use_llm,
        out_path=out_path / "requirement_results.json",
    )

    snapshot = build_run_snapshot(
        label=label,
        repo_path=repo_path,
        requirement_results=req_results_with_fixes,
        security_report=security_findings_report,
        static_report=static_findings_report,
    )
    snapshot_path = save_run_snapshot(snapshot, out_path / "runs")

    return {
        "status": "completed",
        "requirements_source": reqs_doc["source"],
        "requirements_path": str(reqs_path),
        "requirement_results_path": str(out_path / "requirement_results.json"),
        "findings_with_fixes_path": str(out_path / "findings_with_fixes.json"),
        "run_snapshot_path": str(snapshot_path),
        "pass_rate": req_results_with_fixes["pass_rate"],
        "counts": req_results_with_fixes["counts"],
        "undeclared_routes": reqs_doc["undeclared_routes"],
        "findings": fixed_combined["findings"],
        "traceability": req_results_with_fixes["traceability"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m verifier.pipeline")
    parser.add_argument("prompt_file", help="Path to original app prompt file")
    parser.add_argument("handoff", help="Path to handoff.json from sandbox.scan --keep-running")
    parser.add_argument("--findings", help="Optional runtime findings.json from sandbox.scan")
    parser.add_argument("--static-findings", help="Optional static_findings.json from Stream A")
    parser.add_argument("--out", default="output", help="Output directory (default: output)")
    parser.add_argument("--provider", help="Preferred LLM provider (gemini|openai|anthropic)")
    parser.add_argument("--no-llm", action="store_true", help="Disable LLM calls and use deterministic fallbacks")
    parser.add_argument("--retries", type=int, default=1, help="Retries per failing scenario")
    parser.add_argument("--label", default="before", help="Run snapshot label (default: before)")
    args = parser.parse_args(argv)

    prompt_text = Path(args.prompt_file).read_text(encoding="utf-8")
    handoff = json.loads(Path(args.handoff).read_text(encoding="utf-8"))
    sec = json.loads(Path(args.findings).read_text(encoding="utf-8")) if args.findings else None
    static = json.loads(Path(args.static_findings).read_text(encoding="utf-8")) if args.static_findings else None

    res = verify(
        prompt_text,
        handoff,
        security_findings_report=sec,
        static_findings_report=static,
        out_dir=args.out,
        provider=args.provider,
        use_llm=not args.no_llm,
        retries=args.retries,
        label=args.label,
        repo_path=(sec or {}).get("repo_path"),
    )
    print(
        json.dumps(
            {
                "status": res["status"],
                "requirements_source": res["requirements_source"],
                "pass_rate": res["pass_rate"],
                "counts": res["counts"],
                "undeclared_routes": len(res["undeclared_routes"]),
                "total_findings_with_fixes": len(res["findings"]),
                "run_snapshot_path": res["run_snapshot_path"],
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
