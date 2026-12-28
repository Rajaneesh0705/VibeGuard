"""Benchmark evaluation runner for VibeGuard vs. plain LLM code review baseline (A4)."""

from __future__ import annotations

import argparse
import json
import math
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from eval.baseline_llm import load_saved_baseline, run_llm_baseline
from eval.metrics import aggregate_metrics, score_planted_bugs
from scanner.scan import scan as run_static_scan

DEFAULT_GROUND_TRUTH = Path("benchmark/ground_truth.json")


def _fmt_pct(val: float | None) -> str:
    if val is None:
        return "N/A"
    return f"{val * 100:.1f}%"


def _is_valid_rate(val: Any) -> bool:
    if not isinstance(val, (int, float)) or isinstance(val, bool):
        return False
    fval = float(val)
    return math.isfinite(fval) and 0.0 <= fval <= 1.0


def _load_req_pass_rates(path: Path | None) -> dict[str, float]:
    """Load optional Stream C requirement pass rates keyed by app_id."""
    if path is None or not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    rates: dict[str, float] = {}
    if isinstance(data, dict):
        for app_id, val in data.items():
            if _is_valid_rate(val):
                rates[str(app_id)] = float(val)
            elif isinstance(val, dict) and _is_valid_rate(val.get("pass_rate")):
                rates[str(app_id)] = float(val["pass_rate"])
    return rates


def render_markdown_report(
    *,
    generated_at: str,
    vibeguard_summary: dict[str, Any],
    baseline_summary: dict[str, Any] | None,
    per_app_vg: list[dict[str, Any]],
    per_app_baseline: list[dict[str, Any]] | None,
) -> str:
    lines: list[str] = [
        "# VibeGuard Evaluation Results",
        "",
        f"Generated: `{generated_at}`",
        "",
        "## Headline Metrics",
        "",
    ]

    if baseline_summary is not None:
        lines.extend([
            "| Metric | VibeGuard | Plain LLM Baseline |",
            "|---|---:|---:|",
            f"| Apps evaluated | {vibeguard_summary['total_apps']} | {baseline_summary['total_apps']} |",
            f"| Boot rate | {_fmt_pct(vibeguard_summary['boot_rate'])} ({vibeguard_summary['boot_passed']}/{vibeguard_summary['boot_tested']}) | N/A (static only) |",
            f"| Confirmed vulnerability rate | {_fmt_pct(vibeguard_summary['confirmed_vulnerability_rate'])} ({vibeguard_summary['apps_with_confirmed']}/{vibeguard_summary['total_apps']}) | {_fmt_pct(baseline_summary['confirmed_vulnerability_rate'])} (0 confirmed) |",
            f"| Suspicious dependency rate | {_fmt_pct(vibeguard_summary['suspicious_dependency_rate'])} ({vibeguard_summary['apps_with_dep_issue']}/{vibeguard_summary['total_apps']}) | {_fmt_pct(baseline_summary['suspicious_dependency_rate'])} |",
            f"| Requirement pass rate (Stream C) | {_fmt_pct(vibeguard_summary['requirement_pass_rate'])} | N/A |",
            f"| Planted bugs found | {vibeguard_summary['planted_bugs']['found']}/{vibeguard_summary['planted_bugs']['total']} | {baseline_summary['planted_bugs']['found']}/{baseline_summary['planted_bugs']['total']} |",
            f"| Planted bugs missed | {vibeguard_summary['planted_bugs']['missed']} | {baseline_summary['planted_bugs']['missed']} |",
            f"| False alarms (non-dep) | {vibeguard_summary['planted_bugs']['false_alarms']} | {baseline_summary['planted_bugs']['false_alarms']} |",
            f"| Precision (non-dep) | {_fmt_pct(vibeguard_summary['planted_bugs']['precision'])} | {_fmt_pct(baseline_summary['planted_bugs']['precision'])} |",
            f"| Recall (planted bugs) | {_fmt_pct(vibeguard_summary['planted_bugs']['recall'])} | {_fmt_pct(baseline_summary['planted_bugs']['recall'])} |",
        ])
    else:
        lines.extend([
            "| Metric | VibeGuard |",
            "|---|---:|",
            f"| Apps evaluated | {vibeguard_summary['total_apps']} |",
            f"| Boot rate | {_fmt_pct(vibeguard_summary['boot_rate'])} ({vibeguard_summary['boot_passed']}/{vibeguard_summary['boot_tested']}) |",
            f"| Confirmed vulnerability rate | {_fmt_pct(vibeguard_summary['confirmed_vulnerability_rate'])} ({vibeguard_summary['apps_with_confirmed']}/{vibeguard_summary['total_apps']}) |",
            f"| Suspicious dependency rate | {_fmt_pct(vibeguard_summary['suspicious_dependency_rate'])} ({vibeguard_summary['apps_with_dep_issue']}/{vibeguard_summary['total_apps']}) |",
            f"| Requirement pass rate (Stream C) | {_fmt_pct(vibeguard_summary['requirement_pass_rate'])} |",
            f"| Planted bugs found | {vibeguard_summary['planted_bugs']['found']}/{vibeguard_summary['planted_bugs']['total']} |",
            f"| Planted bugs missed | {vibeguard_summary['planted_bugs']['missed']} |",
            f"| False alarms (non-dep) | {vibeguard_summary['planted_bugs']['false_alarms']} |",
            f"| Precision (non-dep) | {_fmt_pct(vibeguard_summary['planted_bugs']['precision'])} |",
            f"| Recall (planted bugs) | {_fmt_pct(vibeguard_summary['planted_bugs']['recall'])} |",
        ])

    lines.extend([
        "",
        "## Per-App Breakdown (VibeGuard)",
        "",
        "| App | Tool | Boot | Static | Runtime | Deps | Confirmed | Planted Found | Missed | False Alarms |",
        "|---|---|---|---:|---:|---:|---:|---:|---:|---:|",
    ])
    for app in per_app_vg:
        sc = app["planted_bug_score"]
        lines.append(
            f"| `{app['app_id']}` | `{app['tool']}` | `{app['boot_status']}` "
            f"| {app['static_findings']} | {app['runtime_findings']} | {app['dep_findings']} "
            f"| {app['confirmed_findings']} | {sc['found_count']}/{sc['total_planted']} "
            f"| {sc['missed_count']} | {sc['false_alarm_count']} |"
        )

    if per_app_baseline is not None:
        lines.extend([
            "",
            "## Per-App Breakdown (Plain LLM Baseline)",
            "",
            "| App | Status | Findings | Planted Found | Missed | False Alarms |",
            "|---|---|---:|---:|---:|---:|",
        ])
        for app in per_app_baseline:
            sc = app["planted_bug_score"]
            lines.append(
                f"| `{app['app_id']}` | `{app.get('llm_status', 'passed')}` | {len(app['findings'])} "
                f"| {sc['found_count']}/{sc['total_planted']} | {sc['missed_count']} | {sc['false_alarm_count']} |"
            )

    lines.extend([
        "",
        "## Notes",
        "",
        "- Non-dependency findings not matching a ground-truth entry are counted as false alarms.",
        "- Dependency CVE/typosquat findings are tracked under **Suspicious dependency rate** and excluded from false-alarm counts so real CVEs in shared lockfiles (e.g., `vite@6.2.0`) do not distort code-bug precision.",
        "- Plain LLM baselines cannot execute apps or verify exploitability, so their findings are always classified as `suspected` (never `confirmed`).",
        "",
    ])
    return "\n".join(lines)


def run_evaluation(
    *,
    ground_truth_path: Path = DEFAULT_GROUND_TRUTH,
    out_dir: Path = Path("eval/results"),
    with_sandbox: bool = False,
    offline: bool = False,
    run_llm: bool = False,
    baseline_dir: Path | None = None,
    requirements_file: Path | None = None,
    app_filter: set[str] | None = None,
) -> dict[str, Any]:
    gt_data = json.loads(ground_truth_path.read_text(encoding="utf-8"))
    apps = list(gt_data.get("apps") or [])
    if app_filter:
        apps = [a for a in apps if a.get("app_id") in app_filter]

    req_rates = _load_req_pass_rates(requirements_file)
    out_dir.mkdir(parents=True, exist_ok=True)
    scans_dir = out_dir / "scans"
    scans_dir.mkdir(parents=True, exist_ok=True)

    sandbox_scan_fn = None
    if with_sandbox:
        from sandbox.scan import scan as sandbox_scan_fn

    per_app_vg: list[dict[str, Any]] = []
    per_app_baseline: list[dict[str, Any]] = []
    use_baseline = run_llm or (baseline_dir is not None)

    for entry in apps:
        app_id = str(entry["app_id"])
        app_path = Path(entry["path"]).resolve()
        planted_bugs = list(entry.get("planted_bugs") or [])
        app_out = scans_dir / app_id
        app_out.mkdir(parents=True, exist_ok=True)

        if not app_path.is_dir():
            score = score_planted_bugs([], planted_bugs, ignore_dep_findings_for_fp=True)
            per_app_vg.append(
                {
                    "app_id": app_id,
                    "path": str(entry["path"]),
                    "prompt_id": entry.get("prompt_id"),
                    "tool": entry.get("tool"),
                    "boot_status": "missing",
                    "requirement_pass_rate": req_rates.get(app_id),
                    "static_findings": 0,
                    "runtime_findings": 0,
                    "dep_findings": 0,
                    "confirmed_findings": 0,
                    "findings": [],
                    "planted_bug_score": score,
                    "error": f"App directory not found: {app_path}",
                }
            )
            if use_baseline:
                llm_score = score_planted_bugs([], planted_bugs, ignore_dep_findings_for_fp=True)
                per_app_baseline.append(
                    {
                        "app_id": app_id,
                        "llm_status": "skipped",
                        "llm_error": f"App directory not found: {app_path}",
                        "findings": [],
                        "planted_bug_score": llm_score,
                    }
                )
            continue

        static_rep = run_static_scan(app_path, out_dir=app_out, offline=offline)
        static_all = list(static_rep.get("findings") or [])
        dep_findings = [f for f in static_all if (f.get("evidence") or {}).get("source") == "deps"]
        static_code_findings = [f for f in static_all if (f.get("evidence") or {}).get("source") != "deps"]

        runtime_findings: list[dict[str, Any]] = []
        boot_status = "skipped"
        if sandbox_scan_fn is not None:
            rt_rep = sandbox_scan_fn(app_path, out_dir=app_out)
            boot_status = str((rt_rep.get("stage_statuses") or {}).get("boot") or "failed")
            runtime_findings = list(rt_rep.get("findings") or [])

        combined = static_all + runtime_findings
        score = score_planted_bugs(combined, planted_bugs, ignore_dep_findings_for_fp=True)

        per_app_vg.append(
            {
                "app_id": app_id,
                "path": str(entry["path"]),
                "prompt_id": entry.get("prompt_id"),
                "tool": entry.get("tool"),
                "boot_status": boot_status,
                "requirement_pass_rate": req_rates.get(app_id),
                "static_findings": len(static_code_findings),
                "runtime_findings": len(runtime_findings),
                "dep_findings": len(dep_findings),
                "confirmed_findings": sum(1 for f in combined if f.get("status") == "confirmed"),
                "findings": combined,
                "planted_bug_score": score,
            }
        )

        if use_baseline:
            llm_status = "skipped"
            llm_error: str | None = None
            llm_findings: list[dict[str, Any]] = []
            if baseline_dir is not None:
                saved_file = baseline_dir / f"{app_id}.json"
                if saved_file.is_file():
                    try:
                        llm_findings = load_saved_baseline(saved_file)
                        llm_status = "loaded"
                    except (OSError, ValueError, json.JSONDecodeError) as exc:
                        llm_status = "failed"
                        llm_error = str(exc)
            elif run_llm:
                llm_res = run_llm_baseline(app_path)
                llm_status = str(llm_res["status"])
                llm_error = llm_res.get("error")
                llm_findings = list(llm_res.get("findings") or [])
                (app_out / "llm_baseline.json").write_text(
                    json.dumps(llm_res, indent=2) + "\n", encoding="utf-8"
                )
            llm_score = score_planted_bugs(llm_findings, planted_bugs, ignore_dep_findings_for_fp=True)
            per_app_baseline.append(
                {
                    "app_id": app_id,
                    "llm_status": llm_status,
                    "llm_error": llm_error,
                    "findings": llm_findings,
                    "planted_bug_score": llm_score,
                }
            )

    generated_at = datetime.now(timezone.utc).isoformat()
    vg_summary = aggregate_metrics(per_app_vg, system_name="VibeGuard")
    bl_summary = (
        aggregate_metrics(per_app_baseline, system_name="Plain LLM Baseline")
        if use_baseline
        else None
    )

    summary_payload = {
        "generated_at": generated_at,
        "ground_truth": str(ground_truth_path),
        "with_sandbox": with_sandbox,
        "offline": offline,
        "vibeguard": vg_summary,
        "baseline_llm": bl_summary,
    }
    raw_payload = {
        **summary_payload,
        "per_app_vibeguard": per_app_vg,
        "per_app_baseline": per_app_baseline if use_baseline else None,
    }

    (out_dir / "summary.json").write_text(json.dumps(summary_payload, indent=2) + "\n", encoding="utf-8")
    (out_dir / "raw_results.json").write_text(json.dumps(raw_payload, indent=2) + "\n", encoding="utf-8")
    md = render_markdown_report(
        generated_at=generated_at,
        vibeguard_summary=vg_summary,
        baseline_summary=bl_summary,
        per_app_vg=per_app_vg,
        per_app_baseline=per_app_baseline if use_baseline else None,
    )
    (out_dir / "RESULTS.md").write_text(md, encoding="utf-8")
    return summary_payload


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m eval.run_eval")
    parser.add_argument("--ground-truth", default=str(DEFAULT_GROUND_TRUTH), help="Path to ground_truth.json")
    parser.add_argument("--out", default="eval/results", help="Output directory (default: eval/results)")
    parser.add_argument("--with-sandbox", action="store_true", help="Also run Stream B Docker sandbox scans")
    parser.add_argument("--offline", action="store_true", help="Skip npm/PyPI/OSV network calls in scanner")
    parser.add_argument("--run-llm-baseline", action="store_true", help="Call LLM API for plain code-review baseline")
    parser.add_argument("--baseline-dir", help="Directory of saved <app_id>.json baseline LLM review outputs")
    parser.add_argument("--requirements-file", help="Optional JSON file mapping app_id -> requirement pass rate (Stream C)")
    parser.add_argument("--apps", nargs="*", help="Optional subset of app_ids to evaluate")
    args = parser.parse_args(argv)

    summary = run_evaluation(
        ground_truth_path=Path(args.ground_truth),
        out_dir=Path(args.out),
        with_sandbox=args.with_sandbox,
        offline=args.offline,
        run_llm=args.run_llm_baseline,
        baseline_dir=Path(args.baseline_dir) if args.baseline_dir else None,
        requirements_file=Path(args.requirements_file) if args.requirements_file else None,
        app_filter=set(args.apps) if args.apps else None,
    )
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
