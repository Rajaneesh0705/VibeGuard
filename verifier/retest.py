"""C4: Retest and regression loop with run history snapshots and before/after diff."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from verifier.playwright_runner import run_requirements


def _security_key(finding: dict[str, Any]) -> str:
    """Stable finding identity across runs (IDs like VG-001 can shift after fixes)."""
    category = str(finding.get("category") or "").strip().lower()
    location = str(finding.get("location") or "").strip()
    return f"{category}|{location}"


def build_run_snapshot(
    *,
    run_id: str | None = None,
    label: str = "run",
    repo_path: str | None = None,
    requirement_results: dict[str, Any] | None = None,
    security_report: dict[str, Any] | None = None,
    static_report: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Create a normalized, immutable run snapshot for before/after comparison."""
    ts = datetime.now(timezone.utc)
    rid = run_id or f"{label}_{ts.strftime('%Y%m%dT%H%M%SZ')}"

    req_map: dict[str, dict[str, Any]] = {}
    if requirement_results:
        for scn in requirement_results.get("scenarios") or []:
            sid = str(scn.get("scenario_id") or "")
            if not sid:
                continue
            req_map[sid] = {
                "scenario_id": sid,
                "requirement_id": scn.get("requirement_id"),
                "title": scn.get("title"),
                "type": scn.get("type"),
                "status": str(scn.get("status") or "could_not_test"),
                "reason": scn.get("reason"),
                "screenshot": scn.get("screenshot"),
            }

    sec_map: dict[str, dict[str, Any]] = {}
    for report in (security_report, static_report):
        if not report:
            continue
        for f in report.get("findings") or []:
            if not isinstance(f, dict):
                continue
            cat = str(f.get("category") or "")
            # Requirement findings are tracked under `requirements`
            if cat.lower() == "requirement verification":
                continue
            key = _security_key(f)
            sec_map[key] = {
                "key": key,
                "id": f.get("id"),
                "category": cat,
                "severity": f.get("severity"),
                "status": str(f.get("status") or "suspected"),
                "title": f.get("title"),
                "location": f.get("location"),
                "fix_prompt": f.get("fix_prompt", ""),
            }

    return {
        "run_id": rid,
        "label": label,
        "timestamp": ts.isoformat(),
        "repo_path": repo_path,
        "app_url": (requirement_results or {}).get("app_url") or (security_report or {}).get("app_url"),
        "requirements": req_map,
        "security_findings": sec_map,
        "summary": {
            "requirements_total": len(req_map),
            "requirements_passed": sum(1 for r in req_map.values() if r["status"] == "passed"),
            "requirements_failed": sum(1 for r in req_map.values() if r["status"] == "failed"),
            "requirements_could_not_test": sum(
                1 for r in req_map.values() if r["status"] == "could_not_test"
            ),
            "security_confirmed": sum(1 for f in sec_map.values() if f["status"] == "confirmed"),
            "security_suspected": sum(1 for f in sec_map.values() if f["status"] == "suspected"),
        },
    }


def save_run_snapshot(snapshot: dict[str, Any], runs_dir: str | Path) -> Path:
    """Persist a run snapshot JSON inside runs_dir."""
    directory = Path(runs_dir)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{snapshot['run_id']}.json"
    path.write_text(json.dumps(snapshot, indent=2) + "\n", encoding="utf-8")
    return path


def compare_runs(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    """Compare before and after run snapshots, flagging fixes and regressions."""
    before_reqs = before.get("requirements") or {}
    after_reqs = after.get("requirements") or {}

    req_changes: dict[str, list[dict[str, Any]]] = {
        "fixed": [],
        "still_failing": [],
        "regressed": [],
        "still_passing": [],
        "newly_untested": [],
        "resolved_untested": [],
        "new_scenarios": [],
    }

    all_scn_ids = sorted(set(before_reqs.keys()) | set(after_reqs.keys()))
    for sid in all_scn_ids:
        b = before_reqs.get(sid)
        a = after_reqs.get(sid)
        entry = {
            "scenario_id": sid,
            "requirement_id": (a or b or {}).get("requirement_id"),
            "title": (a or b or {}).get("title"),
            "before_status": b.get("status") if b else None,
            "after_status": a.get("status") if a else None,
            "after_reason": a.get("reason") if a else None,
            "after_screenshot": a.get("screenshot") if a else None,
        }
        if b is None:
            req_changes["new_scenarios"].append(entry)
            continue
        bs = b.get("status")
        as_ = a.get("status") if a else "could_not_test"
        if bs == "failed" and as_ == "passed":
            req_changes["fixed"].append(entry)
        elif bs == "failed" and as_ == "failed":
            req_changes["still_failing"].append(entry)
        elif bs == "passed" and as_ == "failed":
            req_changes["regressed"].append(entry)
        elif bs == "passed" and as_ == "passed":
            req_changes["still_passing"].append(entry)
        elif bs != "could_not_test" and as_ == "could_not_test":
            req_changes["newly_untested"].append(entry)
        elif bs == "could_not_test" and as_ == "passed":
            req_changes["resolved_untested"].append(entry)
        else:
            req_changes["still_failing"].append(entry)

    before_sec = before.get("security_findings") or {}
    after_sec = after.get("security_findings") or {}

    sec_changes: dict[str, list[dict[str, Any]]] = {
        "fixed": [],
        "still_failing": [],
        "regressed": [],
        "still_suspected": [],
        "new_suspected": [],
    }
    all_sec_keys = sorted(set(before_sec.keys()) | set(after_sec.keys()))
    for key in all_sec_keys:
        b = before_sec.get(key)
        a = after_sec.get(key)
        entry = {
            "key": key,
            "category": (a or b or {}).get("category"),
            "severity": (a or b or {}).get("severity"),
            "title": (a or b or {}).get("title"),
            "location": (a or b or {}).get("location"),
            "before_status": b.get("status") if b else "absent",
            "after_status": a.get("status") if a else "absent",
        }
        if b is not None and a is None:
            sec_changes["fixed"].append(entry)
        elif b is None and a is not None:
            if a.get("status") == "confirmed":
                sec_changes["regressed"].append(entry)
            else:
                sec_changes["new_suspected"].append(entry)
        elif b is not None and a is not None:
            if b.get("status") == "suspected" and a.get("status") == "confirmed":
                sec_changes["regressed"].append(entry)
            elif a.get("status") == "confirmed":
                sec_changes["still_failing"].append(entry)
            else:
                sec_changes["still_suspected"].append(entry)

    req_orig_failed = len(req_changes["fixed"]) + len(req_changes["still_failing"])
    sec_orig_failed = sum(1 for f in before_sec.values() if f.get("status") == "confirmed")
    sec_fixed = sum(1 for f in sec_changes["fixed"] if f.get("before_status") == "confirmed")
    total_orig_failed = req_orig_failed + sec_orig_failed
    total_fixed = len(req_changes["fixed"]) + sec_fixed

    regression_count = len(req_changes["regressed"]) + len(sec_changes["regressed"])

    return {
        "before_run_id": before.get("run_id"),
        "after_run_id": after.get("run_id"),
        "before_timestamp": before.get("timestamp"),
        "after_timestamp": after.get("timestamp"),
        "has_regressions": regression_count > 0,
        "regression_count": regression_count,
        "metrics": {
            "originally_failed": total_orig_failed,
            "fixed": total_fixed,
            "fix_rate": round(total_fixed / total_orig_failed, 4) if total_orig_failed > 0 else None,
            "requirement_fix_rate": (
                round(len(req_changes["fixed"]) / req_orig_failed, 4) if req_orig_failed > 0 else None
            ),
            "security_fix_rate": (
                round(sec_fixed / sec_orig_failed, 4) if sec_orig_failed > 0 else None
            ),
            "still_failing": len(req_changes["still_failing"]) + len(sec_changes["still_failing"]),
            "regressions": regression_count,
        },
        "before_summary": before.get("summary"),
        "after_summary": after.get("summary"),
        "requirements": req_changes,
        "security": sec_changes,
    }


def run_retest(
    before_snapshot: dict[str, Any],
    requirements_doc: dict[str, Any],
    *,
    handoff: dict[str, Any] | None = None,
    repo_path: str | Path | None = None,
    with_sandbox: bool = False,
    static_report: dict[str, Any] | None = None,
    out_dir: str | Path = "output",
    retries: int = 1,
) -> dict[str, Any]:
    """Rerun all failed AND previously passing tests and compare against before_snapshot."""
    out_path = Path(out_dir)
    runs_dir = out_path / "runs"
    security_report: dict[str, Any] | None = None
    active_handoff = handoff
    container_id: str | None = None

    try:
        if with_sandbox:
            if not repo_path:
                raise ValueError("repo_path is required when with_sandbox=True")
            from sandbox.scan import scan

            security_report = scan(
                repo_path,
                out_dir=out_path / "retest_sandbox",
                keep_running=True,
            )
            container_id = security_report.get("container_id")
            handoff_path = security_report.get("handoff_path")
            if handoff_path and Path(handoff_path).is_file():
                active_handoff = json.loads(Path(handoff_path).read_text(encoding="utf-8"))

        if not active_handoff:
            raise ValueError("Either handoff.json or with_sandbox=True with repo_path is required.")

        req_results = run_requirements(
            active_handoff,
            requirements_doc,
            out_dir=out_path / "retest_requirements",
            retries=retries,
        )
    finally:
        if container_id:
            try:
                from sandbox.runner import stop_app

                stop_app(container_id)
            except Exception:  # noqa: BLE001
                pass

    after_snapshot = build_run_snapshot(
        label="after",
        repo_path=str(repo_path) if repo_path else before_snapshot.get("repo_path"),
        requirement_results=req_results,
        security_report=security_report,
        static_report=static_report,
    )
    after_path = save_run_snapshot(after_snapshot, runs_dir)

    comparison = compare_runs(before_snapshot, after_snapshot)
    comparison["after_run_path"] = str(after_path)
    comparison_path = out_path / "comparison.json"
    comparison_path.write_text(json.dumps(comparison, indent=2) + "\n", encoding="utf-8")
    comparison["comparison_path"] = str(comparison_path)
    return comparison


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m verifier.retest")
    parser.add_argument("before_run", help="Path to baseline run snapshot JSON (e.g. output/runs/before_*.json)")
    parser.add_argument("requirements", help="Path to requirements.json")
    parser.add_argument("--handoff", help="Path to handoff.json of the fixed running app")
    parser.add_argument("--repo", help="Repo path (required with --with-sandbox)")
    parser.add_argument("--with-sandbox", action="store_true", help="Rerun sandbox.scan as part of regression test")
    parser.add_argument("--out", default="output", help="Output directory (default: output)")
    parser.add_argument("--retries", type=int, default=1, help="Retries per requirement scenario")
    args = parser.parse_args(argv)

    before = json.loads(Path(args.before_run).read_text(encoding="utf-8"))
    reqs = json.loads(Path(args.requirements).read_text(encoding="utf-8"))
    handoff = json.loads(Path(args.handoff).read_text(encoding="utf-8")) if args.handoff else None

    comp = run_retest(
        before,
        reqs,
        handoff=handoff,
        repo_path=args.repo,
        with_sandbox=args.with_sandbox,
        out_dir=args.out,
        retries=args.retries,
    )
    print(
        json.dumps(
            {
                "has_regressions": comp["has_regressions"],
                "regression_count": comp["regression_count"],
                "metrics": comp["metrics"],
                "comparison_path": comp["comparison_path"],
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
