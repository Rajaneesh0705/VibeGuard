"""Unified sandbox scan pipeline combining boot, discovery, and all security test stages."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from sandbox.attacks import run_attacks_on_handoff
from sandbox.common import get_app_log_excerpt, mask_secrets
from sandbox.crossuser import run_crossuser_on_handoff
from sandbox.inputs import run_inputs_on_handoff
from sandbox.runner import MAX_LIFETIME_SECONDS, start_app, stop_app
from sandbox.session import discover_routes, provision_test_users


def _extract_env_values(env_vars: list[str] | None) -> list[str]:
    values: list[str] = []
    for item in env_vars or []:
        if "=" in item:
            _, val = item.split("=", 1)
            if val:
                values.append(val)
    return values


def _collect_user_secrets(users: list[dict[str, Any]]) -> list[str]:
    secrets_list: list[str] = []
    for user in users:
        for key in ("password", "token"):
            val = user.get(key)
            if isinstance(val, str) and val:
                secrets_list.append(val)
        for val in (user.get("auth_headers") or {}).values():
            if isinstance(val, str) and val:
                secrets_list.append(val)
    return secrets_list


def scan(
    repo_path: str | Path,
    *,
    out_dir: str | Path = "output",
    env_vars: list[str] | None = None,
    keep_running: bool = False,
) -> dict[str, Any]:
    """Boot app once, run crossuser, attacks, and inputs with isolated users, and write findings.json."""
    resolved_repo = Path(repo_path).resolve()
    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    findings_file = out_path / "findings.json"

    secrets_to_mask: list[str] = _extract_env_values(env_vars)

    stage_statuses: dict[str, str] = {
        "boot": "pending",
        "session": "pending",
        "crossuser": "pending",
        "attacks": "pending",
        "inputs": "pending",
    }

    start_res = start_app(str(resolved_repo), env_vars=env_vars)
    if not start_res["success"]:
        stage_statuses["boot"] = "failed"
        report = {
            "status": "failed",
            "repo_path": str(resolved_repo),
            "stack": start_res.get("stack"),
            "app_url": None,
            "stage_statuses": stage_statuses,
            "counts": {
                "total_checks": 0,
                "passed": 0,
                "confirmed": 0,
                "suspected": 0,
                "untested": 0,
                "skipped": 0,
            },
            "findings": [],
            "untested": [],
            "skipped": [],
            "findings_path": str(findings_file),
            "error": mask_secrets(start_res.get("error"), secrets_to_mask),
        }
        findings_file.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        return report

    stage_statuses["boot"] = "passed"
    app_url: str = start_res["app_url"]
    container_id: str = start_res["container_id"]
    stack: str | None = start_res.get("stack")
    expires_at = (datetime.now(timezone.utc) + timedelta(seconds=MAX_LIFETIME_SECONDS)).isoformat()

    all_findings: list[dict[str, Any]] = []
    untested: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    total_checks = 0
    passed_checks = 0
    routes: list[dict[str, Any]] = []
    handoff_written_path: str | None = None

    try:
        routes = discover_routes(resolved_repo, app_url=app_url)
        if not routes:
            stage_statuses["session"] = "failed"
            report = {
                "status": "failed",
                "repo_path": str(resolved_repo),
                "stack": stack,
                "app_url": app_url,
                "stage_statuses": stage_statuses,
                "counts": {
                    "total_checks": 0,
                    "passed": 0,
                    "confirmed": 0,
                    "suspected": 0,
                    "untested": 0,
                    "skipped": 0,
                },
                "findings": [],
                "untested": [],
                "skipped": [],
                "findings_path": str(findings_file),
                "error": "No routes discovered from Express source or OpenAPI spec",
            }
            findings_file.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
            return report

        stage_statuses["session"] = "passed"

        stages: list[tuple[str, Any]] = [
            ("crossuser", lambda h: run_crossuser_on_handoff(h, str(resolved_repo))),
            ("attacks", lambda h: run_attacks_on_handoff(h, str(resolved_repo))),
            ("inputs", lambda h: run_inputs_on_handoff(h, str(resolved_repo), env_vars=env_vars)),
        ]

        for stage_name, stage_fn in stages:
            try:
                users, err_stage, err_msg = provision_test_users(app_url, routes)
                if users is None:
                    stage_statuses[stage_name] = "failed"
                    untested.append(
                        {
                            "stage": stage_name,
                            "status": "could not test",
                            "reason": f"{err_stage}: {err_msg}",
                        }
                    )
                    continue

                secrets_to_mask.extend(_collect_user_secrets(users))
                stage_handoff = {
                    "app_url": app_url,
                    "container_id": container_id,
                    "expires_at": expires_at,
                    "users": users,
                    "routes": routes,
                }
                stage_res = stage_fn(stage_handoff)
                app_url = stage_handoff["app_url"]
                container_id = stage_handoff["container_id"]

                summary = stage_res.get("summary", {})
                total_checks += int(summary.get("total_checks", 0))
                passed_checks += int(summary.get("passed", 0))

                all_findings.extend(stage_res.get("findings", []))
                untested.extend(stage_res.get("could_not_test", []))
                untested.extend(stage_res.get("not_tested", []))
                skipped.extend(stage_res.get("skipped", []))
                stage_statuses[stage_name] = "passed"
            except Exception as exc:
                stage_statuses[stage_name] = "failed"
                untested.append(
                    {
                        "stage": stage_name,
                        "status": "could not test",
                        "reason": str(exc),
                    }
                )

        if keep_running:
            handoff_users, _es, _em = provision_test_users(app_url, routes)
            if handoff_users:
                secrets_to_mask.extend(_collect_user_secrets(handoff_users))
            handoff_obj = {
                "app_url": app_url,
                "container_id": container_id,
                "expires_at": expires_at,
                "users": handoff_users or [],
                "routes": routes,
            }
            handoff_file = out_path / "handoff.json"
            handoff_file.write_text(json.dumps(handoff_obj, indent=2) + "\n", encoding="utf-8")
            handoff_written_path = str(handoff_file)

        log_excerpt = get_app_log_excerpt(container_id, secrets_to_mask, max_lines=20)
    finally:
        if not keep_running:
            stop_app(container_id)

    # Deduplicate findings by (category, location, status) and assign unique IDs
    deduped: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str, str]] = set()
    for finding in all_findings:
        key = (
            str(finding.get("category", "")),
            str(finding.get("location", "")),
            str(finding.get("status", "")),
        )
        if key in seen_keys:
            continue
        seen_keys.add(key)

        cleaned = mask_secrets(finding, secrets_to_mask)
        cleaned["id"] = f"VG-{len(deduped) + 1:03d}"
        cleaned["status"] = "confirmed" if cleaned.get("status") == "confirmed" else "suspected"
        evidence = cleaned.setdefault("evidence", {})
        evidence.setdefault("screenshot", None)
        evidence["app_log_excerpt"] = log_excerpt
        deduped.append(cleaned)

    confirmed_count = sum(1 for f in deduped if f["status"] == "confirmed")
    suspected_count = sum(1 for f in deduped if f["status"] == "suspected")
    any_stage_failed = any(v == "failed" for v in stage_statuses.values())

    report = {
        "status": "partial" if any_stage_failed else "completed",
        "repo_path": str(resolved_repo),
        "stack": stack,
        "app_url": app_url,
        "stage_statuses": stage_statuses,
        "counts": {
            "total_checks": total_checks,
            "passed": passed_checks,
            "confirmed": confirmed_count,
            "suspected": suspected_count,
            "untested": len(untested),
            "skipped": len(skipped),
        },
        "findings": deduped,
        "untested": mask_secrets(untested, secrets_to_mask),
        "skipped": mask_secrets(skipped, secrets_to_mask),
        "findings_path": str(findings_file),
        "error": None,
    }
    if keep_running:
        report["container_id"] = container_id
        if handoff_written_path:
            report["handoff_path"] = handoff_written_path

    findings_file.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m sandbox.scan")
    parser.add_argument("repo_path", help="Path to the target application repository")
    parser.add_argument("--out", default="output", help="Output directory (default: output)")
    parser.add_argument(
        "--env",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="Environment variable to pass to the app container (repeatable)",
    )
    parser.add_argument(
        "--keep-running",
        action="store_true",
        help="Leave the sandboxed container running and write handoff.json",
    )

    args = parser.parse_args(argv)
    result = scan(
        args.repo_path,
        out_dir=args.out,
        env_vars=args.env,
        keep_running=args.keep_running,
    )
    summary_out = {
        "status": result["status"],
        "stack": result["stack"],
        "app_url": result["app_url"],
        "stage_statuses": result["stage_statuses"],
        "counts": result["counts"],
        "findings_path": result["findings_path"],
        "error": result["error"],
    }
    if args.keep_running and "container_id" in result:
        summary_out["container_id"] = result["container_id"]
    if args.keep_running and "handoff_path" in result:
        summary_out["handoff_path"] = result["handoff_path"]

    print(json.dumps(summary_out, indent=2))
    return 0 if result["status"] in ("completed", "partial") else 1


if __name__ == "__main__":
    sys.exit(main())
