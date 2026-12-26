"""Cross-user access (BOLA / IDOR) test runner for sandboxed applications."""

from __future__ import annotations

import argparse
import json
import secrets
import sys
from pathlib import Path
from typing import Any

from sandbox.common import (
    build_payload,
    create_marker_record,
    group_id_resources,
    http_request,
    make_finding,
    resolve_item_url,
)
from sandbox.runner import stop_app
from sandbox.session import run_session


def run_crossuser_tests(
    repo_path_str: str,
    *,
    env_vars: list[str] | None = None,
    output_path_str: str = "output/findings.json",
) -> dict[str, Any]:
    """Boot app via sandbox.session, run cross-user BOLA tests, write findings.json, and stop app."""
    session_res = run_session(repo_path_str, env_vars=env_vars)
    if not session_res["success"]:
        return {
            "success": False,
            "error": session_res.get("error"),
            "stage_failed": session_res.get("stage_failed"),
            "findings_path": None,
        }

    handoff = json.loads(Path(session_res["handoff_path"]).read_text(encoding="utf-8"))
    app_url: str = handoff["app_url"]
    container_id: str = handoff["container_id"]
    routes: list[dict[str, Any]] = handoff["routes"]
    user_a = handoff["users"][0]
    user_b = handoff["users"][1]

    findings: list[dict[str, Any]] = []
    could_not_test: list[dict[str, Any]] = []
    passed_count = 0
    total_checks = 0

    try:
        resources = group_id_resources(routes)
        if not resources:
            could_not_test.append(
                {
                    "resource": None,
                    "operation": "all",
                    "status": "could not test",
                    "reason": "No ID-based routes discovered",
                }
            )

        for res in resources:
            create_route = res["create"]
            read_route = res["read"]
            update_route = res["update"]
            delete_route = res["delete"]
            param_name = res["param_name"]

            for op_name, op_route in (("read", read_route), ("update", update_route), ("delete", delete_route)):
                if op_route is None:
                    continue
                total_checks += 1

                if create_route is None:
                    could_not_test.append(
                        {
                            "resource": res["base_path"],
                            "operation": op_name,
                            "location": f"{op_route['method']} {op_route['path']}",
                            "status": "could not test",
                            "reason": f"No POST create route found for {res['base_path']}",
                        }
                    )
                    continue

                rec_id, marker, create_resp = create_marker_record(app_url, create_route, param_name, user_a)
                if not rec_id:
                    could_not_test.append(
                        {
                            "resource": res["base_path"],
                            "operation": op_name,
                            "location": f"{op_route['method']} {op_route['path']}",
                            "status": "could not test",
                            "reason": f"Could not create test record as userA (status {create_resp['status']})",
                        }
                    )
                    continue

                if read_route is not None:
                    control_url = resolve_item_url(app_url, read_route["path"], param_name, rec_id)
                    control_resp = http_request("GET", control_url, headers=user_a["auth_headers"])
                    if not (200 <= control_resp["status"] < 300) or marker not in control_resp["body_text"]:
                        could_not_test.append(
                            {
                                "resource": res["base_path"],
                                "operation": op_name,
                                "location": f"{op_route['method']} {op_route['path']}",
                                "status": "could not test",
                                "reason": f"Control check failed for userA (status {control_resp['status']})",
                            }
                        )
                        continue
                else:
                    control_resp = create_resp

                target_url = resolve_item_url(app_url, op_route["path"], param_name, rec_id)

                if op_name == "read":
                    attack_resp = http_request("GET", target_url, headers=user_b["auth_headers"])
                    if attack_resp["status"] in (401, 403, 404) and marker not in attack_resp["body_text"]:
                        passed_count += 1
                    elif 200 <= attack_resp["status"] < 300:
                        status = "confirmed" if marker in attack_resp["body_text"] else "suspected"
                        findings.append(
                            make_finding(
                                finding_id=f"BOLA-{len(findings) + 1:03d}",
                                category="Broken Object Level Authorization (BOLA / IDOR)",
                                severity="high",
                                status=status,
                                title=f"Cross-user read allowed on {op_route['method']} {op_route['path']}",
                                description=(
                                    f"Authenticated userB was able to read a record owned by userA via "
                                    f"{op_route['method']} {op_route['path']} without ownership enforcement."
                                ),
                                location=f"{op_route['method']} {op_route['path']}",
                                control_resp=control_resp,
                                attack_resp=attack_resp,
                                verify_resp=attack_resp,
                                steps=[
                                    f"userA creates a record via POST {create_route['path']} containing marker {marker}.",
                                    f"Control check: userA fetches GET {read_route['path']} and sees {marker}.",
                                    f"userB sends GET {op_route['path']} for userA's record ID {rec_id}.",
                                    f"Response returned HTTP {attack_resp['status']} containing userA's marker.",
                                ],
                            )
                        )
                    else:
                        could_not_test.append(
                            {
                                "resource": res["base_path"],
                                "operation": "read",
                                "location": f"{op_route['method']} {op_route['path']}",
                                "status": "could not test",
                                "reason": f"Unexpected HTTP status {attack_resp['status']}",
                            }
                        )

                elif op_name == "update":
                    new_marker = f"vg_updated_{secrets.token_hex(6)}"
                    update_payload = build_payload(op_route.get("body_fields", []), new_marker)
                    attack_resp = http_request(
                        op_route["method"],
                        target_url,
                        headers=user_b["auth_headers"],
                        body=update_payload,
                    )

                    verify_url = (
                        resolve_item_url(app_url, read_route["path"], param_name, rec_id)
                        if read_route is not None
                        else None
                    )
                    verify_resp = (
                        http_request("GET", verify_url, headers=user_a["auth_headers"])
                        if verify_url is not None
                        else None
                    )

                    if attack_resp["status"] in (401, 403, 404):
                        if verify_resp is None or new_marker not in verify_resp["body_text"]:
                            passed_count += 1
                        else:
                            findings.append(
                                make_finding(
                                    finding_id=f"BOLA-{len(findings) + 1:03d}",
                                    category="Broken Object Level Authorization (BOLA / IDOR)",
                                    severity="high",
                                    status="confirmed",
                                    title=f"Cross-user update allowed on {op_route['method']} {op_route['path']}",
                                    description=(
                                        f"Authenticated userB was able to update a record owned by userA via "
                                        f"{op_route['method']} {op_route['path']} without ownership enforcement."
                                    ),
                                    location=f"{op_route['method']} {op_route['path']}",
                                    control_resp=control_resp,
                                    attack_resp=attack_resp,
                                    verify_resp=verify_resp,
                                    steps=[
                                        f"userA creates a record via POST {create_route['path']} with marker {marker}.",
                                        f"userB sends {op_route['method']} {op_route['path']} with {new_marker}.",
                                        f"userA fetches the record and observes {new_marker} despite HTTP {attack_resp['status']}.",
                                    ],
                                )
                            )
                    elif 200 <= attack_resp["status"] < 300:
                        if verify_resp is not None and 200 <= verify_resp["status"] < 300 and new_marker in verify_resp["body_text"]:
                            status = "confirmed"
                        else:
                            status = "suspected"
                        findings.append(
                            make_finding(
                                finding_id=f"BOLA-{len(findings) + 1:03d}",
                                category="Broken Object Level Authorization (BOLA / IDOR)",
                                severity="high",
                                status=status,
                                title=f"Cross-user update allowed on {op_route['method']} {op_route['path']}",
                                description=(
                                    f"Authenticated userB was able to update a record owned by userA via "
                                    f"{op_route['method']} {op_route['path']} without ownership enforcement."
                                ),
                                location=f"{op_route['method']} {op_route['path']}",
                                control_resp=control_resp,
                                attack_resp=attack_resp,
                                verify_resp=verify_resp,
                                steps=[
                                    f"userA creates a record via POST {create_route['path']} with marker {marker}.",
                                    f"userB sends {op_route['method']} {op_route['path']} for ID {rec_id} with {new_marker}.",
                                    f"userA fetches the record and sees the modified marker {new_marker}.",
                                ],
                            )
                        )
                    else:
                        could_not_test.append(
                            {
                                "resource": res["base_path"],
                                "operation": "update",
                                "location": f"{op_route['method']} {op_route['path']}",
                                "status": "could not test",
                                "reason": f"Unexpected HTTP status {attack_resp['status']}",
                            }
                        )

                elif op_name == "delete":
                    attack_resp = http_request("DELETE", target_url, headers=user_b["auth_headers"])
                    verify_url = (
                        resolve_item_url(app_url, read_route["path"], param_name, rec_id)
                        if read_route is not None
                        else None
                    )
                    verify_resp = (
                        http_request("GET", verify_url, headers=user_a["auth_headers"])
                        if verify_url is not None
                        else None
                    )

                    if attack_resp["status"] in (401, 403, 404):
                        if verify_resp is None or (200 <= verify_resp["status"] < 300 and marker in verify_resp["body_text"]):
                            passed_count += 1
                        else:
                            findings.append(
                                make_finding(
                                    finding_id=f"BOLA-{len(findings) + 1:03d}",
                                    category="Broken Object Level Authorization (BOLA / IDOR)",
                                    severity="high",
                                    status="confirmed" if verify_resp["status"] == 404 else "suspected",
                                    title=f"Cross-user delete allowed on {op_route['method']} {op_route['path']}",
                                    description=(
                                        f"Authenticated userB was able to delete a record owned by userA via "
                                        f"{op_route['method']} {op_route['path']} without ownership enforcement."
                                    ),
                                    location=f"{op_route['method']} {op_route['path']}",
                                    control_resp=control_resp,
                                    attack_resp=attack_resp,
                                    verify_resp=verify_resp,
                                    steps=[
                                        f"userA creates a record via POST {create_route['path']} with marker {marker}.",
                                        f"userB sends DELETE {op_route['path']} for ID {rec_id}.",
                                        f"userA can no longer fetch the record (HTTP {verify_resp['status']}).",
                                    ],
                                )
                            )
                    elif 200 <= attack_resp["status"] < 300:
                        if verify_resp is not None and verify_resp["status"] == 404:
                            status = "confirmed"
                        else:
                            status = "suspected"
                        findings.append(
                            make_finding(
                                finding_id=f"BOLA-{len(findings) + 1:03d}",
                                category="Broken Object Level Authorization (BOLA / IDOR)",
                                severity="high",
                                status=status,
                                title=f"Cross-user delete allowed on {op_route['method']} {op_route['path']}",
                                description=(
                                    f"Authenticated userB was able to delete a record owned by userA via "
                                    f"{op_route['method']} {op_route['path']} without ownership enforcement."
                                ),
                                location=f"{op_route['method']} {op_route['path']}",
                                control_resp=control_resp,
                                attack_resp=attack_resp,
                                verify_resp=verify_resp,
                                steps=[
                                    f"userA creates a record via POST {create_route['path']} with marker {marker}.",
                                    f"userB sends DELETE {op_route['path']} for ID {rec_id}.",
                                    f"userA attempts to fetch the record and receives HTTP {verify_resp['status'] if verify_resp else 'N/A'}.",
                                ],
                            )
                        )
                    else:
                        could_not_test.append(
                            {
                                "resource": res["base_path"],
                                "operation": "delete",
                                "location": f"{op_route['method']} {op_route['path']}",
                                "status": "could not test",
                                "reason": f"Unexpected HTTP status {attack_resp['status']}",
                            }
                        )
    finally:
        stop_app(container_id)

    confirmed_count = sum(1 for f in findings if f["status"] == "confirmed")
    suspected_count = sum(1 for f in findings if f["status"] == "suspected")

    report = {
        "repo_path": str(Path(repo_path_str).resolve()),
        "app_url": app_url,
        "summary": {
            "total_checks": total_checks,
            "passed": passed_count,
            "confirmed": confirmed_count,
            "suspected": suspected_count,
            "could_not_test": len(could_not_test),
        },
        "findings": findings,
        "could_not_test": could_not_test,
    }

    out_path = Path(output_path_str)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    return {
        "success": True,
        "findings_path": str(out_path),
        "summary": report["summary"],
        "error": None,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m sandbox.crossuser")
    parser.add_argument("repo_path", help="Path to the target application repository")
    parser.add_argument(
        "--env",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="Environment variable to pass to the app container (repeatable)",
    )
    parser.add_argument(
        "--output",
        default="output/findings.json",
        help="Path to write the findings JSON file (default: output/findings.json)",
    )

    args = parser.parse_args(argv)
    result = run_crossuser_tests(args.repo_path, env_vars=args.env, output_path_str=args.output)
    print(json.dumps(result, indent=2))
    return 0 if result["success"] else 1


if __name__ == "__main__":
    sys.exit(main())
