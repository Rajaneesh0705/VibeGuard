"""Cross-user access (BOLA / IDOR) test runner for sandboxed applications."""

from __future__ import annotations

import argparse
import json
import re
import secrets
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from sandbox.runner import stop_app
from sandbox.session import run_session

SENSITIVE_HEADER_KEYS = {"authorization", "cookie", "set-cookie", "x-api-key"}


def _mask_headers(headers: dict[str, str]) -> dict[str, str]:
    return {
        k: ("***" if k.lower() in SENSITIVE_HEADER_KEYS else v)
        for k, v in headers.items()
    }


def _http_request(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    body: dict[str, Any] | None = None,
) -> dict[str, Any]:
    req_headers = dict(headers or {})
    data: bytes | None = None
    if body is not None:
        req_headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode("utf-8")

    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            raw = resp.read().decode("utf-8", errors="ignore")
            return {
                "request": {
                    "method": method,
                    "url": url,
                    "headers": _mask_headers(req_headers),
                    "body": body,
                },
                "status": int(resp.status),
                "body_text": raw,
                "body_json": _try_json(raw),
            }
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="ignore")
        return {
            "request": {
                "method": method,
                "url": url,
                "headers": _mask_headers(req_headers),
                "body": body,
            },
            "status": int(err.code),
            "body_text": raw,
            "body_json": _try_json(raw),
        }
    except (urllib.error.URLError, OSError) as err:
        return {
            "request": {
                "method": method,
                "url": url,
                "headers": _mask_headers(req_headers),
                "body": body,
            },
            "status": 0,
            "body_text": str(err),
            "body_json": None,
        }


def _try_json(raw: str) -> Any:
    try:
        return json.loads(raw) if raw else None
    except json.JSONDecodeError:
        return None


def _extract_record_id(body_json: Any, param_name: str) -> str | None:
    if isinstance(body_json, dict):
        for key in (param_name, "id", "_id", "recordId", "itemId"):
            val = body_json.get(key)
            if val is not None and not isinstance(val, (dict, list)):
                return str(val)
        for nested_key in ("data", "item", "record", "result"):
            nested = body_json.get(nested_key)
            if isinstance(nested, dict):
                found = _extract_record_id(nested, param_name)
                if found:
                    return found
    return None


def _build_payload(body_fields: list[str], marker: str) -> dict[str, Any]:
    if not body_fields:
        return {"title": marker, "name": marker, "content": marker}
    payload: dict[str, Any] = {}
    for idx, field in enumerate(body_fields):
        lower = field.lower()
        if "email" in lower:
            payload[field] = f"{marker}@example.test"
        elif any(tok in lower for tok in ("count", "amount", "qty", "age", "price")):
            payload[field] = 1
        else:
            payload[field] = marker if idx == 0 else f"{marker}_{field}"
    return payload


def _group_id_resources(routes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Group routes into resources that expose ID-based operations."""
    by_method_path = {(r["method"], r["path"]): r for r in routes}
    resources: dict[str, dict[str, Any]] = {}

    item_route_re = re.compile(r"^(.*)/:([A-Za-z_][\w]*)$")
    for route in routes:
        match = item_route_re.match(route["path"])
        if not match:
            continue
        base_path = match.group(1) or "/"
        param_name = match.group(2)

        res = resources.setdefault(
            base_path,
            {
                "base_path": base_path,
                "param_name": param_name,
                "create": by_method_path.get(("POST", base_path)),
                "list": by_method_path.get(("GET", base_path)),
                "read": None,
                "update": None,
                "delete": None,
            },
        )
        method = route["method"]
        if method == "GET":
            res["read"] = route
        elif method in ("PUT", "PATCH") and res["update"] is None:
            res["update"] = route
        elif method == "DELETE":
            res["delete"] = route

    return list(resources.values())


def _create_marker_record(
    app_url: str,
    create_route: dict[str, Any],
    param_name: str,
    user_a: dict[str, Any],
) -> tuple[str | None, str, dict[str, Any]]:
    marker = f"vg_marker_{secrets.token_hex(6)}"
    payload = _build_payload(create_route.get("body_fields", []), marker)
    resp = _http_request(
        "POST",
        f"{app_url}{create_route['path']}",
        headers=user_a["auth_headers"],
        body=payload,
    )
    if 200 <= resp["status"] < 300:
        rec_id = _extract_record_id(resp["body_json"], param_name)
        return rec_id, marker, resp
    return None, marker, resp


def _resolve_item_url(app_url: str, route_path: str, param_name: str, rec_id: str) -> str:
    resolved = route_path.replace(f":{param_name}", rec_id)
    return f"{app_url}{resolved}"


def _make_finding(
    *,
    finding_idx: int,
    op_name: str,
    route: dict[str, Any],
    status: str,
    control_resp: dict[str, Any],
    attack_resp: dict[str, Any],
    verify_resp: dict[str, Any] | None,
    steps: list[str],
) -> dict[str, Any]:
    return {
        "id": f"BOLA-{finding_idx:03d}",
        "category": "Broken Object Level Authorization (BOLA / IDOR)",
        "severity": "high",
        "status": status,
        "title": f"Cross-user {op_name} allowed on {route['method']} {route['path']}",
        "description": (
            f"Authenticated userB was able to {op_name} a record owned by userA via "
            f"{route['method']} {route['path']} without ownership enforcement."
        ),
        "location": f"{route['method']} {route['path']}",
        "evidence": {
            "control_check": {
                "request": control_resp["request"],
                "status": control_resp["status"],
                "body": control_resp["body_json"] if control_resp["body_json"] is not None else control_resp["body_text"],
            },
            "attack": {
                "request": attack_resp["request"],
                "status": attack_resp["status"],
                "body": attack_resp["body_json"] if attack_resp["body_json"] is not None else attack_resp["body_text"],
            },
            "verification": (
                {
                    "request": verify_resp["request"],
                    "status": verify_resp["status"],
                    "body": verify_resp["body_json"] if verify_resp["body_json"] is not None else verify_resp["body_text"],
                }
                if verify_resp is not None
                else None
            ),
            "steps_to_reproduce": steps,
        },
        "fix_prompt": "",
    }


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
        resources = _group_id_resources(routes)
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

                rec_id, marker, create_resp = _create_marker_record(app_url, create_route, param_name, user_a)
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

                # Control check: userA can access their own record
                if read_route is not None:
                    control_url = _resolve_item_url(app_url, read_route["path"], param_name, rec_id)
                    control_resp = _http_request("GET", control_url, headers=user_a["auth_headers"])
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

                target_url = _resolve_item_url(app_url, op_route["path"], param_name, rec_id)

                if op_name == "read":
                    attack_resp = _http_request("GET", target_url, headers=user_b["auth_headers"])
                    if attack_resp["status"] in (401, 403, 404) and marker not in attack_resp["body_text"]:
                        passed_count += 1
                    elif 200 <= attack_resp["status"] < 300:
                        status = "confirmed" if marker in attack_resp["body_text"] else "suspected"
                        findings.append(
                            _make_finding(
                                finding_idx=len(findings) + 1,
                                op_name="read",
                                route=op_route,
                                status=status,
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
                    update_payload = _build_payload(op_route.get("body_fields", []), new_marker)
                    attack_resp = _http_request(
                        op_route["method"],
                        target_url,
                        headers=user_b["auth_headers"],
                        body=update_payload,
                    )

                    verify_url = (
                        _resolve_item_url(app_url, read_route["path"], param_name, rec_id)
                        if read_route is not None
                        else None
                    )
                    verify_resp = (
                        _http_request("GET", verify_url, headers=user_a["auth_headers"])
                        if verify_url is not None
                        else None
                    )

                    if attack_resp["status"] in (401, 403, 404):
                        if verify_resp is None or new_marker not in verify_resp["body_text"]:
                            passed_count += 1
                        else:
                            findings.append(
                                _make_finding(
                                    finding_idx=len(findings) + 1,
                                    op_name="update",
                                    route=op_route,
                                    status="confirmed",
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
                            _make_finding(
                                finding_idx=len(findings) + 1,
                                op_name="update",
                                route=op_route,
                                status=status,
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
                    attack_resp = _http_request("DELETE", target_url, headers=user_b["auth_headers"])
                    verify_url = (
                        _resolve_item_url(app_url, read_route["path"], param_name, rec_id)
                        if read_route is not None
                        else None
                    )
                    verify_resp = (
                        _http_request("GET", verify_url, headers=user_a["auth_headers"])
                        if verify_url is not None
                        else None
                    )

                    if attack_resp["status"] in (401, 403, 404):
                        if verify_resp is None or (200 <= verify_resp["status"] < 300 and marker in verify_resp["body_text"]):
                            passed_count += 1
                        else:
                            findings.append(
                                _make_finding(
                                    finding_idx=len(findings) + 1,
                                    op_name="delete",
                                    route=op_route,
                                    status="confirmed" if verify_resp["status"] == 404 else "suspected",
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
                            _make_finding(
                                finding_idx=len(findings) + 1,
                                op_name="delete",
                                route=op_route,
                                status=status,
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
