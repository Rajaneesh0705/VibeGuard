"""Unauthenticated access and harmless injection tests for sandboxed apps."""

from __future__ import annotations

import argparse
import base64
import json
import re
import sys
import urllib.parse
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
from sandbox.session import detect_auth_endpoints, run_session

SENSITIVE_PATH_RE = re.compile(
    r"^/api/|/(users?|admin|notes?|accounts?|profiles?|orders?|records?|export|secrets?|tokens?|config)\b",
    re.IGNORECASE,
)
DB_ERROR_RE = re.compile(
    r"(SQLITE_ERROR|syntax error|unrecognized token|near \".*\": syntax|"
    r"MongoError|CastError|SequelizeDatabaseError|PG::|psycopg|mysql_)",
    re.IGNORECASE,
)

SQLI_PAYLOADS = ("' OR '1'='1", "' OR 1=1--", "1 OR 1=1")
NOSQL_BODY_PAYLOAD = {"$ne": ""}
SCRIPT_PROBE = "<vg-xss-probe>"


def _forged_jwt() -> str:
    def b64u(obj: dict[str, Any]) -> str:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    header = b64u({"alg": "HS256", "typ": "JWT"})
    payload = b64u({"userId": 1, "username": "admin"})
    return f"{header}.{payload}.forgedsignature000"


def _is_sensitive_unauth_candidate(
    route: dict[str, Any],
    signup_route: dict[str, Any] | None,
    login_route: dict[str, Any] | None,
) -> bool:
    if route.get("auth_required"):
        return True
    path = route["path"]
    if path == "/health":
        return False
    if signup_route and route["method"] == signup_route["method"] and path == signup_route["path"]:
        return False
    if login_route and route["method"] == login_route["method"] and path == login_route["path"]:
        return False
    return bool(SENSITIVE_PATH_RE.search(path))


def _has_token_in_body(resp: dict[str, Any]) -> bool:
    body = resp.get("body_json")
    if not isinstance(body, dict):
        return False
    return any(isinstance(body.get(k), str) and body.get(k) for k in ("token", "accessToken", "access_token", "jwt"))


def _evaluate_injection(
    *,
    attack_resp: dict[str, Any],
    control_resp: dict[str, Any],
    is_login_route: bool,
    other_user_markers: list[str],
    is_script_probe: bool,
) -> tuple[str | None, str]:
    """Return ('confirmed'|'suspected'|None, reason)."""
    status = attack_resp["status"]
    body_text = attack_resp["body_text"]
    ctrl_text = control_resp["body_text"]

    if is_login_route and control_resp["status"] in (400, 401, 403):
        if 200 <= status < 300 and _has_token_in_body(attack_resp):
            return "confirmed", "Authentication bypassed on login endpoint (returned 2xx with token)"

    for marker in other_user_markers:
        if marker and marker in body_text and marker not in ctrl_text:
            return "confirmed", f"Response leaked another user's marker ({marker})"

    if is_script_probe:
        ctype = attack_resp.get("content_type", "").lower()
        if "text/html" in ctype and SCRIPT_PROBE in body_text and SCRIPT_PROBE not in ctrl_text:
            return "suspected", "Unescaped script probe reflected in HTML response"
        return None, ""

    if status >= 500 and control_resp["status"] < 500:
        return "suspected", f"Server returned HTTP {status} on injection payload"

    if DB_ERROR_RE.search(body_text) and not DB_ERROR_RE.search(ctrl_text):
        return "suspected", "Database error message appeared in response"

    return None, ""


def run_attack_tests(
    repo_path_str: str,
    *,
    env_vars: list[str] | None = None,
    output_path_str: str = "output/findings_attacks.json",
) -> dict[str, Any]:
    """Boot app via sandbox.session, run unauth + injection tests, write findings_attacks.json, and stop app."""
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
        signup_route, login_route, identity_field, password_field = detect_auth_endpoints(routes)
        resources = group_id_resources(routes)
        create_by_base = {r["base_path"]: r["create"] for r in resources if r["create"]}

        # Seed one record per resource as userA so we can detect cross-user leaks via injection
        # and have valid IDs for control/unauth checks.
        seeded_ids: dict[str, str] = {}
        other_user_markers: list[str] = []
        for res in resources:
            if res["create"] is not None:
                rec_id, marker, _resp = create_marker_record(app_url, res["create"], res["param_name"], user_a)
                if rec_id:
                    seeded_ids[res["base_path"]] = rec_id
                    other_user_markers.append(marker)

        # 1. Unauthenticated access tests
        auth_variants = [
            ("no token", {}),
            ("malformed token", {"Authorization": "Bearer not.a.valid.jwt"}),
            ("forged token", {"Authorization": f"Bearer {_forged_jwt()}"}),
        ]

        for route in routes:
            if not _is_sensitive_unauth_candidate(route, signup_route, login_route):
                continue

            total_checks += 1
            method = route["method"]
            path = route["path"]
            path_params = route.get("path_params", [])

            target_url = f"{app_url}{path}"
            if path_params:
                base_path = re.sub(r"/:[A-Za-z_][\w]*$", "", path) or "/"
                rec_id = None if method in ("PUT", "PATCH", "DELETE") else seeded_ids.get(base_path)
                if not rec_id and base_path in create_by_base:
                    rec_id, _m, _r = create_marker_record(
                        app_url, create_by_base[base_path], path_params[0], user_a
                    )
                if not rec_id:
                    rec_id = "1"
                target_url = resolve_item_url(app_url, path, path_params[0], rec_id)

            ctrl_body = build_payload(route.get("body_fields", []), "vg_unauth_ctrl") if method in ("POST", "PUT", "PATCH") else None
            control_resp = http_request(method, target_url, headers=user_a["auth_headers"], body=ctrl_body)

            bypassed_variant: tuple[str, dict[str, Any]] | None = None
            suspected_variant: tuple[str, dict[str, Any]] | None = None
            route_error = False

            for variant_name, variant_headers in auth_variants:
                atk_body = build_payload(route.get("body_fields", []), f"vg_unauth_{variant_name.replace(' ', '_')}") if method in ("POST", "PUT", "PATCH") else None
                atk_resp = http_request(method, target_url, headers=variant_headers, body=atk_body)
                if 200 <= atk_resp["status"] < 300:
                    bypassed_variant = (variant_name, atk_resp)
                    break
                if atk_resp["status"] >= 500:
                    suspected_variant = (variant_name, atk_resp)
                elif atk_resp["status"] not in (401, 403):
                    route_error = True

            if bypassed_variant is not None:
                vname, vresp = bypassed_variant
                findings.append(
                    make_finding(
                        finding_id=f"AUTH-{len(findings) + 1:03d}",
                        category="Broken Authentication / Unauthenticated Access",
                        severity="high",
                        status="confirmed",
                        title=f"Unauthenticated access ({vname}) allowed on {method} {path}",
                        description=(
                            f"Endpoint {method} {path} accepted an unauthenticated request ({vname}) "
                            f"and returned HTTP {vresp['status']} instead of 401/403."
                        ),
                        location=f"{method} {path}",
                        control_resp=control_resp,
                        attack_resp=vresp,
                        verify_resp=None,
                        steps=[
                            f"Control check: authenticated request to {method} {path} returned HTTP {control_resp['status']}.",
                            f"Send {method} {path} with {vname}.",
                            f"Server returned HTTP {vresp['status']} instead of rejecting with 401 or 403.",
                        ],
                    )
                )
            elif suspected_variant is not None:
                vname, vresp = suspected_variant
                findings.append(
                    make_finding(
                        finding_id=f"AUTH-{len(findings) + 1:03d}",
                        category="Broken Authentication / Unauthenticated Access",
                        severity="medium",
                        status="suspected",
                        title=f"Unexpected HTTP {vresp['status']} on unauthenticated {method} {path} ({vname})",
                        description=(
                            f"Endpoint {method} {path} returned HTTP {vresp['status']} when called with {vname}."
                        ),
                        location=f"{method} {path}",
                        control_resp=control_resp,
                        attack_resp=vresp,
                        verify_resp=None,
                        steps=[
                            f"Send {method} {path} with {vname}.",
                            f"Server returned HTTP {vresp['status']}.",
                        ],
                    )
                )
            elif route_error:
                could_not_test.append(
                    {
                        "location": f"{method} {path}",
                        "check": "unauthenticated_access",
                        "status": "could not test",
                        "reason": "Endpoint returned non-2xx and non-401/403 status",
                    }
                )
            else:
                passed_count += 1

        # 2. Injection tests (SQLi, NoSQLi, Script) on body fields, path params, and query params
        for route in routes:
            method = route["method"]
            path = route["path"]
            body_fields = route.get("body_fields", [])
            path_params = route.get("path_params", [])
            query_params = route.get("query_params", [])

            if not (body_fields or path_params or query_params):
                continue

            is_login = bool(login_route and method == login_route["method"] and path == login_route["path"])
            is_signup = bool(signup_route and method == signup_route["method"] and path == signup_route["path"])
            headers = {} if (is_login or is_signup or not route.get("auth_required")) else user_b["auth_headers"]

            base_url = f"{app_url}{path}"
            if path_params:
                base_path = re.sub(r"/:[A-Za-z_][\w]*$", "", path) or "/"
                rec_id = seeded_ids.get(base_path, "1")
                resolved_url = resolve_item_url(app_url, path, path_params[0], rec_id)
            else:
                resolved_url = base_url

            # 2a. Body field injections
            if body_fields and method in ("POST", "PUT", "PATCH"):
                total_checks += 1
                if is_login:
                    ctrl_payload = {identity_field: user_b["username"], password_field: "wrong_control_password"}
                else:
                    ctrl_payload = build_payload(body_fields, "vg_ctrl_benign")
                control_resp = http_request(method, resolved_url, headers=headers, body=ctrl_payload)

                found_body_issue = False
                for field in body_fields:
                    if found_body_issue:
                        break
                    candidates: list[tuple[str, Any, bool]] = [
                        ("SQL injection", p, False) for p in SQLI_PAYLOADS
                    ] + [
                        ("NoSQL injection", NOSQL_BODY_PAYLOAD, False),
                        ("Script injection", SCRIPT_PROBE, True),
                    ]
                    for attack_type, payload_val, is_script in candidates:
                        atk_payload = dict(ctrl_payload)
                        atk_payload[field] = payload_val
                        atk_resp = http_request(method, resolved_url, headers=headers, body=atk_payload)
                        verdict, reason = _evaluate_injection(
                            attack_resp=atk_resp,
                            control_resp=control_resp,
                            is_login_route=is_login,
                            other_user_markers=other_user_markers,
                            is_script_probe=is_script,
                        )
                        if verdict is not None:
                            findings.append(
                                make_finding(
                                    finding_id=f"INJ-{len(findings) + 1:03d}",
                                    category=attack_type,
                                    severity="high" if verdict == "confirmed" else "medium",
                                    status=verdict,
                                    title=f"{attack_type} in body field '{field}' on {method} {path}",
                                    description=f"{reason} when sending {attack_type} payload in body field '{field}'.",
                                    location=f"{method} {path} (body.{field})",
                                    control_resp=control_resp,
                                    attack_resp=atk_resp,
                                    verify_resp=None,
                                    steps=[
                                        f"Control check: send benign payload to {method} {path} (HTTP {control_resp['status']}).",
                                        f"Send {attack_type} payload in body field '{field}'.",
                                        reason,
                                    ],
                                )
                            )
                            found_body_issue = True
                            break

                if not found_body_issue:
                    passed_count += 1

            # 2b. Path parameter injections
            if path_params:
                total_checks += 1
                param = path_params[0]
                ctrl_url = resolve_item_url(app_url, path, param, "999999")
                control_resp = http_request(method, ctrl_url, headers=headers)

                found_path_issue = False
                for attack_type, raw_val, is_script in (
                    [("SQL injection", p, False) for p in ("1' OR '1'='1", "1 OR 1=1")]
                    + [("Script injection", SCRIPT_PROBE, True)]
                ):
                    encoded = urllib.parse.quote(raw_val, safe="")
                    atk_url = resolve_item_url(app_url, path, param, encoded)
                    atk_resp = http_request(method, atk_url, headers=headers)
                    verdict, reason = _evaluate_injection(
                        attack_resp=atk_resp,
                        control_resp=control_resp,
                        is_login_route=False,
                        other_user_markers=other_user_markers,
                        is_script_probe=is_script,
                    )
                    if verdict is not None:
                        findings.append(
                            make_finding(
                                finding_id=f"INJ-{len(findings) + 1:03d}",
                                category=attack_type,
                                severity="high" if verdict == "confirmed" else "medium",
                                status=verdict,
                                title=f"{attack_type} in path param ':{param}' on {method} {path}",
                                description=f"{reason} when sending {attack_type} payload in ':{param}'.",
                                location=f"{method} {path} (:{param})",
                                control_resp=control_resp,
                                attack_resp=atk_resp,
                                verify_resp=None,
                                steps=[
                                    f"Control check: send benign ID 999999 to {method} {path} (HTTP {control_resp['status']}).",
                                    f"Send {attack_type} payload in path param ':{param}'.",
                                    reason,
                                ],
                            )
                        )
                        found_path_issue = True
                        break

                if not found_path_issue:
                    passed_count += 1

            # 2c. Query parameter injections
            for qparam in query_params:
                total_checks += 1
                ctrl_url = f"{resolved_url}?{urllib.parse.urlencode({qparam: 'vg_ctrl_nonexistent_xyz'})}"
                control_resp = http_request(method, ctrl_url, headers=headers)

                found_query_issue = False
                query_candidates: list[tuple[str, str, bool]] = (
                    [("SQL injection", f"{qparam}={urllib.parse.quote(p, safe='')}", False) for p in SQLI_PAYLOADS]
                    + [
                        ("NoSQL injection", f"{urllib.parse.quote(f'{qparam}[$ne]', safe='')}=", False),
                        ("Script injection", f"{qparam}={urllib.parse.quote(SCRIPT_PROBE, safe='')}", True),
                    ]
                )
                for attack_type, qs, is_script in query_candidates:
                    atk_url = f"{resolved_url}?{qs}"
                    atk_resp = http_request(method, atk_url, headers=headers)
                    verdict, reason = _evaluate_injection(
                        attack_resp=atk_resp,
                        control_resp=control_resp,
                        is_login_route=False,
                        other_user_markers=other_user_markers,
                        is_script_probe=is_script,
                    )
                    if verdict is not None:
                        findings.append(
                            make_finding(
                                finding_id=f"INJ-{len(findings) + 1:03d}",
                                category=attack_type,
                                severity="high" if verdict == "confirmed" else "medium",
                                status=verdict,
                                title=f"{attack_type} in query param '{qparam}' on {method} {path}",
                                description=f"{reason} when sending {attack_type} payload in query param '{qparam}'.",
                                location=f"{method} {path} (?{qparam})",
                                control_resp=control_resp,
                                attack_resp=atk_resp,
                                verify_resp=None,
                                steps=[
                                    f"Control check: send benign query ?{qparam}=vg_ctrl_nonexistent_xyz (HTTP {control_resp['status']}).",
                                    f"Send {attack_type} payload in query param '{qparam}'.",
                                    reason,
                                ],
                            )
                        )
                        found_query_issue = True
                        break

                if not found_query_issue:
                    passed_count += 1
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
    parser = argparse.ArgumentParser(prog="python -m sandbox.attacks")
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
        default="output/findings_attacks.json",
        help="Path to write the findings JSON file (default: output/findings_attacks.json)",
    )

    args = parser.parse_args(argv)
    result = run_attack_tests(args.repo_path, env_vars=args.env, output_path_str=args.output)
    print(json.dumps(result, indent=2))
    return 0 if result["success"] else 1


if __name__ == "__main__":
    sys.exit(main())
