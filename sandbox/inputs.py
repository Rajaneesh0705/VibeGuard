"""Input abuse and fuzzing tests for sandboxed applications."""

from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.parse
from pathlib import Path
from typing import Any

from sandbox.common import (
    build_payload,
    create_marker_record,
    extract_record_id,
    group_id_resources,
    http_request,
    make_finding,
    resolve_item_url,
)
from sandbox.runner import stop_app
from sandbox.session import detect_auth_endpoints, run_session

LLM_PACKAGES = {
    "openai",
    "@anthropic-ai/sdk",
    "@google/generative-ai",
    "@google/genai",
    "langchain",
    "@langchain/core",
    "llamaindex",
    "ollama",
    "ai",
    "cohere-ai",
    "@huggingface/inference",
}

STACK_TRACE_RE = re.compile(
    r"(\n\s+at\s+[^\n]+|TypeError:|ReferenceError:|SyntaxError:|RangeError:|"
    r"SQLITE_ERROR:|node_modules[/\\])",
)

ONE_MB_STRING = "A" * (1024 * 1024)
LONG_URL_STRING = "A" * 8192
SPECIAL_UNICODE = "🔥\x00\u202e<>&\"'\\;\n\r\t"


def _detect_llm_libraries(repo_path: Path) -> list[str]:
    pkg_path = repo_path / "package.json"
    if not pkg_path.is_file():
        return []
    try:
        pkg = json.loads(pkg_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []

    deps: set[str] = set()
    for section in ("dependencies", "devDependencies"):
        val = pkg.get(section)
        if isinstance(val, dict):
            deps.update(val.keys())
    return sorted(deps & LLM_PACKAGES)


def _check_app_healthy(app_url: str) -> bool:
    resp = http_request("GET", f"{app_url}/health", timeout=3.0)
    if 200 <= resp["status"] < 300:
        return True
    if resp["status"] == 404:
        root_resp = http_request("GET", f"{app_url}/", timeout=3.0)
        return 200 <= root_resp["status"] < 300
    return False


def _has_stack_trace(body_text: str) -> bool:
    return bool(STACK_TRACE_RE.search(body_text))


def _record_grouped_finding(
    grouped: dict[tuple[str, str], dict[str, Any]],
    *,
    cause_key: tuple[str, str],
    category: str,
    severity: str,
    status: str,
    title: str,
    description: str,
    location: str,
    case_label: str,
    control_resp: dict[str, Any] | None,
    attack_resp: dict[str, Any],
    verify_resp: dict[str, Any] | None = None,
) -> None:
    if cause_key not in grouped:
        grouped[cause_key] = make_finding(
            finding_id=f"INP-{len(grouped) + 1:03d}",
            category=category,
            severity=severity,
            status=status,
            title=title,
            description=description,
            location=location,
            control_resp=control_resp,
            attack_resp=attack_resp,
            verify_resp=verify_resp,
            steps=[f"Triggering input(s): {case_label}"],
        )
        grouped[cause_key]["evidence"]["triggered_cases"] = [case_label]
    else:
        cases = grouped[cause_key]["evidence"]["triggered_cases"]
        if case_label not in cases:
            cases.append(case_label)
            grouped[cause_key]["evidence"]["steps_to_reproduce"] = [
                f"Triggering input(s): {', '.join(cases)}"
            ]


def run_input_tests(
    repo_path_str: str,
    *,
    env_vars: list[str] | None = None,
    output_path_str: str = "output/findings_inputs.json",
) -> dict[str, Any]:
    """Boot app, run input abuse tests, restart on crash, write findings_inputs.json, and stop app."""
    repo_path = Path(repo_path_str).resolve()
    llm_libs = _detect_llm_libraries(repo_path)
    not_tested: list[dict[str, Any]] = []
    if llm_libs:
        not_tested.append(
            {
                "category": "Prompt Injection",
                "status": "not tested",
                "reason": f"Detected LLM library ({', '.join(llm_libs)}); prompt injection tests are not included.",
            }
        )

    session_res = run_session(str(repo_path), env_vars=env_vars)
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

    grouped_findings: dict[tuple[str, str], dict[str, Any]] = {}
    skipped: list[dict[str, Any]] = []
    passed_count = 0
    total_checks = 0

    def restart_if_crashed(
        *,
        location: str,
        case_label: str,
        control_resp: dict[str, Any] | None,
        attack_resp: dict[str, Any],
    ) -> bool:
        nonlocal app_url, container_id, user_a
        if _check_app_healthy(app_url):
            return False

        _record_grouped_finding(
            grouped_findings,
            cause_key=(location, "crash"),
            category="Application Crash / Denial of Service",
            severity="high",
            status="confirmed",
            title=f"Application crashed on {location}",
            description=f"Health check failed after sending {case_label} to {location}.",
            location=location,
            case_label=case_label,
            control_resp=control_resp,
            attack_resp=attack_resp,
        )
        stop_app(container_id)
        restarted = run_session(str(repo_path), env_vars=env_vars)
        if restarted["success"]:
            new_handoff = json.loads(Path(restarted["handoff_path"]).read_text(encoding="utf-8"))
            app_url = new_handoff["app_url"]
            container_id = new_handoff["container_id"]
            user_a = new_handoff["users"][0]
        return True

    def evaluate_response(
        *,
        location: str,
        case_label: str,
        expect_invalid_accepted: bool,
        control_resp: dict[str, Any] | None,
        attack_resp: dict[str, Any],
        read_back_fn: Any = None,
    ) -> None:
        nonlocal passed_count
        if restart_if_crashed(
            location=location,
            case_label=case_label,
            control_resp=control_resp,
            attack_resp=attack_resp,
        ):
            return

        status = attack_resp["status"]
        body_text = attack_resp["body_text"]

        if _has_stack_trace(body_text):
            _record_grouped_finding(
                grouped_findings,
                cause_key=(location, f"stack_trace_{status}"),
                category="Stack Trace Disclosure / Unhandled Error",
                severity="medium",
                status="confirmed",
                title=f"Stack trace leaked on {location}",
                description=f"Server exposed an internal stack trace (HTTP {status}) for malformed input.",
                location=location,
                case_label=case_label,
                control_resp=control_resp,
                attack_resp=attack_resp,
            )
            return

        if status >= 500 or status == 0:
            _record_grouped_finding(
                grouped_findings,
                cause_key=(location, f"http_{status}"),
                category="Unhandled Server Error (5xx)",
                severity="medium",
                status="confirmed",
                title=f"HTTP {status} returned on {location}",
                description=f"Server returned HTTP {status} when handling abused input.",
                location=location,
                case_label=case_label,
                control_resp=control_resp,
                attack_resp=attack_resp,
            )
            return

        if 400 <= status < 500:
            passed_count += 1
            return

        if 200 <= status < 300 and expect_invalid_accepted:
            verify_resp = read_back_fn(attack_resp) if read_back_fn is not None else None
            _record_grouped_finding(
                grouped_findings,
                cause_key=(location, "invalid_accepted"),
                category="Missing Input Validation",
                severity="low",
                status="suspected",
                title=f"Invalid input accepted with HTTP {status} on {location}",
                description=f"Server accepted clearly invalid input ({case_label}) and returned HTTP {status}.",
                location=location,
                case_label=case_label,
                control_resp=control_resp,
                attack_resp=attack_resp,
                verify_resp=verify_resp,
            )
            return

        passed_count += 1

    try:
        signup_route, login_route, _id_field, _pw_field = detect_auth_endpoints(routes)
        resources = group_id_resources(routes)
        create_by_base = {r["base_path"]: r["create"] for r in resources if r["create"]}
        read_by_base = {r["base_path"]: r["read"] for r in resources if r["read"]}
        route_set = {(r["method"], r["path"]) for r in routes}

        for route in routes:
            method = route["method"]
            path = route["path"]
            body_fields = route.get("body_fields", [])
            path_params = route.get("path_params", [])
            query_params = route.get("query_params", [])

            is_auth_pub = bool(
                (signup_route and method == signup_route["method"] and path == signup_route["path"])
                or (login_route and method == login_route["method"] and path == login_route["path"])
            )
            headers = {} if (is_auth_pub or not route.get("auth_required")) else user_a["auth_headers"]

            def get_target_url() -> str:
                if not path_params:
                    return f"{app_url}{path}"
                base_path = re.sub(r"/:[A-Za-z_][\w]*$", "", path) or "/"
                rec_id = None
                if base_path in create_by_base:
                    rec_id, _m, _r = create_marker_record(app_url, create_by_base[base_path], path_params[0], user_a)
                return resolve_item_url(app_url, path, path_params[0], rec_id or "1")

            def make_read_back(route_path: str, fallback_id: str | None = None):
                base_path = re.sub(r"/:[A-Za-z_][\w]*$", "", route_path) or "/"
                read_route = read_by_base.get(base_path)
                if read_route is None:
                    return None
                param = read_route.get("path_params", ["id"])[0] if read_route.get("path_params") else "id"

                def _read_back(atk_resp: dict[str, Any]) -> dict[str, Any] | None:
                    rec_id = extract_record_id(atk_resp.get("body_json"), param) or fallback_id
                    if not rec_id:
                        return None
                    url = resolve_item_url(app_url, read_route["path"], param, rec_id)
                    return http_request("GET", url, headers=user_a["auth_headers"])

                return _read_back

            # 1. Body field abuse + malformed JSON
            if method in ("POST", "PUT", "PATCH"):
                target_url = get_target_url()
                ctrl_payload = build_payload(body_fields, "vg_input_ctrl")
                control_resp = http_request(method, target_url, headers=headers, body=ctrl_payload)

                # Malformed JSON test
                total_checks += 1
                mal_resp = http_request(method, target_url, headers=headers, raw_body="{bad json")
                evaluate_response(
                    location=f"{method} {path} (body)",
                    case_label="malformed_json",
                    expect_invalid_accepted=True,
                    control_resp=control_resp,
                    attack_resp=mal_resp,
                )

                for field in body_fields:
                    cases: list[tuple[str, Any, bool]] = [
                        ("missing", "__OMIT__", False),
                        ("empty", "", False),
                        ("whitespace_only", "   \t\n", False),
                        ("null", None, True),
                        ("wrong_type", {"unexpected": [1, 2, 3]}, True),
                        ("very_long_1mb", ONE_MB_STRING, False),
                        ("special_unicode", SPECIAL_UNICODE, False),
                    ]
                    for case_name, val, invalid_if_2xx in cases:
                        total_checks += 1
                        payload = dict(build_payload(body_fields, f"vg_inp_{case_name}"))
                        if val == "__OMIT__":
                            payload.pop(field, None)
                        else:
                            payload[field] = val
                        call_url = get_target_url()
                        fallback_id = call_url.rsplit("/", 1)[-1] if path_params else None
                        resp = http_request(
                            method,
                            call_url,
                            headers=headers,
                            body=payload,
                            timeout=10.0 if case_name == "very_long_1mb" else 5.0,
                        )
                        evaluate_response(
                            location=f"{method} {path} (body.{field})",
                            case_label=case_name,
                            expect_invalid_accepted=invalid_if_2xx,
                            control_resp=control_resp,
                            attack_resp=resp,
                            read_back_fn=make_read_back(path, fallback_id),
                        )

            # 2. Path parameter abuse
            for param in path_params:
                base_path = re.sub(r"/:[A-Za-z_][\w]*$", "", path) or "/"
                collides_with_base = (method, base_path) in route_set
                ctrl_url = resolve_item_url(app_url, path, param, "1")
                control_resp = http_request(method, ctrl_url, headers=headers)
                path_cases: list[tuple[str, str, bool]] = [
                    ("missing", "", True),
                    ("empty", "", True),
                    ("whitespace_only", "   ", True),
                    ("null", "null", True),
                    ("wrong_type", "not_an_id_abc", True),
                    ("very_long", LONG_URL_STRING, True),
                    ("special_unicode", SPECIAL_UNICODE, True),
                ]
                for case_name, raw_val, invalid_if_2xx in path_cases:
                    if case_name in ("missing", "empty") and collides_with_base:
                        skipped.append(
                            {
                                "location": f"{method} {path} (:{param})",
                                "case": case_name,
                                "status": "skipped",
                                "reason": f"Resulting URL matches existing route {method} {base_path}",
                            }
                        )
                        continue
                    total_checks += 1
                    encoded = urllib.parse.quote(raw_val, safe="")
                    atk_url = resolve_item_url(app_url, path, param, encoded)
                    resp = http_request(method, atk_url, headers=headers)
                    evaluate_response(
                        location=f"{method} {path} (:{param})",
                        case_label=case_name,
                        expect_invalid_accepted=invalid_if_2xx,
                        control_resp=control_resp,
                        attack_resp=resp,
                    )

            # 3. Query parameter abuse
            for qparam in query_params:
                base_url = get_target_url()
                control_resp = http_request(method, f"{base_url}?{qparam}=vg_ctrl", headers=headers)
                query_cases: list[tuple[str, str]] = [
                    ("missing", ""),
                    ("empty", f"{qparam}="),
                    ("whitespace_only", f"{qparam}={urllib.parse.quote('   \t\n', safe='')}"),
                    ("null", f"{qparam}=null"),
                    ("wrong_type", f"{qparam}[]=1&{qparam}[]=2"),
                    ("very_long", f"{qparam}={LONG_URL_STRING}"),
                    ("special_unicode", f"{qparam}={urllib.parse.quote(SPECIAL_UNICODE, safe='')}"),
                ]
                for case_name, qs in query_cases:
                    total_checks += 1
                    atk_url = f"{base_url}?{qs}" if qs else base_url
                    resp = http_request(method, atk_url, headers=headers)
                    evaluate_response(
                        location=f"{method} {path} (?{qparam})",
                        case_label=case_name,
                        expect_invalid_accepted=False,
                        control_resp=control_resp,
                        attack_resp=resp,
                    )
    finally:
        stop_app(container_id)

    findings = list(grouped_findings.values())
    confirmed_count = sum(1 for f in findings if f["status"] == "confirmed")
    suspected_count = sum(1 for f in findings if f["status"] == "suspected")

    report = {
        "repo_path": str(repo_path),
        "app_url": app_url,
        "summary": {
            "total_checks": total_checks,
            "passed": passed_count,
            "confirmed": confirmed_count,
            "suspected": suspected_count,
            "skipped": len(skipped),
            "not_tested": len(not_tested),
        },
        "findings": findings,
        "skipped": skipped,
        "not_tested": not_tested,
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
    parser = argparse.ArgumentParser(prog="python -m sandbox.inputs")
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
        default="output/findings_inputs.json",
        help="Path to write the findings JSON file (default: output/findings_inputs.json)",
    )

    args = parser.parse_args(argv)
    result = run_input_tests(args.repo_path, env_vars=args.env, output_path_str=args.output)
    print(json.dumps(result, indent=2))
    return 0 if result["success"] else 1


if __name__ == "__main__":
    sys.exit(main())
