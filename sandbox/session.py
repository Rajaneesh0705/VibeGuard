"""Route discovery, test-user provisioning, and hand-off generation."""

from __future__ import annotations

import argparse
import http.cookiejar
import json
import re
import secrets
import sys
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from sandbox.runner import MAX_LIFETIME_SECONDS, start_app, stop_app

HTTP_METHODS = ("get", "post", "put", "patch", "delete")
IGNORED_SCAN_DIRS = {
    "node_modules",
    "dist",
    "build",
    ".git",
    "client",
    "frontend",
    "public",
    "coverage",
    "__pycache__",
}
SOURCE_EXTENSIONS = {".js", ".mjs", ".cjs", ".ts"}
AUTH_KEYWORD_RE = re.compile(r"(auth|jwt|protect|verify|session|guard|login)", re.IGNORECASE)
ROUTE_CALL_RE = re.compile(r"\b([A-Za-z_$][\w$]*)\.(get|post|put|patch|delete)\s*\(")
USE_CALL_RE = re.compile(r"\b([A-Za-z_$][\w$]*)\.use\s*\(")
ROUTER_IMPORT_RE = re.compile(r"(?:import|const|let|var)\s+(?:\{?\s*([A-Za-z_$][\w$]*)\s*\}?)\s*(?:=\s*require\(|from\s+)")


def _find_matching_paren(text: str, open_idx: int) -> int:
    depth = 0
    in_quote: str | None = None
    escaped = False
    for idx in range(open_idx, len(text)):
        ch = text[idx]
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_quote is not None:
            escaped = True
            continue
        if in_quote is not None:
            if ch == in_quote:
                in_quote = None
            continue
        if ch in ("'", '"', "`"):
            in_quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return idx
    return -1


def _split_top_level_args(args_str: str) -> list[str]:
    args: list[str] = []
    depth = 0
    in_quote: str | None = None
    escaped = False
    start = 0
    for idx, ch in enumerate(args_str):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_quote is not None:
            escaped = True
            continue
        if in_quote is not None:
            if ch == in_quote:
                in_quote = None
            continue
        if ch in ("'", '"', "`"):
            in_quote = ch
        elif ch in ("(", "[", "{"):
            depth += 1
        elif ch in (")", "]", "}"):
            depth -= 1
        elif ch == "," and depth == 0:
            args.append(args_str[start:idx].strip())
            start = idx + 1
    tail = args_str[start:].strip()
    if tail:
        args.append(tail)
    return args


def _strip_quotes(expr: str) -> str | None:
    expr = expr.strip()
    if len(expr) >= 2 and expr[0] == expr[-1] and expr[0] in ("'", '"'):
        return expr[1:-1]
    return None


def _extract_body_fields(handler_src: str) -> list[str]:
    fields: list[str] = []
    seen: set[str] = set()

    def add_field(name: str) -> None:
        clean = name.strip()
        if clean and clean not in seen and re.fullmatch(r"[A-Za-z_$][\w$]*", clean):
            seen.add(clean)
            fields.append(clean)

    # const { title, content = '' } = req.body || {}
    destruct_re = re.compile(r"\{([^{}]+)\}\s*=\s*req\.body\b")
    for match in destruct_re.finditer(handler_src):
        inner = match.group(1)
        for part in inner.split(","):
            part = part.strip()
            if not part:
                continue
            # Handle default value `a = ''` and rename `a: b`
            left = part.split("=", 1)[0].strip()
            key = left.split(":", 1)[0].strip()
            add_field(key)

    # req.body.field or req.body?.field
    dot_re = re.compile(r"\breq\.body\??\.([A-Za-z_$][\w$]*)")
    for match in dot_re.finditer(handler_src):
        add_field(match.group(1))

    # req.body['field'] or req.body["field"]
    bracket_re = re.compile(r"\breq\.body\[['\"]([A-Za-z_$][\w$]*)['\"]\]")
    for match in bracket_re.finditer(handler_src):
        add_field(match.group(1))

    return fields


def _extract_query_params(handler_src: str) -> list[str]:
    params: list[str] = []
    seen: set[str] = set()

    def add_param(name: str) -> None:
        clean = name.strip()
        if clean and clean not in seen and re.fullmatch(r"[A-Za-z_$][\w$]*", clean):
            seen.add(clean)
            params.append(clean)

    destruct_re = re.compile(r"\{([^{}]+)\}\s*=\s*req\.query\b")
    for match in destruct_re.finditer(handler_src):
        for part in match.group(1).split(","):
            part = part.strip()
            if not part:
                continue
            left = part.split("=", 1)[0].strip()
            key = left.split(":", 1)[0].strip()
            add_param(key)

    dot_re = re.compile(r"\breq\.query\??\.([A-Za-z_$][\w$]*)")
    for match in dot_re.finditer(handler_src):
        add_param(match.group(1))

    bracket_re = re.compile(r"\breq\.query\[['\"]([A-Za-z_$][\w$]*)['\"]\]")
    for match in bracket_re.finditer(handler_src):
        add_param(match.group(1))

    return params


def _extract_path_params(path: str) -> list[str]:
    params: list[str] = []
    for match in re.finditer(r":([A-Za-z_][\w]*)|\{([A-Za-z_][\w]*)\}", path):
        param = match.group(1) or match.group(2)
        if param and param not in params:
            params.append(param)
    return params


def _normalize_path(prefix: str, route_path: str) -> str:
    if not prefix:
        return route_path
    p = prefix.rstrip("/")
    r = route_path if route_path.startswith("/") else f"/{route_path}"
    combined = f"{p}{r}"
    return combined if combined else "/"


def _scan_express_files(repo_path: Path) -> list[dict[str, Any]]:
    source_files: list[Path] = []
    for path in repo_path.rglob("*"):
        if any(part in IGNORED_SCAN_DIRS for part in path.relative_to(repo_path).parts):
            continue
        if path.is_file() and path.suffix in SOURCE_EXTENSIONS:
            source_files.append(path)

    mount_prefixes: dict[str, str] = {}
    auth_prefixes: list[str] = []

    file_contents: dict[Path, str] = {}
    for file_path in source_files:
        try:
            text = file_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        file_contents[file_path] = text

        for match in USE_CALL_RE.finditer(text):
            open_idx = match.end() - 1
            close_idx = _find_matching_paren(text, open_idx)
            if close_idx == -1:
                continue
            args = _split_top_level_args(text[open_idx + 1 : close_idx])
            if not args:
                continue
            prefix = _strip_quotes(args[0])
            if prefix is not None:
                for extra in args[1:]:
                    if AUTH_KEYWORD_RE.search(extra):
                        auth_prefixes.append(prefix)
                    elif re.fullmatch(r"[A-Za-z_$][\w$]*", extra):
                        mount_prefixes[extra] = prefix

    routes: dict[tuple[str, str], dict[str, Any]] = {}
    for _file_path, text in file_contents.items():
        for match in ROUTE_CALL_RE.finditer(text):
            target_var = match.group(1)
            method = match.group(2).upper()
            open_idx = match.end() - 1
            close_idx = _find_matching_paren(text, open_idx)
            if close_idx == -1:
                continue

            args = _split_top_level_args(text[open_idx + 1 : close_idx])
            if len(args) < 2:
                continue

            raw_path = _strip_quotes(args[0])
            if not raw_path or raw_path == "*":
                continue

            prefix = mount_prefixes.get(target_var, "")
            full_path = _normalize_path(prefix, raw_path)

            middlewares = args[1:-1]
            handler_src = args[-1]

            auth_required = any(AUTH_KEYWORD_RE.search(mw) for mw in middlewares)
            if not auth_required:
                auth_required = any(full_path.startswith(ap) for ap in auth_prefixes)
            if not auth_required:
                auth_required = bool(
                    re.search(r"\breq\.user\b|\breq\.headers\.authorization\b", handler_src)
                )

            body_fields = _extract_body_fields(handler_src)
            query_params = _extract_query_params(handler_src)
            path_params = _extract_path_params(full_path)

            key = (method, full_path)
            if key not in routes:
                routes[key] = {
                    "method": method,
                    "path": full_path,
                    "path_params": path_params,
                    "query_params": query_params,
                    "body_fields": body_fields,
                    "auth_required": auth_required,
                }
            else:
                existing = routes[key]
                for field in body_fields:
                    if field not in existing["body_fields"]:
                        existing["body_fields"].append(field)
                for qparam in query_params:
                    if qparam not in existing.setdefault("query_params", []):
                        existing["query_params"].append(qparam)
                existing["auth_required"] = existing["auth_required"] or auth_required

    return list(routes.values())


def _parse_openapi_spec(spec: dict[str, Any]) -> list[dict[str, Any]]:
    paths = spec.get("paths")
    if not isinstance(paths, dict):
        return []

    global_security = bool(spec.get("security"))
    discovered: list[dict[str, Any]] = []

    for raw_path, operations in paths.items():
        if not isinstance(operations, dict):
            continue
        norm_path = re.sub(r"\{([A-Za-z_][\w]*)\}", r":\1", raw_path)
        for method_key, op in operations.items():
            if method_key.lower() not in HTTP_METHODS or not isinstance(op, dict):
                continue
            body_fields: list[str] = []
            req_body = op.get("requestBody")
            if isinstance(req_body, dict):
                content = req_body.get("content")
                if isinstance(content, dict):
                    json_media = content.get("application/json")
                    if isinstance(json_media, dict):
                        schema = json_media.get("schema")
                        if isinstance(schema, dict) and isinstance(schema.get("properties"), dict):
                            body_fields = list(schema["properties"].keys())

            query_params: list[str] = []
            for param in op.get("parameters", []) if isinstance(op.get("parameters"), list) else []:
                if isinstance(param, dict) and param.get("in") == "query" and isinstance(param.get("name"), str):
                    query_params.append(param["name"])

            auth_required = bool(op.get("security")) if "security" in op else global_security
            discovered.append(
                {
                    "method": method_key.upper(),
                    "path": norm_path,
                    "path_params": _extract_path_params(norm_path),
                    "query_params": query_params,
                    "body_fields": body_fields,
                    "auth_required": auth_required,
                }
            )
    return discovered


def _load_openapi_routes(repo_path: Path, app_url: str | None) -> list[dict[str, Any]]:
    candidates = [
        repo_path / "openapi.json",
        repo_path / "swagger.json",
        repo_path / "docs" / "openapi.json",
        repo_path / "docs" / "swagger.json",
    ]
    for path in candidates:
        if path.is_file():
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(data, dict) and "paths" in data:
                    return _parse_openapi_spec(data)
            except (OSError, json.JSONDecodeError):
                pass

    if app_url:
        for endpoint in ("/openapi.json", "/swagger.json"):
            try:
                with urllib.request.urlopen(f"{app_url}{endpoint}", timeout=2.0) as resp:
                    if resp.status == 200:
                        data = json.loads(resp.read().decode("utf-8"))
                        if isinstance(data, dict) and "paths" in data:
                            return _parse_openapi_spec(data)
            except (urllib.error.URLError, OSError, json.JSONDecodeError):
                pass

    return []


def discover_routes(repo_path: Path, app_url: str | None = None) -> list[dict[str, Any]]:
    """Discover routes from Express source files and OpenAPI docs if present."""
    merged: dict[tuple[str, str], dict[str, Any]] = {}

    for route in _scan_express_files(repo_path) + _load_openapi_routes(repo_path, app_url):
        key = (route["method"], route["path"])
        if key not in merged:
            merged[key] = route
        else:
            existing = merged[key]
            for field in route["body_fields"]:
                if field not in existing["body_fields"]:
                    existing["body_fields"].append(field)
            for qparam in route.get("query_params", []):
                if qparam not in existing.setdefault("query_params", []):
                    existing["query_params"].append(qparam)
            existing["auth_required"] = existing["auth_required"] or route["auth_required"]

    return list(merged.values())


def detect_auth_endpoints(
    routes: list[dict[str, Any]],
) -> tuple[dict[str, Any] | None, dict[str, Any] | None, str, str]:
    """Identify signup and login routes plus identity and password field names."""
    signup_route: dict[str, Any] | None = None
    login_route: dict[str, Any] | None = None

    for route in routes:
        if route["method"] != "POST":
            continue
        path_lower = route["path"].lower()
        if any(tok in path_lower for tok in ("signup", "sign-up", "register")):
            signup_route = route
        elif any(tok in path_lower for tok in ("login", "log-in", "signin", "sign-in")):
            login_route = route

    all_fields: list[str] = []
    for r in (signup_route, login_route):
        if r:
            all_fields.extend(r.get("body_fields", []))

    identity_field = "email" if "email" in all_fields else "username"
    password_field = "password"
    for candidate in ("password", "pass", "pwd"):
        if candidate in all_fields:
            password_field = candidate
            break

    return signup_route, login_route, identity_field, password_field


def _post_json(
    url: str,
    payload: dict[str, Any],
) -> tuple[int, dict[str, Any], dict[str, str]]:
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with opener.open(req, timeout=5.0) as resp:
            status = int(resp.status)
            body = json.loads(resp.read().decode("utf-8") or "{}")
            cookies = {c.name: c.value for c in jar}
            return status, body if isinstance(body, dict) else {}, cookies
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="ignore")
        try:
            body = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            body = {"error": raw}
        return int(err.code), body if isinstance(body, dict) else {}, {}


def _extract_token(body: dict[str, Any]) -> str | None:
    for key in ("token", "accessToken", "access_token", "jwt", "id_token"):
        val = body.get(key)
        if isinstance(val, str) and val:
            return val
    return None


def _provision_user(
    *,
    label: str,
    app_url: str,
    signup_path: str,
    login_path: str,
    identity_field: str,
    password_field: str,
) -> tuple[dict[str, Any] | None, str | None]:
    suffix = secrets.token_hex(4)
    identity_value = (
        f"{label.lower()}_{suffix}@example.test"
        if identity_field == "email"
        else f"{label.lower()}_{suffix}"
    )
    password = secrets.token_urlsafe(16)
    credentials = {identity_field: identity_value, password_field: password}

    signup_status, signup_body, signup_cookies = _post_json(f"{app_url}{signup_path}", credentials)
    if signup_status not in (200, 201):
        err_msg = signup_body.get("error") or f"HTTP {signup_status}"
        return None, f"Signup failed for {label}: {err_msg}"

    login_status, login_body, login_cookies = _post_json(f"{app_url}{login_path}", credentials)
    if login_status not in (200, 201):
        err_msg = login_body.get("error") or f"HTTP {login_status}"
        return None, f"Login failed for {label}: {err_msg}"

    token = _extract_token(login_body) or _extract_token(signup_body)
    cookies = login_cookies or signup_cookies

    auth_headers: dict[str, str] = {}
    if token:
        auth_headers["Authorization"] = f"Bearer {token}"
    elif cookies:
        cookie_str = "; ".join(f"{k}={v}" for k, v in cookies.items())
        auth_headers["Cookie"] = cookie_str
        token = cookie_str
    else:
        return None, f"No token or session cookie returned for {label}"

    return {
        "name": label,
        "username": identity_value,
        "password": password,
        "token": token,
        "auth_headers": auth_headers,
    }, None


def provision_test_users(
    app_url: str,
    routes: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]] | None, str | None, str | None]:
    """Discover auth endpoints and create fresh userA and userB on a running app."""
    signup_route, login_route, identity_field, password_field = detect_auth_endpoints(routes)
    if not signup_route or not login_route:
        return None, "discover", "Could not detect both signup and login routes"

    users: list[dict[str, Any]] = []
    for label in ("userA", "userB"):
        user_obj, err = _provision_user(
            label=label,
            app_url=app_url,
            signup_path=signup_route["path"],
            login_path=login_route["path"],
            identity_field=identity_field,
            password_field=password_field,
        )
        if err or user_obj is None:
            return None, "signup", err or f"Failed to provision {label}"
        users.append(user_obj)

    return users, None, None


def run_session(
    repo_path_str: str,
    *,
    env_vars: list[str] | None = None,
    output_path_str: str = "output/handoff.json",
) -> dict[str, Any]:
    """Boot app, discover routes, create userA & userB, and write handoff.json."""
    repo_path = Path(repo_path_str).resolve()
    start_res = start_app(str(repo_path), env_vars=env_vars)
    if not start_res["success"]:
        return {
            "success": False,
            "stage_failed": start_res.get("stage_failed"),
            "error": start_res.get("error"),
            "handoff_path": None,
        }

    app_url = start_res["app_url"]
    container_id = start_res["container_id"]
    expires_at = (datetime.now(timezone.utc) + timedelta(seconds=MAX_LIFETIME_SECONDS)).isoformat()

    try:
        routes = discover_routes(repo_path, app_url=app_url)
        if not routes:
            stop_app(container_id)
            return {
                "success": False,
                "stage_failed": "discover",
                "error": "No routes discovered from Express source or OpenAPI spec",
                "handoff_path": None,
            }

        signup_route, login_route, identity_field, password_field = detect_auth_endpoints(routes)
        if not signup_route or not login_route:
            stop_app(container_id)
            return {
                "success": False,
                "stage_failed": "discover",
                "error": "Could not detect both signup and login routes",
                "handoff_path": None,
            }

        users: list[dict[str, Any]] = []
        for label in ("userA", "userB"):
            user_obj, err = _provision_user(
                label=label,
                app_url=app_url,
                signup_path=signup_route["path"],
                login_path=login_route["path"],
                identity_field=identity_field,
                password_field=password_field,
            )
            if err or user_obj is None:
                stop_app(container_id)
                return {
                    "success": False,
                    "stage_failed": "signup",
                    "error": err or f"Failed to provision {label}",
                    "handoff_path": None,
                }
            users.append(user_obj)

        handoff = {
            "app_url": app_url,
            "container_id": container_id,
            "expires_at": expires_at,
            "users": users,
            "routes": routes,
        }

        out_path = Path(output_path_str)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(handoff, indent=2) + "\n", encoding="utf-8")

        return {
            "success": True,
            "app_url": app_url,
            "container_id": container_id,
            "expires_at": expires_at,
            "handoff_path": str(out_path),
            "users": [
                {"name": u["name"], "username": u["username"]}
                for u in users
            ],
            "route_count": len(routes),
            "error": None,
        }
    except Exception as exc:
        stop_app(container_id)
        return {
            "success": False,
            "stage_failed": "session",
            "error": str(exc),
            "handoff_path": None,
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m sandbox.session")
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
        default="output/handoff.json",
        help="Path to write the hand-off JSON file (default: output/handoff.json)",
    )

    args = parser.parse_args(argv)
    result = run_session(args.repo_path, env_vars=args.env, output_path_str=args.output)
    print(json.dumps(result, indent=2))
    return 0 if result["success"] else 1


if __name__ == "__main__":
    sys.exit(main())
