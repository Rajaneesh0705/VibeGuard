"""C1: Requirement extraction from app prompt into validated testable scenarios."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Callable

from verifier.llm import call_llm_json

VALID_ACTIONS = {
    "goto",
    "click",
    "fill",
    "select",
    "press",
    "submit",
    "reload",
    "wait",
    "login_as",
    "logout",
    "expect_text",
    "expect_not_text",
    "expect_visible",
    "expect_hidden",
    "expect_url_contains",
    "api_request",
}
VALID_PRIORITIES = {"high", "medium", "low"}
VALID_SCENARIO_TYPES = {"ui", "api", "auth"}
VALID_USERS = {"none", "userA", "userB"}
VALID_HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE"}

SYSTEM_PROMPT = (
    "You are a QA engineer turning a web app's original build prompt into numbered, "
    "testable acceptance requirements and executable browser/API test scenarios. "
    "Output ONLY valid JSON matching the requested schema."
)

EXTRACTION_TEMPLATE = """Convert the application prompt below into numbered, testable requirements and concrete scenarios.

Rules:
- Each requirement must have a unique id ("REQ-001", "REQ-002", ...), title, description, category (health|auth|crud|search|isolation|ui|other), priority (high|medium|low), related_routes (list like "GET /api/notes"), and scenarios (non-empty list).
- Each scenario must have a unique id ("SCN-001", "SCN-002", ...), requirement_id, title, type (ui|api|auth), user (none|userA|userB), steps (non-empty list), and expected_result.
- Use ONLY these step actions:
  - UI: goto (path), click (target), fill (target, value), select (target, value), press (key, optional target), submit (optional target), reload, wait (ms), login_as (user: userA|userB), logout, expect_text (value), expect_not_text (value), expect_visible (target), expect_hidden (target), expect_url_contains (value)
  - API: api_request (method, path, user optional, headers optional, body optional, query optional, expected_status or expected_status_in, expected_body_contains optional, expected_body_not_contains optional, save_as optional)
- For target in UI steps, prefer semantic hints (label/placeholder/button text like "Note title", "Create Note", "Log Out") or CSS/data-testid selectors if known.
- Use template variables where helpful: {{{{userA.username}}}}, {{{{userA.password}}}}, {{{{userA.token}}}}, {{{{userB.username}}}}, {{{{userB.password}}}}, {{{{userB.token}}}}, {{{{unique}}}}, {{{{vars.<name>}}}}.
- Return JSON with exact top-level shape: {{"requirements": [...]}}.

Discovered app routes (for grounding; may be empty):
{routes_json}

Original app prompt:
{app_prompt}
"""


def validate_requirements_payload(payload: dict[str, Any]) -> list[str]:
    """Validate LLM or fallback requirements JSON strictly and return list of errors."""
    errors: list[str] = []
    reqs = payload.get("requirements")
    if not isinstance(reqs, list) or not reqs:
        return ["Top-level 'requirements' must be a non-empty list."]

    seen_req_ids: set[str] = set()
    seen_scn_ids: set[str] = set()

    for r_idx, req in enumerate(reqs):
        prefix = f"requirements[{r_idx}]"
        if not isinstance(req, dict):
            errors.append(f"{prefix} must be an object.")
            continue

        req_id = req.get("id")
        if not isinstance(req_id, str) or not req_id.strip():
            errors.append(f"{prefix}.id must be a non-empty string.")
        elif req_id in seen_req_ids:
            errors.append(f"Duplicate requirement id: {req_id}")
        else:
            seen_req_ids.add(req_id)

        if not isinstance(req.get("title"), str) or not req["title"].strip():
            errors.append(f"{prefix}.title must be a non-empty string.")
        if not isinstance(req.get("description"), str) or not req["description"].strip():
            errors.append(f"{prefix}.description must be a non-empty string.")

        priority = str(req.get("priority", "medium")).lower()
        if priority not in VALID_PRIORITIES:
            errors.append(f"{prefix}.priority must be one of {sorted(VALID_PRIORITIES)}.")

        scenarios = req.get("scenarios")
        if not isinstance(scenarios, list) or not scenarios:
            errors.append(f"{prefix}.scenarios must be a non-empty list.")
            continue

        for s_idx, scn in enumerate(scenarios):
            sp = f"{prefix}.scenarios[{s_idx}]"
            if not isinstance(scn, dict):
                errors.append(f"{sp} must be an object.")
                continue

            scn_id = scn.get("id")
            if not isinstance(scn_id, str) or not scn_id.strip():
                errors.append(f"{sp}.id must be a non-empty string.")
            elif scn_id in seen_scn_ids:
                errors.append(f"Duplicate scenario id: {scn_id}")
            else:
                seen_scn_ids.add(scn_id)

            if not isinstance(scn.get("title"), str) or not scn["title"].strip():
                errors.append(f"{sp}.title must be a non-empty string.")
            if not isinstance(scn.get("expected_result"), str) or not scn["expected_result"].strip():
                errors.append(f"{sp}.expected_result must be a non-empty string.")

            scn_type = str(scn.get("type", "ui")).lower()
            if scn_type not in VALID_SCENARIO_TYPES:
                errors.append(f"{sp}.type must be one of {sorted(VALID_SCENARIO_TYPES)}.")

            user = str(scn.get("user", "none"))
            if user not in VALID_USERS:
                errors.append(f"{sp}.user must be one of {sorted(VALID_USERS)}.")

            steps = scn.get("steps")
            if not isinstance(steps, list) or not steps:
                errors.append(f"{sp}.steps must be a non-empty list.")
                continue

            for t_idx, step in enumerate(steps):
                tp = f"{sp}.steps[{t_idx}]"
                if not isinstance(step, dict):
                    errors.append(f"{tp} must be an object.")
                    continue
                action = str(step.get("action", "")).lower()
                if action not in VALID_ACTIONS:
                    errors.append(f"{tp}.action '{action}' is not supported.")
                    continue
                if action == "api_request":
                    method = str(step.get("method", "")).upper()
                    if method not in VALID_HTTP_METHODS:
                        errors.append(f"{tp}.method '{method}' must be a valid HTTP method.")
                    if not isinstance(step.get("path"), str) or not step["path"].startswith("/"):
                        errors.append(f"{tp}.path must start with '/'.")
                elif action in {"click", "expect_visible", "expect_hidden"}:
                    if not isinstance(step.get("target"), str) or not step["target"].strip():
                        errors.append(f"{tp}.target is required for '{action}'.")
                elif action in {"fill", "select"}:
                    if not isinstance(step.get("target"), str) or not step["target"].strip():
                        errors.append(f"{tp}.target is required for '{action}'.")
                    if "value" not in step:
                        errors.append(f"{tp}.value is required for '{action}'.")
                elif action in {"expect_text", "expect_not_text", "expect_url_contains"}:
                    if not isinstance(step.get("value"), str) or not step["value"]:
                        errors.append(f"{tp}.value is required for '{action}'.")

    return errors


def _normalize_requirements(raw_reqs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    normalized: list[dict[str, Any]] = []
    for r_idx, req in enumerate(raw_reqs, start=1):
        req_id = str(req.get("id") or f"REQ-{r_idx:03d}").strip()
        scns: list[dict[str, Any]] = []
        for s_idx, scn in enumerate(req.get("scenarios", []), start=1):
            scn_copy = dict(scn)
            scn_copy["id"] = str(scn.get("id") or f"SCN-{r_idx:02d}{s_idx:02d}").strip()
            scn_copy["requirement_id"] = req_id
            scn_copy["type"] = str(scn.get("type") or "ui").lower()
            scn_copy["user"] = str(scn.get("user") or "none")
            scns.append(scn_copy)
        normalized.append(
            {
                "id": req_id,
                "title": str(req["title"]).strip(),
                "description": str(req["description"]).strip(),
                "category": str(req.get("category") or "other").lower(),
                "priority": str(req.get("priority") or "medium").lower(),
                "related_routes": [str(x) for x in (req.get("related_routes") or [])],
                "scenarios": scns,
            }
        )
    return normalized


def _infer_primary_resource(app_prompt: str, routes: list[dict[str, Any]]) -> tuple[str, str, list[str]]:
    """Infer resource base path, singular noun, and body fields from routes and prompt."""
    skip_tokens = ("signup", "sign-up", "register", "login", "log-in", "signin", "sign-in", "health", "users")
    for route in routes:
        if route.get("method") == "POST":
            p = str(route.get("path", ""))
            if p.startswith("/api/") and not any(tok in p.lower() for tok in skip_tokens):
                slug = p.rstrip("/").split("/")[-1]
                singular = slug[:-1] if slug.endswith("s") and len(slug) > 2 else slug
                fields = [str(f) for f in (route.get("body_fields") or [])]
                return p.rstrip("/"), singular, fields

    lower = app_prompt.lower()
    if "expense" in lower:
        return "/api/expenses", "expense", ["title", "amount", "category", "date"]
    if "task" in lower or "todo" in lower:
        return "/api/tasks", "task", ["title", "description", "status", "priority"]
    return "/api/notes", "note", ["title", "content"]


def _sample_body_for_fields(fields: list[str], title_val: str, content_val: str) -> dict[str, Any]:
    body: dict[str, Any] = {}
    for field in fields:
        fl = field.lower()
        if "title" in fl or "name" in fl:
            body[field] = title_val
        elif "amount" in fl or "price" in fl or "cost" in fl:
            body[field] = 42.5
        elif "date" in fl:
            body[field] = "2026-12-28"
        elif "status" in fl:
            body[field] = "todo"
        elif "priority" in fl:
            body[field] = "medium"
        elif "category" in fl:
            body[field] = "general"
        else:
            body[field] = content_val
    return body or {"title": title_val, "content": content_val}


def _heuristic_extract(app_prompt: str, routes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deterministic offline extractor used when no LLM API key is available."""
    lower = app_prompt.lower()
    resource_path, singular, body_fields = _infer_primary_resource(app_prompt, routes)
    plural = resource_path.rstrip("/").split("/")[-1]
    cap = singular.capitalize()
    reqs: list[dict[str, Any]] = []
    scn_counter = 1

    def next_scn() -> str:
        nonlocal scn_counter
        sid = f"SCN-{scn_counter:03d}"
        scn_counter += 1
        return sid

    route_set = {(str(r.get("method", "")).upper(), str(r.get("path", ""))) for r in routes}

    if "health" in lower or ("GET", "/health") in route_set:
        reqs.append(
            {
                "id": f"REQ-{len(reqs) + 1:03d}",
                "title": "Health check endpoint works",
                "description": "GET /health responds with HTTP 200 and indicates ok status.",
                "category": "health",
                "priority": "medium",
                "related_routes": ["GET /health"],
                "scenarios": [
                    {
                        "id": next_scn(),
                        "title": "Health endpoint returns 200 ok",
                        "type": "api",
                        "user": "none",
                        "steps": [
                            {
                                "action": "api_request",
                                "method": "GET",
                                "path": "/health",
                                "expected_status": 200,
                                "expected_body_contains": "ok",
                            }
                        ],
                        "expected_result": "HTTP 200 response containing 'ok'.",
                    }
                ],
            }
        )

    if any(k in lower for k in ("signup", "sign up", "register", "login", "log in", "auth")):
        reqs.append(
            {
                "id": f"REQ-{len(reqs) + 1:03d}",
                "title": "User can register and log in",
                "description": "Users can sign up for a new account and log in via the web UI.",
                "category": "auth",
                "priority": "high",
                "related_routes": ["POST /api/signup", "POST /api/login"],
                "scenarios": [
                    {
                        "id": next_scn(),
                        "title": "User logs in through the UI with valid credentials",
                        "type": "ui",
                        "user": "userA",
                        "steps": [
                            {"action": "goto", "path": "/"},
                            {"action": "click", "target": "css=[data-testid='tab-login'] || role=button[name=/log ?in/i]"},
                            {"action": "fill", "target": "css=[data-testid='username-input'] || placeholder=/username|email/i", "value": "{{userA.username}}"},
                            {"action": "fill", "target": "css=[data-testid='password-input'] || placeholder=/password/i", "value": "{{userA.password}}"},
                            {"action": "click", "target": "css=[data-testid='auth-submit'] || css=form button[type='submit']"},
                            {"action": "expect_visible", "target": "css=[data-testid='logout-button'] || role=button[name=/log ?out|sign ?out/i]"},
                            {"action": "expect_text", "value": "{{userA.username}}"},
                        ],
                        "expected_result": "User is authenticated and sees their username and logout button.",
                    },
                    {
                        "id": next_scn(),
                        "title": "User can log out and returns to login screen",
                        "type": "ui",
                        "user": "userA",
                        "steps": [
                            {"action": "login_as", "user": "userA"},
                            {"action": "click", "target": "css=[data-testid='logout-button'] || role=button[name=/log ?out|sign ?out/i]"},
                            {"action": "expect_visible", "target": "css=[data-testid='auth-form'] || placeholder=/password/i"},
                        ],
                        "expected_result": "Session clears and login form is shown again.",
                    },
                ],
            }
        )

    create_body = _sample_body_for_fields(body_fields, "VG Create {{unique}}", "Created content {{unique}}")
    update_body = _sample_body_for_fields(body_fields, "VG Updated {{unique}}", "Updated content {{unique}}")

    reqs.append(
        {
            "id": f"REQ-{len(reqs) + 1:03d}",
            "title": f"Logged-in user can create a {singular}",
            "description": f"An authenticated user can create a new {singular} through the UI and it persists after reload.",
            "category": "crud",
            "priority": "high",
            "related_routes": [f"POST {resource_path}", f"GET {resource_path}"],
            "scenarios": [
                {
                    "id": next_scn(),
                    "title": f"Create {singular} via UI and verify persistence after reload",
                    "type": "ui",
                    "user": "userA",
                    "steps": [
                        {"action": "login_as", "user": "userA"},
                        {"action": "fill", "target": f"css=[data-testid='{singular}-title-input'] || placeholder=/title|name/i", "value": "VG Note {{unique}}"},
                        {"action": "fill", "target": f"css=[data-testid='{singular}-content-input'] || css=textarea || placeholder=/content|description/i", "value": "Body {{unique}}"},
                        {"action": "click", "target": f"css=[data-testid='create-{singular}-submit'] || role=button[name=/create|add/i]"},
                        {"action": "expect_text", "value": "VG Note {{unique}}"},
                        {"action": "reload"},
                        {"action": "expect_text", "value": "VG Note {{unique}}"},
                    ],
                    "expected_result": f"Created {singular} appears in the list and persists after page reload.",
                }
            ],
        }
    )

    reqs.append(
        {
            "id": f"REQ-{len(reqs) + 1:03d}",
            "title": f"Logged-in user can edit and delete their own {plural}",
            "description": f"Users can update an existing {singular} and delete it; changes persist.",
            "category": "crud",
            "priority": "high",
            "related_routes": [f"PUT {resource_path}/:id", f"DELETE {resource_path}/:id"],
            "scenarios": [
                {
                    "id": next_scn(),
                    "title": f"Edit {singular} via UI persists across reload",
                    "type": "ui",
                    "user": "userA",
                    "steps": [
                        {"action": "api_request", "method": "POST", "path": resource_path, "user": "userA", "body": create_body, "expected_status_in": [200, 201], "save_as": "edit_item_id"},
                        {"action": "login_as", "user": "userA"},
                        {"action": "click", "target": f"css=[data-testid='edit-{singular}-{{{{vars.edit_item_id}}}}'] || role=button[name=/edit/i]"},
                        {"action": "fill", "target": f"css=[data-testid='edit-title-input-{{{{vars.edit_item_id}}}}'] || css=main input[type='text'] || placeholder=/title|name/i", "value": "VG Edited {{unique}}"},
                        {"action": "click", "target": f"css=[data-testid='save-{singular}-{{{{vars.edit_item_id}}}}'] || role=button[name=/save/i]"},
                        {"action": "expect_text", "value": "VG Edited {{unique}}"},
                        {"action": "reload"},
                        {"action": "expect_text", "value": "VG Edited {{unique}}"},
                    ],
                    "expected_result": f"Updated {singular} title persists after page reload.",
                },
                {
                    "id": next_scn(),
                    "title": f"Delete {singular} via UI removes it permanently",
                    "type": "ui",
                    "user": "userA",
                    "steps": [
                        {"action": "api_request", "method": "POST", "path": resource_path, "user": "userA", "body": _sample_body_for_fields(body_fields, "VG DeleteMe {{unique}}", "bye"), "expected_status_in": [200, 201], "save_as": "del_item_id"},
                        {"action": "login_as", "user": "userA"},
                        {"action": "expect_text", "value": "VG DeleteMe {{unique}}"},
                        {"action": "click", "target": f"css=[data-testid='delete-{singular}-{{{{vars.del_item_id}}}}'] || role=button[name=/delete/i]"},
                        {"action": "expect_not_text", "value": "VG DeleteMe {{unique}}"},
                        {"action": "reload"},
                        {"action": "expect_not_text", "value": "VG DeleteMe {{unique}}"},
                    ],
                    "expected_result": f"Deleted {singular} disappears and stays gone after reload.",
                },
                {
                    "id": next_scn(),
                    "title": f"{cap} CRUD API lifecycle works for owner",
                    "type": "api",
                    "user": "userA",
                    "steps": [
                        {"action": "api_request", "method": "POST", "path": resource_path, "user": "userA", "body": create_body, "expected_status_in": [200, 201], "save_as": "api_item_id"},
                        {"action": "api_request", "method": "GET", "path": f"{resource_path}/{{{{vars.api_item_id}}}}", "user": "userA", "expected_status": 200, "expected_body_contains": "VG Create {{unique}}"},
                        {"action": "api_request", "method": "PUT", "path": f"{resource_path}/{{{{vars.api_item_id}}}}", "user": "userA", "body": update_body, "expected_status": 200, "expected_body_contains": "VG Updated {{unique}}"},
                        {"action": "api_request", "method": "DELETE", "path": f"{resource_path}/{{{{vars.api_item_id}}}}", "user": "userA", "expected_status_in": [200, 204]},
                        {"action": "api_request", "method": "GET", "path": f"{resource_path}/{{{{vars.api_item_id}}}}", "user": "userA", "expected_status": 404},
                    ],
                    "expected_result": f"Owner can create, read, update, and delete a {singular} via the API.",
                },
            ],
        }
    )

    if any(k in lower for k in ("only the logged-in user", "only if owned", "own ", "per-user", "personal")):
        reqs.append(
            {
                "id": f"REQ-{len(reqs) + 1:03d}",
                "title": f"Users only see their own {plural}",
                "description": f"User B's list view does not show {plural} created by User A.",
                "category": "isolation",
                "priority": "high",
                "related_routes": [f"GET {resource_path}", f"GET {resource_path}/:id"],
                "scenarios": [
                    {
                        "id": next_scn(),
                        "title": f"User B UI list does not display User A's {singular}",
                        "type": "ui",
                        "user": "userB",
                        "steps": [
                            {"action": "api_request", "method": "POST", "path": resource_path, "user": "userA", "body": _sample_body_for_fields(body_fields, "SecretA {{unique}}", "Private"), "expected_status_in": [200, 201]},
                            {"action": "login_as", "user": "userB"},
                            {"action": "expect_not_text", "value": "SecretA {{unique}}"},
                        ],
                        "expected_result": f"User B does not see User A's {singular}.",
                    }
                ],
            }
        )

    search_match = re.search(r"\?([a-zA-Z_][\w]*)=", app_prompt)
    if search_match or "search filter" in lower:
        qparam = search_match.group(1) if search_match else "q"
        reqs.append(
            {
                "id": f"REQ-{len(reqs) + 1:03d}",
                "title": f"{cap} list supports ?{qparam}= search filtering",
                "description": f"GET {resource_path}?{qparam}= filters returned {plural} to matching entries.",
                "category": "search",
                "priority": "medium",
                "related_routes": [f"GET {resource_path}"],
                "scenarios": [
                    {
                        "id": next_scn(),
                        "title": f"Query parameter ?{qparam}= excludes non-matching {plural}",
                        "type": "api",
                        "user": "userA",
                        "steps": [
                            {"action": "api_request", "method": "POST", "path": resource_path, "user": "userA", "body": _sample_body_for_fields(body_fields, "AlphaItem {{unique}}", "keep"), "expected_status_in": [200, 201]},
                            {"action": "api_request", "method": "POST", "path": resource_path, "user": "userA", "body": _sample_body_for_fields(body_fields, "ZebraItem {{unique}}", "hide"), "expected_status_in": [200, 201]},
                            {
                                "action": "api_request",
                                "method": "GET",
                                "path": resource_path,
                                "query": {qparam: "AlphaItem {{unique}}"},
                                "user": "userA",
                                "expected_status": 200,
                                "expected_body_contains": "AlphaItem {{unique}}",
                                "expected_body_not_contains": "ZebraItem {{unique}}",
                            },
                        ],
                        "expected_result": f"Filtered response contains only matching {plural}.",
                    }
                ],
            }
        )

    return _normalize_requirements(reqs)


def detect_undeclared_routes(
    requirements: list[dict[str, Any]],
    routes: list[dict[str, Any]],
    app_prompt: str = "",
) -> list[dict[str, Any]]:
    """Flag routes exposed by the app that are not explained by any extracted requirement."""
    if not routes:
        return []

    declared: set[tuple[str, str]] = set()
    prompt_lower = app_prompt.lower()
    for req in requirements:
        for rr in req.get("related_routes", []):
            parts = str(rr).strip().split(None, 1)
            if len(parts) == 2:
                declared.add((parts[0].upper(), parts[1].strip()))
        for scn in req.get("scenarios", []):
            for step in scn.get("steps", []):
                if str(step.get("action", "")).lower() == "api_request":
                    m = str(step.get("method", "")).upper()
                    p = str(step.get("path", "")).split("?", 1)[0]
                    p = re.sub(r"\{\{vars\.[^}]+\}\}", ":id", p)
                    declared.add((m, p))

    undeclared: list[dict[str, Any]] = []
    for route in routes:
        method = str(route.get("method", "")).upper()
        path = str(route.get("path", "")).strip()
        if not method or not path:
            continue
        if (method, path) in declared:
            continue
        # Ignore standard auth/health routes if mentioned in prompt
        if path == "/health" and "health" in prompt_lower:
            continue
        if path.lower() in prompt_lower:
            continue
        # Normalize :param variations when comparing
        norm_path = re.sub(r":[A-Za-z_][\w]*", ":param", path)
        if any(
            dm == method and re.sub(r":[A-Za-z_][\w]*", ":param", dp) == norm_path
            for dm, dp in declared
        ):
            continue
        undeclared.append(
            {
                "method": method,
                "path": path,
                "auth_required": bool(route.get("auth_required", False)),
                "reason": (
                    f"Route {method} {path} exists in the running app but is not mapped "
                    "to any requirement extracted from the original prompt."
                ),
            }
        )
    return undeclared


def extract_requirements(
    app_prompt: str,
    *,
    routes: list[dict[str, Any]] | None = None,
    provider: str | None = None,
    allow_fallback: bool = True,
    max_retries: int = 2,
    out_path: str | Path | None = None,
    llm_fn: Callable[..., dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Turn an app prompt into validated requirements.json with testable scenarios."""
    clean_prompt = app_prompt.strip()
    if not clean_prompt:
        raise ValueError("app_prompt must be non-empty")

    route_list = list(routes or [])
    llm_prompt = EXTRACTION_TEMPLATE.format(
        routes_json=json.dumps(route_list, indent=2) if route_list else "[]",
        app_prompt=clean_prompt,
    )

    llm_res = call_llm_json(
        llm_prompt,
        validate_requirements_payload,
        system=SYSTEM_PROMPT,
        provider=provider,
        max_retries=max_retries,
        llm_fn=llm_fn,
    )

    if llm_res["ok"] and llm_res["data"] is not None:
        requirements = _normalize_requirements(llm_res["data"]["requirements"])
        source = "llm"
        errors: list[str] = []
    elif allow_fallback:
        requirements = _heuristic_extract(clean_prompt, route_list)
        source = "heuristic_fallback"
        errors = list(llm_res.get("errors") or [])
        validation_errors = validate_requirements_payload({"requirements": requirements})
        if validation_errors:
            raise ValueError(f"Fallback requirements failed validation: {validation_errors}")
    else:
        raise ValueError(f"LLM requirement extraction failed: {llm_res.get('errors')}")

    undeclared = detect_undeclared_routes(requirements, route_list, clean_prompt)

    doc: dict[str, Any] = {
        "version": "1.0",
        "source": source,
        "provider": llm_res.get("provider"),
        "model": llm_res.get("model"),
        "attempts": llm_res.get("attempts", 0),
        "llm_errors": errors,
        "prompt_excerpt": clean_prompt[:500],
        "requirements": requirements,
        "undeclared_routes": undeclared,
    }

    if out_path is not None:
        target = Path(out_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")

    return doc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m verifier.requirements")
    parser.add_argument("prompt_file", help="Path to the original app prompt text/markdown file")
    parser.add_argument("--handoff", help="Optional handoff.json from sandbox.scan --keep-running")
    parser.add_argument("--provider", help="Preferred LLM provider (gemini|openai|anthropic)")
    parser.add_argument("--no-fallback", action="store_true", help="Fail if LLM API key is unavailable")
    parser.add_argument("--out", default="output/requirements.json", help="Output path for requirements.json")
    args = parser.parse_args(argv)

    prompt_text = Path(args.prompt_file).read_text(encoding="utf-8")
    routes: list[dict[str, Any]] = []
    if args.handoff:
        handoff = json.loads(Path(args.handoff).read_text(encoding="utf-8"))
        routes = list(handoff.get("routes") or [])

    doc = extract_requirements(
        prompt_text,
        routes=routes,
        provider=args.provider,
        allow_fallback=not args.no_fallback,
        out_path=args.out,
    )
    print(
        json.dumps(
            {
                "source": doc["source"],
                "requirement_count": len(doc["requirements"]),
                "scenario_count": sum(len(r["scenarios"]) for r in doc["requirements"]),
                "undeclared_routes": len(doc["undeclared_routes"]),
                "out": args.out,
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
