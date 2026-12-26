"""Shared HTTP, payload, resource-grouping, and finding helpers for VibeGuard tests."""

from __future__ import annotations

import json
import re
import secrets
import subprocess
import urllib.error
import urllib.request
from typing import Any

SENSITIVE_HEADER_KEYS = {"authorization", "cookie", "set-cookie", "x-api-key"}


def mask_headers(headers: dict[str, str]) -> dict[str, str]:
    """Mask sensitive authentication headers for safe logging and evidence."""
    return {
        k: ("***" if k.lower() in SENSITIVE_HEADER_KEYS else v)
        for k, v in headers.items()
    }


def try_json(raw: str) -> Any:
    """Parse JSON string if valid, otherwise return None."""
    try:
        return json.loads(raw) if raw else None
    except json.JSONDecodeError:
        return None


def http_request(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    body: Any = None,
    raw_body: str | None = None,
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Send an HTTP request and return masked request metadata plus response details."""
    req_headers = dict(headers or {})
    data: bytes | None = None
    logged_body: Any = body
    if raw_body is not None:
        req_headers.setdefault("Content-Type", "application/json")
        data = raw_body.encode("utf-8")
        logged_body = raw_body if len(raw_body) <= 500 else f"{raw_body[:200]}... ({len(raw_body)} bytes)"
    elif body is not None:
        req_headers.setdefault("Content-Type", "application/json")
        data = json.dumps(body).encode("utf-8")
        logged_body = _truncate_obj(body)

    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="ignore")
            return {
                "request": {
                    "method": method,
                    "url": url,
                    "headers": mask_headers(req_headers),
                    "body": logged_body,
                },
                "status": int(resp.status),
                "content_type": resp.headers.get("Content-Type", ""),
                "body_text": raw,
                "body_json": try_json(raw),
            }
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="ignore")
        return {
            "request": {
                "method": method,
                "url": url,
                "headers": mask_headers(req_headers),
                "body": logged_body,
            },
            "status": int(err.code),
            "content_type": err.headers.get("Content-Type", "") if err.headers else "",
            "body_text": raw,
            "body_json": try_json(raw),
        }
    except (urllib.error.URLError, OSError) as err:
        return {
            "request": {
                "method": method,
                "url": url,
                "headers": mask_headers(req_headers),
                "body": logged_body,
            },
            "status": 0,
            "content_type": "",
            "body_text": str(err),
            "body_json": None,
        }


def _truncate_obj(obj: Any) -> Any:
    if isinstance(obj, str):
        return obj if len(obj) <= 300 else f"{obj[:120]}... ({len(obj)} chars)"
    if isinstance(obj, dict):
        return {k: _truncate_obj(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_truncate_obj(v) for v in obj[:10]]
    return obj


def extract_record_id(body_json: Any, param_name: str = "id") -> str | None:
    """Extract a created record's ID from a JSON response object."""
    if isinstance(body_json, dict):
        for key in (param_name, "id", "_id", "recordId", "itemId"):
            val = body_json.get(key)
            if val is not None and not isinstance(val, (dict, list)):
                return str(val)
        for nested_key in ("data", "item", "record", "result"):
            nested = body_json.get(nested_key)
            if isinstance(nested, dict):
                found = extract_record_id(nested, param_name)
                if found:
                    return found
    return None


def build_payload(body_fields: list[str], marker: str) -> dict[str, Any]:
    """Construct a benign JSON payload from discovered body field names."""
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


def group_id_resources(routes: list[dict[str, Any]]) -> list[dict[str, Any]]:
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


def resolve_item_url(app_url: str, route_path: str, param_name: str, rec_id: str) -> str:
    """Substitute :param_name in route_path with rec_id."""
    resolved = route_path.replace(f":{param_name}", rec_id)
    return f"{app_url}{resolved}"


def create_marker_record(
    app_url: str,
    create_route: dict[str, Any],
    param_name: str,
    user: dict[str, Any],
) -> tuple[str | None, str, dict[str, Any]]:
    """Create a fresh record as user containing a unique marker."""
    marker = f"vg_marker_{secrets.token_hex(6)}"
    payload = build_payload(create_route.get("body_fields", []), marker)
    resp = http_request(
        "POST",
        f"{app_url}{create_route['path']}",
        headers=user["auth_headers"],
        body=payload,
    )
    if 200 <= resp["status"] < 300:
        rec_id = extract_record_id(resp["body_json"], param_name)
        return rec_id, marker, resp
    return None, marker, resp


def format_evidence_entry(resp: dict[str, Any] | None) -> dict[str, Any] | None:
    """Format an http_request response dict for finding evidence."""
    if resp is None:
        return None
    return {
        "request": resp["request"],
        "status": resp["status"],
        "body": resp["body_json"] if resp["body_json"] is not None else resp["body_text"],
    }


def mask_text(text: str, secrets_to_mask: list[str]) -> str:
    """Replace any secret values in text with '***'."""
    masked = text
    for secret in secrets_to_mask:
        if secret and len(secret) >= 3:
            masked = masked.replace(secret, "***")
    return masked


def mask_secrets(obj: Any, secrets_to_mask: list[str]) -> Any:
    """Recursively mask secret values in strings, lists, and dicts."""
    if isinstance(obj, str):
        return mask_text(obj, secrets_to_mask)
    if isinstance(obj, list):
        return [mask_secrets(item, secrets_to_mask) for item in obj]
    if isinstance(obj, dict):
        return {k: mask_secrets(v, secrets_to_mask) for k, v in obj.items()}
    return obj


def get_app_log_excerpt(
    container_id: str | None,
    secrets_to_mask: list[str] | None = None,
    max_lines: int = 20,
) -> str:
    """Fetch and mask the tail of container logs."""
    if not container_id:
        return ""
    try:
        proc = subprocess.run(
            ["docker", "logs", "--tail", str(max_lines), container_id],
            capture_output=True,
            text=True,
            timeout=10,
        )
        raw = (proc.stdout + proc.stderr).strip()
    except (OSError, subprocess.SubprocessError):
        raw = ""
    return mask_text(raw, secrets_to_mask or [])


def build_evidence(
    *,
    control_resp: dict[str, Any] | None = None,
    attack_resp: dict[str, Any] | None = None,
    verify_resp: dict[str, Any] | None = None,
    steps: list[str] | None = None,
    screenshot: str | None = None,
    app_log_excerpt: str | None = None,
) -> dict[str, Any]:
    """Build standardized evidence dict (reusable by API and Playwright stages)."""
    evidence: dict[str, Any] = {
        "control_check": format_evidence_entry(control_resp),
        "attack": format_evidence_entry(attack_resp),
        "verification": format_evidence_entry(verify_resp),
        "steps_to_reproduce": list(steps or []),
        "screenshot": screenshot,
    }
    if app_log_excerpt is not None:
        evidence["app_log_excerpt"] = app_log_excerpt
    return evidence


def make_finding(
    *,
    finding_id: str,
    category: str,
    severity: str,
    status: str,
    title: str,
    description: str,
    location: str,
    control_resp: dict[str, Any] | None,
    attack_resp: dict[str, Any],
    verify_resp: dict[str, Any] | None,
    steps: list[str],
    screenshot: str | None = None,
    app_log_excerpt: str | None = None,
) -> dict[str, Any]:
    """Build a standardized finding object."""
    return {
        "id": finding_id,
        "category": category,
        "severity": severity,
        "status": status,
        "title": title,
        "description": description,
        "location": location,
        "evidence": build_evidence(
            control_resp=control_resp,
            attack_resp=attack_resp,
            verify_resp=verify_resp,
            steps=steps,
            screenshot=screenshot,
            app_log_excerpt=app_log_excerpt,
        ),
        "fix_prompt": "",
    }
