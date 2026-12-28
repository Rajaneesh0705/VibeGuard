"""C2: Playwright requirement runner with flakiness handling and screenshot evidence."""

from __future__ import annotations

import argparse
import json
import re
import secrets
import shutil
import sys
import urllib.parse
from pathlib import Path
from typing import Any

from sandbox.common import (
    extract_record_id,
    http_request,
    make_finding,
    mask_secrets,
)

BROWSER_CANDIDATES = (
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
)

TEMPLATE_RE = re.compile(r"\{\{\s*([^}]+?)\s*\}\}")
REGEX_LITERAL_RE = re.compile(r"^/(.*)/([a-z]*)$")
ROLE_SPEC_RE = re.compile(r"^role=([a-zA-Z]+)(?:\[name=(.+)\])?$")


class LocatorNotFoundError(RuntimeError):
    """Raised when a UI element cannot be found (distinct from a confirmed feature failure)."""


class AssertionFailureError(RuntimeError):
    """Raised when the app interacted properly but failed an expected behavior check."""


def _collect_secrets(handoff: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for user in handoff.get("users") or []:
        for key in ("password", "token"):
            val = user.get(key)
            if isinstance(val, str) and val:
                out.append(val)
        for val in (user.get("auth_headers") or {}).values():
            if isinstance(val, str) and val:
                out.append(val)
    return out


def _build_user_map(handoff: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        str(u.get("name")): u
        for u in (handoff.get("users") or [])
        if isinstance(u, dict) and u.get("name")
    }


def _render_template(value: Any, ctx: dict[str, Any]) -> Any:
    if isinstance(value, str):
        def _sub(match: re.Match[str]) -> str:
            key = match.group(1).strip()
            if key == "unique":
                return str(ctx["unique"])
            if key.startswith("vars."):
                vname = key[5:]
                return str(ctx["vars"].get(vname, match.group(0)))
            if "." in key:
                uname, field = key.split(".", 1)
                user = ctx["users"].get(uname)
                if isinstance(user, dict) and field in user:
                    return str(user[field])
            return match.group(0)

        return TEMPLATE_RE.sub(_sub, value)
    if isinstance(value, list):
        return [_render_template(v, ctx) for v in value]
    if isinstance(value, dict):
        return {k: _render_template(v, ctx) for k, v in value.items()}
    return value


def _parse_text_or_regex(raw: str) -> str | re.Pattern[str]:
    val = raw.strip()
    if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
        return val[1:-1]
    m = REGEX_LITERAL_RE.match(val)
    if m:
        flags = re.IGNORECASE if "i" in m.group(2) else 0
        return re.compile(m.group(1), flags)
    return val


def _locate_single(page: Any, spec: str) -> Any:
    s = spec.strip()
    if s.startswith("css="):
        return page.locator(s[4:].strip())
    if s.startswith("testid="):
        return page.get_by_test_id(s[7:].strip())
    if s.startswith("placeholder="):
        return page.get_by_placeholder(_parse_text_or_regex(s[12:]))
    if s.startswith("label="):
        return page.get_by_label(_parse_text_or_regex(s[6:]))
    if s.startswith("text="):
        return page.get_by_text(_parse_text_or_regex(s[5:]))
    rm = ROLE_SPEC_RE.match(s)
    if rm:
        role = rm.group(1)
        name_raw = rm.group(2)
        if name_raw is not None:
            return page.get_by_role(role, name=_parse_text_or_regex(name_raw))
        return page.get_by_role(role)
    return page.locator(s) if any(ch in s for ch in ("#", ".", "[", ">")) else page.get_by_text(s)


def _resolve_locator(page: Any, target: str, timeout_ms: int = 3500) -> Any:
    """Resolve a target string supporting '||' fallback chains."""
    candidates = [part.strip() for part in target.split("||") if part.strip()]
    if not candidates:
        raise LocatorNotFoundError("Empty target selector.")

    per_try_ms = max(800, timeout_ms // len(candidates))
    last_err: str | None = None
    for cand in candidates:
        try:
            loc = _locate_single(page, cand).first
            loc.wait_for(state="visible", timeout=per_try_ms)
            return loc
        except Exception as exc:  # noqa: BLE001
            last_err = str(exc)

    raise LocatorNotFoundError(
        f"Could not find element for target '{target}' (last error: {last_err})"
    )


def _find_chromium_executable() -> str | None:
    for candidate in BROWSER_CANDIDATES:
        if Path(candidate).is_file():
            return candidate
    for binary in ("google-chrome", "chromium", "chromium-browser"):
        found = shutil.which(binary)
        if found:
            return found
    return None


def _launch_browser(playwright: Any) -> Any:
    try:
        return playwright.chromium.launch(headless=True)
    except Exception:  # noqa: BLE001
        exe = _find_chromium_executable()
        if not exe:
            raise
        return playwright.chromium.launch(executable_path=exe, headless=True)


def _perform_api_step(
    step: dict[str, Any],
    app_url: str,
    ctx: dict[str, Any],
) -> tuple[dict[str, Any], str | None]:
    method = str(step.get("method", "GET")).upper()
    path = _render_template(str(step.get("path", "/")), ctx)
    query = _render_template(step.get("query") or {}, ctx)
    url = f"{app_url.rstrip('/')}{path}"
    if isinstance(query, dict) and query:
        sep = "&" if "?" in url else "?"
        url = f"{url}{sep}{urllib.parse.urlencode(query)}"

    headers: dict[str, str] = {}
    if isinstance(step.get("headers"), dict):
        headers.update(_render_template(step["headers"], ctx))

    user_name = step.get("user")
    if user_name and user_name != "none":
        user = ctx["users"].get(user_name)
        if not user:
            return {}, f"User '{user_name}' not available in handoff.json"
        headers.update(user.get("auth_headers") or {})

    body = _render_template(step.get("body"), ctx) if "body" in step else None
    resp = http_request(method, url, headers=headers, body=body, timeout=8.0)

    status = resp["status"]
    expected_status = step.get("expected_status")
    expected_status_in = step.get("expected_status_in")
    if expected_status is not None and status != int(expected_status):
        raise AssertionFailureError(
            f"{method} {path} returned HTTP {status}, expected HTTP {expected_status}."
        )
    if expected_status_in is not None and status not in [int(x) for x in expected_status_in]:
        raise AssertionFailureError(
            f"{method} {path} returned HTTP {status}, expected one of {expected_status_in}."
        )

    body_text = resp.get("body_text", "")
    contains = _render_template(step.get("expected_body_contains"), ctx)
    if contains and str(contains) not in body_text:
        raise AssertionFailureError(
            f"{method} {path} response body did not contain expected text '{contains}'."
        )
    not_contains = _render_template(step.get("expected_body_not_contains"), ctx)
    if not_contains and str(not_contains) in body_text:
        raise AssertionFailureError(
            f"{method} {path} response body unexpectedly contained '{not_contains}'."
        )

    save_as = step.get("save_as")
    if save_as and isinstance(save_as, str):
        rec_id = extract_record_id(resp.get("body_json"))
        if not rec_id:
            raise AssertionFailureError(
                f"{method} {path} succeeded (HTTP {status}) but no record ID could be extracted for '{save_as}'."
            )
        ctx["vars"][save_as] = rec_id

    return resp, None


def _perform_ui_login(page: Any, app_url: str, user: dict[str, Any], timeout_ms: int) -> None:
    page.goto(app_url, wait_until="domcontentloaded", timeout=15000)
    # If already logged in with a logout button, log out first to ensure clean identity
    try:
        logout_btn = _resolve_locator(
            page,
            "css=[data-testid='logout-button'] || role=button[name=/log ?out|sign ?out/i]",
            timeout_ms=1000,
        )
        logout_btn.click()
        page.wait_for_timeout(300)
    except LocatorNotFoundError:
        pass

    # Switch to login tab if present
    try:
        login_tab = _resolve_locator(
            page,
            "css=[data-testid='tab-login'] || role=button[name=/^log ?in$|^sign ?in$/i]",
            timeout_ms=1500,
        )
        login_tab.click()
    except LocatorNotFoundError:
        pass

    user_input = _resolve_locator(
        page,
        "css=[data-testid='username-input'] || placeholder=/username|email/i || css=input[type='email'] || css=input[type='text']",
        timeout_ms=timeout_ms,
    )
    pass_input = _resolve_locator(
        page,
        "css=[data-testid='password-input'] || css=input[type='password'] || placeholder=/password/i",
        timeout_ms=timeout_ms,
    )
    submit_btn = _resolve_locator(
        page,
        "css=[data-testid='auth-submit'] || css=form button[type='submit'] || role=button[name=/log ?in|sign ?in|submit/i]",
        timeout_ms=timeout_ms,
    )
    user_input.fill(str(user["username"]))
    pass_input.fill(str(user["password"]))
    submit_btn.click()

    # Wait for authentication outcome
    try:
        _resolve_locator(
            page,
            "css=[data-testid='logout-button'] || role=button[name=/log ?out|sign ?out/i]",
            timeout_ms=timeout_ms,
        )
    except LocatorNotFoundError as exc:
        body = page.locator("body").inner_text(timeout=2000) if page.locator("body").count() else ""
        if "invalid" in body.lower() or "error" in body.lower() or "failed" in body.lower():
            raise AssertionFailureError(f"UI login failed for {user['name']}: {body[:200]}") from exc
        raise AssertionFailureError(
            f"UI login submitted for {user['name']} but no authenticated view appeared."
        ) from exc


def _execute_scenario_once(
    scenario: dict[str, Any],
    app_url: str,
    users: dict[str, dict[str, Any]],
    browser: Any | None,
    screenshot_dir: Path,
    *,
    timeout_ms: int = 5000,
    capture_pass_screenshots: bool = False,
) -> dict[str, Any]:
    ctx: dict[str, Any] = {
        "unique": secrets.token_hex(4),
        "vars": {},
        "users": users,
    }
    steps = list(scenario.get("steps") or [])
    uses_browser = any(str(s.get("action", "")).lower() != "api_request" for s in steps)

    executed_steps: list[str] = []
    last_api_resp: dict[str, Any] | None = None
    context = None
    page = None
    screenshot_path: str | None = None
    scn_id = str(scenario.get("id", "SCN"))

    try:
        if uses_browser:
            if browser is None:
                return {
                    "status": "could_not_test",
                    "reason": "Playwright browser is not available for UI scenarios.",
                    "steps_executed": executed_steps,
                    "screenshot": None,
                    "last_api_resp": last_api_resp,
                }
            context = browser.new_context(viewport={"width": 1280, "height": 800})
            page = context.new_page()
            page.set_default_timeout(timeout_ms)

        for idx, raw_step in enumerate(steps, start=1):
            action = str(raw_step.get("action", "")).lower()
            step = _render_template(raw_step, ctx)

            if action == "api_request":
                resp, err_msg = _perform_api_step(raw_step, app_url, ctx)
                last_api_resp = resp or last_api_resp
                executed_steps.append(
                    f"{idx}. API {str(step.get('method', 'GET')).upper()} {step.get('path')} -> HTTP {resp.get('status', '?')}"
                )
                if err_msg:
                    return {
                        "status": "could_not_test",
                        "reason": err_msg,
                        "steps_executed": executed_steps,
                        "screenshot": None,
                        "last_api_resp": last_api_resp,
                    }
            elif action == "goto":
                path = str(step.get("path") or "/")
                page.goto(f"{app_url.rstrip('/')}{path}", wait_until="domcontentloaded", timeout=15000)
                executed_steps.append(f"{idx}. Navigate to {path}")
            elif action == "login_as":
                uname = str(step.get("user") or scenario.get("user") or "userA")
                user = users.get(uname)
                if not user:
                    return {
                        "status": "could_not_test",
                        "reason": f"Test user '{uname}' missing from handoff.json.",
                        "steps_executed": executed_steps,
                        "screenshot": None,
                        "last_api_resp": last_api_resp,
                    }
                _perform_ui_login(page, app_url, user, timeout_ms=timeout_ms)
                executed_steps.append(f"{idx}. Logged in via UI as {uname}")
            elif action == "logout":
                loc = _resolve_locator(
                    page,
                    step.get("target") or "css=[data-testid='logout-button'] || role=button[name=/log ?out|sign ?out/i]",
                    timeout_ms=timeout_ms,
                )
                loc.click()
                executed_steps.append(f"{idx}. Clicked logout")
            elif action == "click":
                loc = _resolve_locator(page, str(step["target"]), timeout_ms=timeout_ms)
                loc.click()
                executed_steps.append(f"{idx}. Click '{step['target']}'")
            elif action == "fill":
                loc = _resolve_locator(page, str(step["target"]), timeout_ms=timeout_ms)
                loc.fill(str(step["value"]))
                executed_steps.append(f"{idx}. Fill '{step['target']}'")
            elif action == "select":
                loc = _resolve_locator(page, str(step["target"]), timeout_ms=timeout_ms)
                loc.select_option(str(step["value"]))
                executed_steps.append(f"{idx}. Select '{step['value']}' on '{step['target']}'")
            elif action == "press":
                if step.get("target"):
                    loc = _resolve_locator(page, str(step["target"]), timeout_ms=timeout_ms)
                    loc.press(str(step.get("key", "Enter")))
                else:
                    page.keyboard.press(str(step.get("key", "Enter")))
                executed_steps.append(f"{idx}. Press '{step.get('key', 'Enter')}'")
            elif action == "submit":
                loc = _resolve_locator(page, str(step.get("target") or "css=form button[type='submit']"), timeout_ms=timeout_ms)
                loc.click()
                executed_steps.append(f"{idx}. Submit form")
            elif action == "reload":
                page.reload(wait_until="domcontentloaded", timeout=15000)
                page.wait_for_timeout(400)
                executed_steps.append(f"{idx}. Reload page")
            elif action == "wait":
                ms = min(max(int(step.get("ms", 300)), 50), 10000)
                page.wait_for_timeout(ms)
                executed_steps.append(f"{idx}. Wait {ms}ms")
            elif action == "expect_text":
                expected = str(step["value"])
                try:
                    page.get_by_text(expected, exact=False).first.wait_for(state="visible", timeout=timeout_ms)
                except Exception as exc:  # noqa: BLE001
                    raise AssertionFailureError(f"Expected text '{expected}' was not visible on the page.") from exc
                executed_steps.append(f"{idx}. Verified text visible: '{expected}'")
            elif action == "expect_not_text":
                forbidden = str(step["value"])
                # Give async UI updates/fetches a short settle moment before asserting absence
                page.wait_for_timeout(400)
                visible = False
                try:
                    visible = page.get_by_text(forbidden, exact=False).first.is_visible()
                except Exception:  # noqa: BLE001
                    visible = False
                if visible:
                    raise AssertionFailureError(f"Forbidden text '{forbidden}' unexpectedly appeared on the page.")
                executed_steps.append(f"{idx}. Verified text absent: '{forbidden}'")
            elif action == "expect_visible":
                try:
                    _resolve_locator(page, str(step["target"]), timeout_ms=timeout_ms)
                except LocatorNotFoundError as exc:
                    raise AssertionFailureError(f"Expected element '{step['target']}' was not visible.") from exc
                executed_steps.append(f"{idx}. Verified visible: '{step['target']}'")
            elif action == "expect_hidden":
                page.wait_for_timeout(300)
                still_visible = False
                try:
                    _resolve_locator(page, str(step["target"]), timeout_ms=800)
                    still_visible = True
                except LocatorNotFoundError:
                    still_visible = False
                if still_visible:
                    raise AssertionFailureError(f"Expected element '{step['target']}' to be hidden, but it is visible.")
                executed_steps.append(f"{idx}. Verified hidden: '{step['target']}'")
            elif action == "expect_url_contains":
                needle = str(step["value"])
                if needle not in page.url:
                    raise AssertionFailureError(f"URL '{page.url}' does not contain '{needle}'.")
                executed_steps.append(f"{idx}. Verified URL contains '{needle}'")
            else:
                return {
                    "status": "could_not_test",
                    "reason": f"Unsupported scenario action: '{action}'",
                    "steps_executed": executed_steps,
                    "screenshot": None,
                    "last_api_resp": last_api_resp,
                }

        if page is not None and capture_pass_screenshots:
            screenshot_dir.mkdir(parents=True, exist_ok=True)
            shot = screenshot_dir / f"{scn_id}_pass.png"
            page.screenshot(path=str(shot), full_page=True)
            screenshot_path = str(shot)

        return {
            "status": "passed",
            "reason": None,
            "steps_executed": executed_steps,
            "screenshot": screenshot_path,
            "last_api_resp": last_api_resp,
        }
    except LocatorNotFoundError as exc:
        if page is not None:
            screenshot_dir.mkdir(parents=True, exist_ok=True)
            shot = screenshot_dir / f"{scn_id}_untested.png"
            try:
                page.screenshot(path=str(shot), full_page=True)
                screenshot_path = str(shot)
            except Exception:  # noqa: BLE001
                screenshot_path = None
        return {
            "status": "could_not_test",
            "reason": str(exc),
            "steps_executed": executed_steps,
            "screenshot": screenshot_path,
            "last_api_resp": last_api_resp,
        }
    except AssertionFailureError as exc:
        if page is not None:
            screenshot_dir.mkdir(parents=True, exist_ok=True)
            shot = screenshot_dir / f"{scn_id}_fail.png"
            try:
                page.screenshot(path=str(shot), full_page=True)
                screenshot_path = str(shot)
            except Exception:  # noqa: BLE001
                screenshot_path = None
        return {
            "status": "failed",
            "reason": str(exc),
            "steps_executed": executed_steps,
            "screenshot": screenshot_path,
            "last_api_resp": last_api_resp,
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "status": "could_not_test",
            "reason": f"Unexpected runner error: {exc}",
            "steps_executed": executed_steps,
            "screenshot": screenshot_path,
            "last_api_resp": last_api_resp,
        }
    finally:
        if context is not None:
            try:
                context.close()
            except Exception:  # noqa: BLE001
                pass


def run_requirements(
    handoff: dict[str, Any],
    requirements_doc: dict[str, Any],
    *,
    out_dir: str | Path = "output",
    retries: int = 1,
    timeout_ms: int = 5000,
    capture_pass_screenshots: bool = False,
) -> dict[str, Any]:
    """Execute requirement scenarios against a running app described by handoff.json."""
    app_url = str(handoff.get("app_url") or "").rstrip("/")
    if not app_url:
        raise ValueError("handoff.json is missing 'app_url'")

    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    screenshot_dir = out_path / "screenshots"

    users = _build_user_map(handoff)
    secrets_to_mask = _collect_secrets(handoff)
    requirements = list(requirements_doc.get("requirements") or [])
    needs_browser = any(
        str(step.get("action", "")).lower() != "api_request"
        for req in requirements
        for scn in req.get("scenarios") or []
        for step in scn.get("steps") or []
    )

    scenario_results: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    could_not_test: list[dict[str, Any]] = []
    traceability: list[dict[str, Any]] = []

    pw_ctx = None
    browser = None
    browser_error: str | None = None
    try:
        if needs_browser:
            try:
                from playwright.sync_api import sync_playwright

                pw_ctx = sync_playwright().start()
                browser = _launch_browser(pw_ctx)
            except Exception as exc:  # noqa: BLE001
                browser_error = str(exc)

        for req in requirements:
            req_id = str(req["id"])
            req_scn_ids: list[str] = []
            req_statuses: list[str] = []
            req_finding_ids: list[str] = []
            req_screenshots: list[str] = []

            for scn in req.get("scenarios") or []:
                scn_id = str(scn["id"])
                req_scn_ids.append(scn_id)

                result: dict[str, Any] | None = None
                for _attempt in range(max(0, retries) + 1):
                    result = _execute_scenario_once(
                        scn,
                        app_url,
                        users,
                        browser,
                        screenshot_dir,
                        timeout_ms=timeout_ms,
                        capture_pass_screenshots=capture_pass_screenshots,
                    )
                    if result["status"] == "passed":
                        break
                    if result["status"] == "could_not_test" and browser_error and browser is None:
                        result["reason"] = f"Browser unavailable: {browser_error}"
                        break

                assert result is not None
                status = result["status"]
                req_statuses.append(status)
                if result.get("screenshot"):
                    req_screenshots.append(result["screenshot"])

                finding_id: str | None = None
                if status == "failed":
                    finding_id = f"REQ-F-{len(findings) + 1:03d}"
                    req_finding_ids.append(finding_id)
                    severity = str(req.get("priority") or "medium").lower()
                    if severity not in ("critical", "high", "medium", "low"):
                        severity = "medium"
                    attack_resp = result.get("last_api_resp") or {
                        "request": {"method": "UI", "url": app_url, "headers": {}, "body": None},
                        "status": 0,
                        "content_type": "text/html",
                        "body_text": result.get("reason") or "",
                        "body_json": None,
                    }
                    finding = make_finding(
                        finding_id=finding_id,
                        category="Requirement Verification",
                        severity=severity,
                        status="confirmed",
                        title=f"Requirement failed: {scn['title']}",
                        description=(
                            f"Requirement {req_id} ({req['title']}) failed during scenario {scn_id}. "
                            f"Expected: {scn.get('expected_result')}. Actual: {result.get('reason')}"
                        ),
                        location=(req.get("related_routes") or [f"{req_id} / {scn_id}"])[0],
                        control_resp=None,
                        attack_resp=attack_resp,
                        verify_resp=None,
                        steps=list(result.get("steps_executed") or []),
                        screenshot=result.get("screenshot"),
                    )
                    finding["requirement_id"] = req_id
                    finding["scenario_id"] = scn_id
                    findings.append(mask_secrets(finding, secrets_to_mask))
                elif status == "could_not_test":
                    could_not_test.append(
                        mask_secrets(
                            {
                                "stage": "requirements",
                                "requirement_id": req_id,
                                "scenario_id": scn_id,
                                "status": "could not test",
                                "reason": result.get("reason"),
                                "screenshot": result.get("screenshot"),
                            },
                            secrets_to_mask,
                        )
                    )

                scenario_results.append(
                    mask_secrets(
                        {
                            "scenario_id": scn_id,
                            "requirement_id": req_id,
                            "title": scn.get("title"),
                            "type": scn.get("type"),
                            "status": status,
                            "reason": result.get("reason"),
                            "steps_executed": result.get("steps_executed") or [],
                            "screenshot": result.get("screenshot"),
                            "finding_id": finding_id,
                        },
                        secrets_to_mask,
                    )
                )

            if any(s == "failed" for s in req_statuses):
                overall = "failed"
            elif req_statuses and all(s == "passed" for s in req_statuses):
                overall = "passed"
            elif any(s == "passed" for s in req_statuses):
                overall = "partial"
            else:
                overall = "could_not_test"

            traceability.append(
                {
                    "requirement_id": req_id,
                    "title": req.get("title"),
                    "category": req.get("category"),
                    "priority": req.get("priority"),
                    "related_routes": req.get("related_routes") or [],
                    "scenario_ids": req_scn_ids,
                    "status": overall,
                    "finding_ids": req_finding_ids,
                    "screenshots": req_screenshots,
                }
            )
    finally:
        if browser is not None:
            try:
                browser.close()
            except Exception:  # noqa: BLE001
                pass
        if pw_ctx is not None:
            try:
                pw_ctx.stop()
            except Exception:  # noqa: BLE001
                pass

    # Convert undeclared routes into suspected "invisible feature" findings
    for ur in requirements_doc.get("undeclared_routes") or []:
        fid = f"REQ-F-{len(findings) + 1:03d}"
        method = str(ur.get("method", "GET")).upper()
        path = str(ur.get("path", "/"))
        findings.append(
            make_finding(
                finding_id=fid,
                category="Undeclared / Invisible Feature",
                severity="medium" if ur.get("auth_required") else "high",
                status="suspected",
                title=f"Undeclared route exposed: {method} {path}",
                description=str(ur.get("reason") or "Route does not trace back to any prompt requirement."),
                location=f"{method} {path}",
                control_resp=None,
                attack_resp={
                    "request": {"method": method, "url": f"{app_url}{path}", "headers": {}, "body": None},
                    "status": 0,
                    "content_type": "",
                    "body_text": "Discovered via static/OpenAPI route inventory; unmapped to prompt requirements.",
                    "body_json": None,
                },
                verify_resp=None,
                steps=[f"1. Compare discovered routes against requirements extracted from prompt.", f"2. Route {method} {path} had no matching requirement."],
                screenshot=None,
            )
        )

    passed = sum(1 for r in scenario_results if r["status"] == "passed")
    failed = sum(1 for r in scenario_results if r["status"] == "failed")
    untested_count = sum(1 for r in scenario_results if r["status"] == "could_not_test")
    executed = passed + failed
    pass_rate = round(passed / executed, 4) if executed > 0 else 0.0
    total = len(scenario_results)
    overall_pass_rate = round(passed / total, 4) if total > 0 else 0.0

    report = {
        "status": "completed",
        "app_url": app_url,
        "counts": {
            "total_requirements": len(requirements),
            "total_scenarios": total,
            "passed": passed,
            "failed": failed,
            "could_not_test": untested_count,
            "findings": len(findings),
            "confirmed": sum(1 for f in findings if f.get("status") == "confirmed"),
            "suspected": sum(1 for f in findings if f.get("status") == "suspected"),
        },
        "pass_rate": pass_rate,
        "overall_pass_rate": overall_pass_rate,
        "scenarios": scenario_results,
        "traceability": traceability,
        "findings": findings,
        "could_not_test": could_not_test,
        "undeclared_routes": requirements_doc.get("undeclared_routes") or [],
    }

    results_file = out_path / "requirement_results.json"
    results_file.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    report["results_path"] = str(results_file)
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m verifier.playwright_runner")
    parser.add_argument("handoff", help="Path to handoff.json from sandbox.scan --keep-running")
    parser.add_argument("requirements", help="Path to requirements.json from verifier.requirements")
    parser.add_argument("--out", default="output", help="Output directory (default: output)")
    parser.add_argument("--retries", type=int, default=1, help="Retries per failing scenario")
    parser.add_argument("--timeout-ms", type=int, default=5000, help="Per-step locator timeout in ms")
    parser.add_argument("--capture-pass", action="store_true", help="Also save screenshots for passing scenarios")
    args = parser.parse_args(argv)

    handoff = json.loads(Path(args.handoff).read_text(encoding="utf-8"))
    reqs = json.loads(Path(args.requirements).read_text(encoding="utf-8"))
    res = run_requirements(
        handoff,
        reqs,
        out_dir=args.out,
        retries=args.retries,
        timeout_ms=args.timeout_ms,
        capture_pass_screenshots=args.capture_pass,
    )
    print(
        json.dumps(
            {
                "status": res["status"],
                "counts": res["counts"],
                "pass_rate": res["pass_rate"],
                "results_path": res["results_path"],
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
