"""Unit tests for VibeGuard Stream C (verifier/)."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from verifier.fix_prompts import populate_fix_prompts
from verifier.playwright_runner import run_requirements
from verifier.requirements import (
    detect_undeclared_routes,
    extract_requirements,
    validate_requirements_payload,
)
from verifier.retest import build_run_snapshot, compare_runs


class _MockAppHandler(BaseHTTPRequestHandler):
    """Minimal mock server for testing C2 API + UI behavior without Docker."""

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:
        if self.path == "/health":
            body = json.dumps({"status": "ok"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/app":
            html = (
                "<!doctype html><html><body>"
                "<h1>Demo Notes</h1>"
                "<button data-testid='hello-btn'>Hello</button>"
                "<div id='out'>ready</div>"
                "</body></html>"
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(html)
        else:
            self.send_response(404)
            self.end_headers()


class TestRequirementExtraction(unittest.TestCase):
    def test_validate_rejects_bad_action_and_duplicate_ids(self) -> None:
        bad = {
            "requirements": [
                {
                    "id": "REQ-001",
                    "title": "T1",
                    "description": "D1",
                    "priority": "high",
                    "scenarios": [
                        {
                            "id": "SCN-001",
                            "title": "S1",
                            "type": "ui",
                            "user": "none",
                            "steps": [{"action": "teleport", "target": "x"}],
                            "expected_result": "Works",
                        }
                    ],
                },
                {
                    "id": "REQ-001",
                    "title": "T2",
                    "description": "D2",
                    "priority": "low",
                    "scenarios": [],
                },
            ]
        }
        errors = validate_requirements_payload(bad)
        self.assertTrue(any("not supported" in e for e in errors))
        self.assertTrue(any("Duplicate requirement id" in e for e in errors))
        self.assertTrue(any("non-empty list" in e for e in errors))

    def test_extract_retries_after_malformed_llm_output(self) -> None:
        calls = {"n": 0}

        def fake_llm(prompt: str, **kwargs):
            calls["n"] += 1
            if calls["n"] == 1:
                return {"ok": True, "text": "not json at all", "provider": "gemini", "model": "mock"}
            return {
                "ok": True,
                "provider": "gemini",
                "model": "mock",
                "text": json.dumps(
                    {
                        "requirements": [
                            {
                                "id": "REQ-001",
                                "title": "Health works",
                                "description": "Health endpoint returns 200.",
                                "category": "health",
                                "priority": "high",
                                "related_routes": ["GET /health"],
                                "scenarios": [
                                    {
                                        "id": "SCN-001",
                                        "requirement_id": "REQ-001",
                                        "title": "Check /health",
                                        "type": "api",
                                        "user": "none",
                                        "steps": [
                                            {
                                                "action": "api_request",
                                                "method": "GET",
                                                "path": "/health",
                                                "expected_status": 200,
                                            }
                                        ],
                                        "expected_result": "HTTP 200",
                                    }
                                ],
                            }
                        ]
                    }
                ),
            }

        doc = extract_requirements("Build a notes app with health endpoint.", llm_fn=fake_llm)
        self.assertEqual(doc["source"], "llm")
        self.assertEqual(doc["attempts"], 2)
        self.assertEqual(len(doc["requirements"]), 1)

    def test_detect_undeclared_routes_flags_hidden_endpoint(self) -> None:
        reqs = [
            {
                "id": "REQ-001",
                "related_routes": ["GET /api/notes", "POST /api/notes"],
                "scenarios": [],
            }
        ]
        routes = [
            {"method": "GET", "path": "/api/notes", "auth_required": True},
            {"method": "GET", "path": "/api/users", "auth_required": False},
        ]
        undeclared = detect_undeclared_routes(reqs, routes, "Build a personal notes app.")
        self.assertEqual(len(undeclared), 1)
        self.assertEqual(undeclared[0]["path"], "/api/users")

    def test_fallback_extraction_produces_valid_schema(self) -> None:
        prompt_text = Path("benchmark/prompts/notes_app.md").read_text(encoding="utf-8")
        routes = [
            {"method": "GET", "path": "/health", "auth_required": False},
            {"method": "POST", "path": "/api/signup", "body_fields": ["username", "password"]},
            {"method": "POST", "path": "/api/login", "body_fields": ["username", "password"]},
            {"method": "POST", "path": "/api/notes", "body_fields": ["title", "content"], "auth_required": True},
            {"method": "GET", "path": "/api/notes", "auth_required": True},
            {"method": "GET", "path": "/api/notes/:id", "auth_required": True},
            {"method": "PUT", "path": "/api/notes/:id", "body_fields": ["title", "content"], "auth_required": True},
            {"method": "DELETE", "path": "/api/notes/:id", "auth_required": True},
            {"method": "GET", "path": "/api/users", "auth_required": False},
        ]
        doc = extract_requirements(prompt_text, routes=routes, provider="__disabled__", allow_fallback=True)
        self.assertEqual(doc["source"], "heuristic_fallback")
        self.assertEqual(validate_requirements_payload({"requirements": doc["requirements"]}), [])
        self.assertTrue(any(u["path"] == "/api/users" for u in doc["undeclared_routes"]))


class TestFixPrompts(unittest.TestCase):
    def test_wording_only_invariant_preserves_all_other_fields(self) -> None:
        original = {
            "status": "completed",
            "findings": [
                {
                    "id": "VG-001",
                    "category": "Broken Object Level Authorization (BOLA / IDOR)",
                    "severity": "high",
                    "status": "confirmed",
                    "title": "Cross-user read allowed on GET /api/notes/:id",
                    "description": "User B read User A's note.",
                    "location": "GET /api/notes/:id",
                    "evidence": {"steps_to_reproduce": ["User B calls GET /api/notes/1"], "screenshot": None},
                    "fix_prompt": "",
                }
            ],
        }
        updated = populate_fix_prompts(original, use_llm=False)
        self.assertEqual(original["findings"][0]["fix_prompt"], "")  # input not mutated
        out_f = updated["findings"][0]
        self.assertTrue(out_f["fix_prompt"])
        self.assertIn("ownership", out_f["fix_prompt"].lower())
        for key in ("id", "category", "severity", "status", "title", "description", "location", "evidence"):
            self.assertEqual(out_f[key], original["findings"][0][key])


class TestRetestAndRegression(unittest.TestCase):
    def test_compare_runs_detects_fixes_and_regressions(self) -> None:
        before = build_run_snapshot(
            run_id="before_1",
            label="before",
            requirement_results={
                "scenarios": [
                    {"scenario_id": "SCN-1", "requirement_id": "REQ-1", "title": "Create", "status": "passed"},
                    {"scenario_id": "SCN-2", "requirement_id": "REQ-2", "title": "Search", "status": "failed"},
                    {"scenario_id": "SCN-3", "requirement_id": "REQ-3", "title": "Edit", "status": "failed"},
                ]
            },
            security_report={
                "findings": [
                    {
                        "id": "VG-001",
                        "category": "BOLA",
                        "severity": "high",
                        "status": "confirmed",
                        "title": "Read IDOR",
                        "location": "GET /api/notes/:id",
                    }
                ]
            },
        )
        after = build_run_snapshot(
            run_id="after_1",
            label="after",
            requirement_results={
                "scenarios": [
                    {"scenario_id": "SCN-1", "requirement_id": "REQ-1", "title": "Create", "status": "failed"},
                    {"scenario_id": "SCN-2", "requirement_id": "REQ-2", "title": "Search", "status": "passed"},
                    {"scenario_id": "SCN-3", "requirement_id": "REQ-3", "title": "Edit", "status": "failed"},
                ]
            },
            security_report={
                "findings": [
                    {
                        "id": "VG-001",
                        "category": "Missing Authentication",
                        "severity": "critical",
                        "status": "confirmed",
                        "title": "Missing auth on /api/notes",
                        "location": "GET /api/notes",
                    }
                ]
            },
        )
        diff = compare_runs(before, after)
        self.assertTrue(diff["has_regressions"])
        self.assertEqual(diff["regression_count"], 2)  # SCN-1 + new Missing Auth
        self.assertEqual([x["scenario_id"] for x in diff["requirements"]["fixed"]], ["SCN-2"])
        self.assertEqual([x["scenario_id"] for x in diff["requirements"]["regressed"]], ["SCN-1"])
        self.assertEqual([x["location"] for x in diff["security"]["fixed"]], ["GET /api/notes/:id"])
        self.assertEqual([x["location"] for x in diff["security"]["regressed"]], ["GET /api/notes"])
        self.assertEqual(diff["metrics"]["originally_failed"], 3)
        self.assertEqual(diff["metrics"]["fixed"], 2)
        self.assertAlmostEqual(diff["metrics"]["fix_rate"], round(2 / 3, 4))


class TestPlaywrightRunner(unittest.TestCase):
    def test_distinguishes_failed_vs_could_not_test_and_captures_screenshot(self) -> None:
        server = HTTPServer(("127.0.0.1", 0), _MockAppHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            handoff = {"app_url": f"http://127.0.0.1:{port}", "users": [], "routes": []}
            reqs = {
                "requirements": [
                    {
                        "id": "REQ-001",
                        "title": "Health passes",
                        "priority": "medium",
                        "related_routes": ["GET /health"],
                        "scenarios": [
                            {
                                "id": "SCN-PASS",
                                "title": "Health ok",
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
                                "expected_result": "200 ok",
                            }
                        ],
                    },
                    {
                        "id": "REQ-002",
                        "title": "Missing text fails with screenshot",
                        "priority": "high",
                        "related_routes": ["GET /app"],
                        "scenarios": [
                            {
                                "id": "SCN-FAIL",
                                "title": "Banner text present",
                                "type": "ui",
                                "user": "none",
                                "steps": [
                                    {"action": "goto", "path": "/app"},
                                    {"action": "expect_text", "value": "This text does not exist"},
                                ],
                                "expected_result": "Banner text visible",
                            }
                        ],
                    },
                    {
                        "id": "REQ-003",
                        "title": "Missing button is could_not_test",
                        "priority": "low",
                        "related_routes": ["GET /app"],
                        "scenarios": [
                            {
                                "id": "SCN-UNTESTED",
                                "title": "Click nonexistent button",
                                "type": "ui",
                                "user": "none",
                                "steps": [
                                    {"action": "goto", "path": "/app"},
                                    {"action": "click", "target": "css=[data-testid='does-not-exist']"},
                                ],
                                "expected_result": "Button clicked",
                            }
                        ],
                    },
                ],
                "undeclared_routes": [],
            }
            with tempfile.TemporaryDirectory() as tmp:
                res = run_requirements(handoff, reqs, out_dir=tmp, retries=0, timeout_ms=1200)
                self.assertEqual(res["counts"]["passed"], 1)
                self.assertEqual(res["counts"]["failed"], 1)
                self.assertEqual(res["counts"]["could_not_test"], 1)
                self.assertEqual(res["pass_rate"], 0.5)
                self.assertEqual(len(res["findings"]), 1)
                shot = res["findings"][0]["evidence"]["screenshot"]
                self.assertIsNotNone(shot)
                self.assertTrue(Path(shot).is_file())
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
