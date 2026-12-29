"""Unit tests for deterministic verdict rules in platform_core.verdict."""

import unittest

from platform_core.verdict import compute_verdict


class TestVerdictRules(unittest.TestCase):
    def test_ready_when_all_pass(self) -> None:
        verdict, reasons = compute_verdict(
            findings=[],
            stage_statuses={"static": "passed", "sandbox": "passed", "verifier": "passed"},
            sandbox_report={"stage_statuses": {"boot": "passed"}},
            verifier_report={"counts": {"passed": 3, "failed": 0, "could_not_test": 0}},
        )
        self.assertEqual(verdict, "READY")
        self.assertTrue(reasons)

    def test_suspected_findings_do_not_trigger_not_ready(self) -> None:
        verdict, _ = compute_verdict(
            findings=[
                {
                    "category": "SQL Injection",
                    "status": "suspected",
                    "title": "Possible SQLi",
                    "location": "db.js:10",
                }
            ],
            stage_statuses={"static": "passed", "sandbox": "passed", "verifier": "passed"},
        )
        self.assertEqual(verdict, "READY")

    def test_not_ready_on_confirmed_cross_user_access(self) -> None:
        verdict, reasons = compute_verdict(
            findings=[
                {
                    "category": "Broken Object Level Authorization (BOLA / IDOR)",
                    "status": "confirmed",
                    "title": "Cross-user read allowed",
                    "location": "GET /api/notes/:id",
                }
            ],
            stage_statuses={"static": "passed", "sandbox": "passed", "verifier": "passed"},
        )
        self.assertEqual(verdict, "NOT READY")
        self.assertTrue(any("cross-user" in r.lower() for r in reasons))

    def test_not_ready_on_confirmed_exposed_secret(self) -> None:
        verdict, reasons = compute_verdict(
            findings=[
                {
                    "category": "Exposed Secret",
                    "status": "confirmed",
                    "title": "JWT_SECRET committed in .env",
                    "location": ".env:1",
                }
            ],
            stage_statuses={"static": "passed", "sandbox": "passed", "verifier": "passed"},
        )
        self.assertEqual(verdict, "NOT READY")
        self.assertTrue(any("secret" in r.lower() for r in reasons))

    def test_not_ready_on_confirmed_missing_auth(self) -> None:
        verdict, reasons = compute_verdict(
            findings=[
                {
                    "category": "Missing Authentication",
                    "status": "confirmed",
                    "title": "Unauthenticated access to /api/admin",
                    "location": "GET /api/admin",
                }
            ],
            stage_statuses={"static": "passed", "sandbox": "passed", "verifier": "passed"},
        )
        self.assertEqual(verdict, "NOT READY")
        self.assertTrue(any("authentication" in r.lower() for r in reasons))

    def test_not_ready_on_confirmed_injection(self) -> None:
        verdict, reasons = compute_verdict(
            findings=[
                {
                    "category": "SQL Injection",
                    "status": "confirmed",
                    "title": "SQL injection in search",
                    "location": "GET /api/notes",
                }
            ],
            stage_statuses={"static": "passed", "sandbox": "passed", "verifier": "passed"},
        )
        self.assertEqual(verdict, "NOT READY")
        self.assertTrue(any("injection" in r.lower() for r in reasons))

    def test_not_ready_on_failed_requirement(self) -> None:
        verdict, reasons = compute_verdict(
            findings=[],
            stage_statuses={"static": "passed", "sandbox": "passed", "verifier": "passed"},
            verifier_report={"counts": {"passed": 2, "failed": 1, "could_not_test": 0}},
        )
        self.assertEqual(verdict, "NOT READY")
        self.assertTrue(any("requirement" in r.lower() for r in reasons))

    def test_incomplete_when_app_did_not_boot(self) -> None:
        verdict, reasons = compute_verdict(
            findings=[],
            stage_statuses={"static": "passed", "sandbox": "failed", "verifier": "skipped"},
            sandbox_report={"stage_statuses": {"boot": "failed"}},
        )
        self.assertEqual(verdict, "INCOMPLETE")
        self.assertTrue(any("boot" in r.lower() for r in reasons))

    def test_incomplete_when_stage_failed(self) -> None:
        verdict, reasons = compute_verdict(
            findings=[],
            stage_statuses={"static": "failed", "sandbox": "passed", "verifier": "passed"},
        )
        self.assertEqual(verdict, "INCOMPLETE")
        self.assertTrue(any("static" in r.lower() and "failed" in r.lower() for r in reasons))

    def test_incomplete_when_requirements_could_not_be_tested(self) -> None:
        verdict, reasons = compute_verdict(
            findings=[],
            stage_statuses={"static": "passed", "sandbox": "passed", "verifier": "passed"},
            verifier_report={"counts": {"passed": 1, "failed": 0, "could_not_test": 2}},
        )
        self.assertEqual(verdict, "INCOMPLETE")
        self.assertTrue(any("could not be tested" in r.lower() for r in reasons))


if __name__ == "__main__":
    unittest.main()
