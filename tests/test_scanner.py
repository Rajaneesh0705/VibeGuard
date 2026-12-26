"""Smoke and unit tests for VibeGuard Stream A scanner."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from scanner.deps import collect_dependencies, detect_typosquat, scan_dependencies
from scanner.scan import scan
from scanner.static import scan_static


class TestTyposquatDetection(unittest.TestCase):
    def test_detects_swapped_chars(self) -> None:
        match = detect_typosquat("lodahs", "npm")
        self.assertIsNotNone(match)
        self.assertEqual(match[0], "lodash")

    def test_detects_missing_char(self) -> None:
        match = detect_typosquat("expres", "npm")
        self.assertIsNotNone(match)
        self.assertEqual(match[0], "express")

    def test_detects_extra_suffix(self) -> None:
        match = detect_typosquat("requests-official", "PyPI")
        self.assertIsNotNone(match)
        self.assertEqual(match[0], "requests")

    def test_ignores_legitimate_packages(self) -> None:
        for pkg in ("express", "lodash", "react", "react-dom", "bcryptjs", "jsonwebtoken", "better-sqlite3"):
            self.assertIsNone(detect_typosquat(pkg, "npm"), f"false positive on {pkg}")
        for pkg in ("requests", "fastapi", "flask", "django", "pydantic", "pytest"):
            self.assertIsNone(detect_typosquat(pkg, "PyPI"), f"false positive on {pkg}")


class TestDependencyParsing(unittest.TestCase):
    def test_parses_requirements_and_package_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "package.json").write_text(
                json.dumps({"dependencies": {"express": "4.17.1", "lodahs": "4.17.20"}}),
                encoding="utf-8",
            )
            (root / "requirements.txt").write_text(
                "# comment\nrequests==2.25.0\nreqeusts==1.0.0 ; python_version >= '3.8'\n",
                encoding="utf-8",
            )
            deps, manifests = collect_dependencies(root)
            self.assertEqual(manifests, ["package.json", "requirements.txt"])
            names = {(d.ecosystem, d.name, d.version) for d in deps}
            self.assertIn(("npm", "express", "4.17.1"), names)
            self.assertIn(("npm", "lodahs", "4.17.20"), names)
            self.assertIn(("PyPI", "requests", "2.25.0"), names)
            self.assertIn(("PyPI", "reqeusts", "1.0.0"), names)


class TestStaticAndUnifiedScan(unittest.TestCase):
    def test_detects_python_db_rules_and_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "requirements.txt").write_text("reqeusts==1.0.0\n", encoding="utf-8")
            (root / "app.py").write_text(
                'import subprocess\n'
                'API_KEY = "sk-1234567890abcdefghijklmnop"\n'
                'def run(cmd):\n'
                '    return subprocess.call(cmd, shell=True)\n'
                'def query(cursor, user_id):\n'
                '    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")\n',
                encoding="utf-8",
            )
            (root / "schema.sql").write_text(
                "ALTER TABLE notes DISABLE ROW LEVEL SECURITY;\n"
                "CREATE POLICY p_open ON notes FOR SELECT USING (true);\n",
                encoding="utf-8",
            )
            (root / "firestore.rules").write_text(
                "rules_version = '2';\nservice cloud.firestore {\n  match /databases/{d}/documents {\n    allow read, write: if true;\n  }\n}\n",
                encoding="utf-8",
            )
            (root / "database.rules.json").write_text('{"rules": {".read": true, ".write": false}}\n', encoding="utf-8")
            (root / ".env").write_text("JWT_SECRET=super_real_secret_value_123\n", encoding="utf-8")

            report = scan(root, out_dir=root / "out", offline=True)
            self.assertIn(report["status"], ("completed", "partial"))
            categories = {f["category"] for f in report["findings"]}
            self.assertIn("Suspicious Dependency / Typosquat", categories)
            self.assertIn("Hardcoded Secret", categories)
            self.assertIn("SQL Injection", categories)
            self.assertIn("Open Database Rule", categories)
            self.assertIn("Exposed Secret", categories)
            self.assertTrue(any(f["evidence"]["source"] == "bandit" for f in report["findings"]))
            # Ensure secret value is redacted in evidence snippets
            all_json = json.dumps(report["findings"])
            self.assertNotIn("super_real_secret_value_123", all_json)
            self.assertNotIn("sk-1234567890abcdefghijklmnop", all_json)

    def test_js_secret_variants_and_protected_router(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "server.js").write_text(
                "const express = require('express');\n"
                "const app = express();\n"
                "const JWT_SECRET = 'change-me';\n"
                "const REAL_SECRET = 'super_hardcoded_secret_987654';\n"
                "const AWS_KEY = 'AKIA1234567890ABCDEF';\n"
                "app.get('/health', (req, res) => res.json({ok:true}));\n"
                "app.get('/api/users', (req, res) => res.json([]));\n"
                "app.get('/api/private', requireAuth, (req, res) => res.json([]));\n"
                "const router = express.Router();\n"
                "app.use('/api/protected', requireAuth, router);\n"
                "router.get('/secret-data', (req, res) => res.json({ok:true}));\n",
                encoding="utf-8",
            )
            res = scan_static(root)
            findings = res["findings"]
            self.assertFalse(any(":3" in f["location"] and "Secret" in f["category"] for f in findings))
            self.assertTrue(any(":4" in f["location"] and "Secret" in f["category"] for f in findings))
            self.assertTrue(any(":5" in f["location"] and "Secret" in f["category"] for f in findings))
            self.assertFalse(any(":6" in f["location"] and f["category"] == "Missing Authentication" for f in findings))
            self.assertTrue(any(":7" in f["location"] and f["category"] == "Missing Authentication" for f in findings))
            self.assertFalse(any(":8" in f["location"] and f["category"] == "Missing Authentication" for f in findings))
            self.assertFalse(any(":11" in f["location"] and f["category"] == "Missing Authentication" for f in findings))

    def test_empty_and_malformed_manifests(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            empty = scan(root, out_dir=root / "out", offline=True)
            self.assertEqual(empty["status"], "completed")
            self.assertEqual(empty["counts"]["total_findings"], 0)
            (root / "package.json").write_text("{bad json", encoding="utf-8")
            (root / "package-lock.json").write_text(
                json.dumps({"lockfileVersion": 1, "dependencies": {"lodash": {"version": "4.17.20"}, "@types/node": {"version": "20.0.0"}}}),
                encoding="utf-8",
            )
            deps = scan_dependencies(root, offline=True)
            self.assertEqual(deps["dependency_count"], 2)


if __name__ == "__main__":
    unittest.main()
