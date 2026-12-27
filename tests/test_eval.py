"""Unit tests for VibeGuard Stream A evaluation harness (eval/)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from eval.baseline_llm import _extract_json_object, normalize_baseline_findings
from eval.metrics import aggregate_metrics, score_planted_bugs
from eval.run_eval import run_evaluation


class TestMetrics(unittest.TestCase):
    def test_score_planted_bugs_found_missed_and_false_alarms(self) -> None:
        planted = [
            {
                "id": "BUG-1",
                "category_keywords": ["sql injection"],
                "location_contains": "index.js:90",
                "title_keywords": ["sql"],
            },
            {
                "id": "BUG-2",
                "category_keywords": ["authentication"],
                "location_contains": "/api/users",
            },
        ]
        findings = [
            {
                "id": "SA-001",
                "category": "SQL Injection",
                "severity": "high",
                "status": "suspected",
                "title": "SQL query built with template literal interpolation",
                "description": "Unsafe SQL query",
                "location": "server/index.js:90",
                "evidence": {"source": "semgrep"},
            },
            {
                "id": "SA-002",
                "category": "Cross-Site Scripting (XSS)",
                "severity": "medium",
                "status": "suspected",
                "title": "Possible XSS",
                "description": "Unsafe render",
                "location": "client/App.jsx:10",
                "evidence": {"source": "semgrep"},
            },
            {
                "id": "DEP-001",
                "category": "Vulnerable Dependency (CVE)",
                "severity": "high",
                "status": "confirmed",
                "title": "vite@6.2.0 affected by CVE-2026-0001",
                "description": "CVE",
                "location": "package.json:vite@6.2.0",
                "evidence": {"source": "deps"},
            },
        ]
        score = score_planted_bugs(findings, planted, ignore_dep_findings_for_fp=True)
        self.assertEqual(score["found"], ["BUG-1"])
        self.assertEqual(score["missed"], ["BUG-2"])
        self.assertEqual(score["false_alarm_count"], 1)
        self.assertEqual(score["precision"], 0.5)
        self.assertEqual(score["recall"], 0.5)

    def test_aggregate_metrics_computes_four_headline_rates(self) -> None:
        apps = [
            {
                "app_id": "a1",
                "boot_status": "passed",
                "requirement_pass_rate": 1.0,
                "findings": [{"status": "confirmed", "category": "Vulnerable Dependency (CVE)", "evidence": {"source": "deps"}}],
                "planted_bug_score": {"total_planted": 1, "found_count": 1, "missed_count": 0, "false_alarm_count": 0},
            },
            {
                "app_id": "a2",
                "boot_status": "failed",
                "requirement_pass_rate": 0.5,
                "findings": [],
                "planted_bug_score": {"total_planted": 1, "found_count": 0, "missed_count": 1, "false_alarm_count": 0},
            },
        ]
        agg = aggregate_metrics(apps, system_name="VibeGuard")
        self.assertEqual(agg["boot_rate"], 0.5)
        self.assertEqual(agg["confirmed_vulnerability_rate"], 0.5)
        self.assertEqual(agg["suspicious_dependency_rate"], 0.5)
        self.assertEqual(agg["requirement_pass_rate"], 0.75)
        self.assertEqual(agg["planted_bugs"]["recall"], 0.5)
        self.assertEqual(agg["planted_bugs"]["precision"], 1.0)


class TestBaselineAndRunner(unittest.TestCase):
    def test_extract_and_normalize_llm_json(self) -> None:
        raw = '```json\n{"findings": [{"category": "SQL Injection", "severity": "HIGH", "title": "SQLi", "location": "server/index.js:90"}]}\n```'
        parsed = _extract_json_object(raw)
        norm = normalize_baseline_findings(parsed["findings"])
        self.assertEqual(len(norm), 1)
        self.assertEqual(norm[0]["status"], "suspected")
        self.assertEqual(norm[0]["severity"], "high")
        self.assertEqual(norm[0]["evidence"]["source"], "llm_baseline")

    def test_run_eval_offline_and_markdown(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "results"
            bl_dir = Path(tmp) / "bl"
            bl_dir.mkdir()
            (bl_dir / "vuln-app.json").write_text(
                json.dumps({"findings": [{"category": "SQL Injection", "severity": "high", "title": "SQL injection on notes", "location": "server/index.js:90"}]}),
                encoding="utf-8",
            )
            req_file = Path(tmp) / "reqs.json"
            req_file.write_text(json.dumps({"vuln-app": 0.9}), encoding="utf-8")

            summary = run_evaluation(
                ground_truth_path=Path("benchmark/ground_truth.json"),
                out_dir=out,
                with_sandbox=False,
                offline=True,
                baseline_dir=bl_dir,
                requirements_file=req_file,
                app_filter={"vuln-app"},
            )
            self.assertEqual(summary["vibeguard"]["total_apps"], 1)
            self.assertEqual(summary["vibeguard"]["requirement_pass_rate"], 0.9)
            self.assertEqual(summary["vibeguard"]["planted_bugs"]["found"], 2)
            self.assertEqual(summary["baseline_llm"]["planted_bugs"]["found"], 1)
            self.assertTrue((out / "RESULTS.md").is_file())
            self.assertIn("Plain LLM Baseline", (out / "RESULTS.md").read_text(encoding="utf-8"))

    def test_handles_missing_app_bad_baseline_and_bool_rates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            gt = root / "gt.json"
            gt.write_text(
                json.dumps({
                    "apps": [
                        {"app_id": "ghost", "path": str(root / "no_such_app"), "tool": "test", "planted_bugs": []},
                        {"app_id": "vuln-app", "path": "samples/vuln-app", "tool": "test", "planted_bugs": []},
                    ]
                }),
                encoding="utf-8",
            )
            bl = root / "bl"
            bl.mkdir()
            (bl / "vuln-app.json").write_text("{corrupt json", encoding="utf-8")
            req = root / "reqs.json"
            req.write_text(json.dumps({"vuln-app": True, "ghost": 0.5}), encoding="utf-8")

            summary = run_evaluation(
                ground_truth_path=gt,
                out_dir=root / "out",
                offline=True,
                baseline_dir=bl,
                requirements_file=req,
            )
            self.assertEqual(summary["vibeguard"]["requirement_pass_rate"], 0.5)
            raw = json.loads((root / "out" / "raw_results.json").read_text(encoding="utf-8"))
            ghost_entry = next(a for a in raw["per_app_vibeguard"] if a["app_id"] == "ghost")
            self.assertEqual(ghost_entry["boot_status"], "missing")
            vuln_bl = next(a for a in raw["per_app_baseline"] if a["app_id"] == "vuln-app")
            self.assertEqual(vuln_bl["llm_status"], "failed")

    def test_fenced_baseline_sequential_ids_and_rate_bounds(self) -> None:
        from eval.baseline_llm import load_saved_baseline
        from eval.run_eval import _is_valid_rate

        self.assertTrue(_is_valid_rate(0.0))
        self.assertTrue(_is_valid_rate(1.0))
        self.assertTrue(_is_valid_rate(0.75))
        self.assertFalse(_is_valid_rate(True))
        self.assertFalse(_is_valid_rate(-0.1))
        self.assertFalse(_is_valid_rate(1.5))
        self.assertFalse(_is_valid_rate(float("nan")))
        self.assertFalse(_is_valid_rate(float("inf")))

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "fenced.json"
            p.write_text(
                '```json\n{"findings": ["bad", null, {"title": "Valid Bug", "severity": "high"}]}\n```',
                encoding="utf-8",
            )
            loaded = load_saved_baseline(p)
            self.assertEqual(len(loaded), 1)
            self.assertEqual(loaded[0]["id"], "LLM-001")
            self.assertEqual(loaded[0]["title"], "Valid Bug")


if __name__ == "__main__":
    unittest.main()
