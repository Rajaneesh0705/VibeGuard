"""API tests for api/main.py with pipeline and git clone mocked."""

import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

import api.main as api_main


class TestVibeGuardAPI(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self._orig_jobs_root = api_main.JOBS_ROOT
        api_main.JOBS_ROOT = Path(self._tmp.name)
        self.client = TestClient(api_main.app)

    def tearDown(self) -> None:
        api_main.JOBS_ROOT = self._orig_jobs_root
        self._tmp.cleanup()

    def test_rejects_non_github_url(self) -> None:
        resp = self.client.post(
            "/jobs",
            json={"repo_url": "http://example.com/evil/repo", "prompt": "build a notes app"},
        )
        self.assertEqual(resp.status_code, 400)
        self.assertIn("https://github.com/", resp.json()["detail"])

    def test_create_job_status_report_and_files(self) -> None:
        def fake_clone(url: str, dest: Path) -> None:
            dest.mkdir(parents=True, exist_ok=True)

        def fake_run_job(repo_path, prompt_text, out_dir, on_progress=None):
            if on_progress:
                on_progress("static", "Running static scan")
            out = Path(out_dir)
            (out / "evidence.txt").write_text("evidence-ok", encoding="utf-8")
            report = {
                "verdict": "READY",
                "reasons": ["All security checks and requirements passed"],
                "stage_statuses": {"static": "passed", "sandbox": "passed", "verifier": "passed"},
                "findings": [],
                "errors": [],
            }
            (out / "report.json").write_text(json.dumps(report), encoding="utf-8")
            return report

        with (
            patch("api.main._clone_repo", side_effect=fake_clone),
            patch("api.main.run_job", side_effect=fake_run_job),
        ):
            resp = self.client.post(
                "/jobs",
                json={"repo_url": "https://github.com/octocat/Hello-World", "prompt": "notes app"},
            )
            self.assertEqual(resp.status_code, 200)
            job_id = resp.json()["job_id"]

            # Wait briefly for background worker
            for _ in range(20):
                st = self.client.get(f"/jobs/{job_id}").json()
                if st["status"] in ("completed", "failed"):
                    break
                time.sleep(0.05)

            self.assertEqual(st["status"], "completed")
            self.assertEqual(st["current_stage"], "done")

            rep = self.client.get(f"/jobs/{job_id}/report")
            self.assertEqual(rep.status_code, 200)
            self.assertEqual(rep.json()["verdict"], "READY")

            f_ok = self.client.get(f"/jobs/{job_id}/files/evidence.txt")
            self.assertEqual(f_ok.status_code, 200)
            self.assertEqual(f_ok.text, "evidence-ok")

            f_escape = self.client.get(f"/jobs/{job_id}/files/../status.json")
            self.assertEqual(f_escape.status_code, 404)

    def test_clone_failure_marks_job_failed(self) -> None:
        with patch("api.main._clone_repo", side_effect=RuntimeError("Repository clone failed: 404")):
            resp = self.client.post(
                "/jobs",
                json={"repo_url": "https://github.com/octocat/missing-repo", "prompt": "notes app"},
            )
            self.assertEqual(resp.status_code, 200)
            job_id = resp.json()["job_id"]

            for _ in range(20):
                st = self.client.get(f"/jobs/{job_id}").json()
                if st["status"] == "failed":
                    break
                time.sleep(0.05)

            self.assertEqual(st["status"], "failed")
            self.assertIn("Repository clone failed", st["error"])

    def test_retest_endpoint_calls_run_retest(self) -> None:
        job_id = "job123"
        job_dir = api_main.JOBS_ROOT / job_id
        (job_dir / "repo").mkdir(parents=True)
        (job_dir / "runs").mkdir(parents=True)
        (job_dir / "status.json").write_text(json.dumps({"job_id": job_id, "status": "completed"}), encoding="utf-8")
        (job_dir / "requirements.json").write_text(json.dumps({"requirements": []}), encoding="utf-8")
        (job_dir / "runs" / "before_1.json").write_text(json.dumps({"label": "before"}), encoding="utf-8")

        fake_comparison = {"has_regressions": False, "regression_count": 0, "metrics": {"fix_rate": 1.0}}
        with (
            patch("api.main.subprocess.run"),
            patch("api.main.run_retest", return_value=fake_comparison) as mock_retest,
        ):
            resp = self.client.post(f"/jobs/{job_id}/retest")
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.json(), fake_comparison)
            mock_retest.assert_called_once()


if __name__ == "__main__":
    unittest.main()
