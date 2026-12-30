"""FastAPI server for VibeGuard jobs, reports, evidence files, and retests."""

from __future__ import annotations

import json
import re
import subprocess
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel

from platform_core.pipeline import _merge_findings, run_job
from platform_core.verdict import compute_verdict
from verifier.fix_prompts import populate_fix_prompts
from verifier.retest import run_retest

GITHUB_URL_RE = re.compile(r"^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:\.git)?/?$")
JOBS_ROOT = Path("output/jobs")

app = FastAPI(title="VibeGuard API")
_executor = ThreadPoolExecutor(max_workers=1)


class CreateJobRequest(BaseModel):
    repo_url: str
    prompt: str


class RetestRequest(BaseModel):
    repo_url: str | None = None


def _job_dir(job_id: str) -> Path:
    if not re.fullmatch(r"[A-Za-z0-9_-]+", job_id):
        raise HTTPException(status_code=400, detail="Invalid job ID")
    return JOBS_ROOT / job_id


def _read_status(job_dir: Path) -> dict[str, Any]:
    status_file = job_dir / "status.json"
    if not status_file.is_file():
        raise HTTPException(status_code=404, detail="Job not found")
    return json.loads(status_file.read_text(encoding="utf-8"))


def _write_status(job_dir: Path, data: dict[str, Any]) -> None:
    (job_dir / "status.json").write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def _validate_github_url(url: str) -> str:
    cleaned = url.strip()
    if not GITHUB_URL_RE.match(cleaned):
        raise HTTPException(
            status_code=400,
            detail="Invalid repository URL: only https://github.com/<owner>/<repo> URLs are accepted.",
        )
    return cleaned


def _clone_repo(repo_url: str, dest: Path) -> None:
    try:
        proc = subprocess.run(
            ["git", "clone", "--depth", "1", repo_url, str(dest)],
            capture_output=True,
            text=True,
            timeout=120,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"Repository clone timed out after 120s: {repo_url}") from exc
    except OSError as exc:
        raise RuntimeError(f"Repository clone failed: {exc}") from exc

    if proc.returncode != 0:
        msg = (proc.stderr or proc.stdout or "").strip()
        raise RuntimeError(f"Repository clone failed: {msg or f'exit code {proc.returncode}'}")


def _execute_job(job_id: str, repo_url: str, prompt_text: str) -> None:
    job_dir = JOBS_ROOT / job_id
    repo_dir = job_dir / "repo"

    def on_progress(stage: str, message: str) -> None:
        status_data = _read_status(job_dir)
        status_data["current_stage"] = stage
        status_data["message"] = message
        _write_status(job_dir, status_data)

    try:
        on_progress("clone", f"Cloning {repo_url}...")
        _clone_repo(repo_url, repo_dir)

        report = run_job(repo_dir, prompt_text, out_dir=job_dir, on_progress=on_progress)
        status_data = _read_status(job_dir)
        status_data["status"] = "completed"
        status_data["current_stage"] = "done"
        status_data["verdict"] = report.get("verdict")
        if report.get("errors"):
            status_data["errors"] = report["errors"]
        _write_status(job_dir, status_data)
    except Exception as exc:
        status_data = _read_status(job_dir)
        status_data["status"] = "failed"
        status_data["error"] = str(exc)
        _write_status(job_dir, status_data)


@app.post("/jobs")
def create_job(req: CreateJobRequest) -> dict[str, Any]:
    repo_url = _validate_github_url(req.repo_url)
    job_id = uuid.uuid4().hex[:12]
    job_dir = JOBS_ROOT / job_id
    job_dir.mkdir(parents=True, exist_ok=True)

    _write_status(
        job_dir,
        {
            "job_id": job_id,
            "repo_url": repo_url,
            "status": "queued",
            "current_stage": "queued",
            "message": "Job queued",
            "error": None,
        },
    )
    (job_dir / "prompt.txt").write_text(req.prompt, encoding="utf-8")
    _executor.submit(_execute_job, job_id, repo_url, req.prompt)
    return {"job_id": job_id, "status": "queued"}


@app.get("/jobs/{job_id}")
def get_job_status(job_id: str) -> dict[str, Any]:
    return _read_status(_job_dir(job_id))


@app.get("/jobs/{job_id}/report")
def get_job_report(job_id: str) -> dict[str, Any]:
    job_dir = _job_dir(job_id)
    status_data = _read_status(job_dir)
    report_file = job_dir / "report.json"
    if not report_file.is_file():
        if status_data.get("status") == "failed":
            raise HTTPException(status_code=500, detail=status_data.get("error") or "Job failed")
        raise HTTPException(status_code=409, detail="Report not ready yet")
    report = json.loads(report_file.read_text(encoding="utf-8"))
    return {"verdict": report.get("verdict"), "reasons": report.get("reasons"), "report": report}


@app.get("/jobs/{job_id}/files/{file_path:path}")
def get_job_file(job_id: str, file_path: str) -> FileResponse:
    job_dir = _job_dir(job_id).resolve()
    if not job_dir.is_dir():
        raise HTTPException(status_code=404, detail="Job not found")
    target = (job_dir / file_path).resolve()
    if not target.is_relative_to(job_dir) or not target.is_file():
        raise HTTPException(status_code=404, detail="File not found")
    return FileResponse(target)


@app.post("/jobs/{job_id}/retest")
def retest_job(job_id: str, req: RetestRequest | None = None) -> dict[str, Any]:
    job_dir = _job_dir(job_id)
    status_data = _read_status(job_dir)
    reqs_file = job_dir / "requirements.json"
    runs_dir = job_dir / "runs"
    before_files = sorted(runs_dir.glob("before_*.json")) if runs_dir.is_dir() else []
    if not reqs_file.is_file() or not before_files:
        raise HTTPException(status_code=409, detail="Baseline run not available for retest")

    repo_dir = job_dir / "repo"
    if req and req.repo_url:
        repo_url = _validate_github_url(req.repo_url)
        retest_repo = job_dir / "retest_repo"
        if retest_repo.exists():
            import shutil
            shutil.rmtree(retest_repo)
        try:
            _clone_repo(repo_url, retest_repo)
        except RuntimeError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        repo_dir = retest_repo
    elif repo_dir.is_dir():
        subprocess.run(["git", "-C", str(repo_dir), "pull", "--ff-only"], capture_output=True, text=True, timeout=60)
    else:
        raise HTTPException(status_code=404, detail="Job repository not found")

    try:
        before_snapshot = json.loads(before_files[-1].read_text(encoding="utf-8"))
        requirements_doc = json.loads(reqs_file.read_text(encoding="utf-8"))
        static_file = job_dir / "static_findings.json"
        static_report = (
            json.loads(static_file.read_text(encoding="utf-8"))
            if static_file.is_file()
            else None
        )
        retest_out = job_dir / "retest"
        comparison = run_retest(
            before_snapshot,
            requirements_doc,
            repo_path=repo_dir,
            with_sandbox=True,
            static_report=static_report,
            out_dir=retest_out,
        )
        sandbox_file = retest_out / "retest_sandbox" / "findings.json"
        req_res_file = retest_out / "retest_requirements" / "requirement_results.json"
        after_sec = (
            json.loads(sandbox_file.read_text(encoding="utf-8"))
            if sandbox_file.is_file()
            else {}
        )
        after_reqs = (
            json.loads(req_res_file.read_text(encoding="utf-8"))
            if req_res_file.is_file()
            else {}
        )
        after_static = static_report or {}
        if not after_sec and not after_reqs:
            after_path = comparison.get("after_run_path")
            if after_path and Path(after_path).is_file():
                after_snap = json.loads(Path(after_path).read_text(encoding="utf-8"))
                after_sec = after_snap.get("security") or {}
                after_reqs = after_snap.get("requirements") or {}
        after_findings = _merge_findings(after_static, after_sec, after_reqs)
        if after_findings:
            after_findings = populate_fix_prompts({"findings": after_findings}).get("findings", after_findings)
        after_stages = {
            "static": "failed" if after_static.get("status") == "failed" else "passed",
            "sandbox": "failed" if after_sec.get("status") == "failed" else "passed",
            "verifier": "passed",
        }
        after_verdict, after_reasons = compute_verdict(
            after_findings,
            after_stages,
            sandbox_report=after_sec,
            verifier_report=after_reqs,
        )
        comparison["verdict"] = after_verdict
        comparison["reasons"] = after_reasons
        comparison["findings"] = after_findings
        return comparison
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Retest failed: {exc}") from exc


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("api.main:app", host="127.0.0.1", port=8000)
