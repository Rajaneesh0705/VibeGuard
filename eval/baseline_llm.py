"""Plain LLM code-review baseline runner for comparing against VibeGuard (A4)."""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from scanner.common import iter_repo_files, normalize_severity, relative_posix

REVIEW_EXTENSIONS = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".py", ".sql", ".rules"}
REVIEW_FILENAMES = {"package.json", "requirements.txt", ".env", "database.rules.json"}
MAX_CHARS_PER_FILE = 12_000
MAX_TOTAL_CHARS = 80_000

REVIEW_PROMPT = """You are performing a plain security code review of the application files below.
Return ONLY valid JSON with this exact shape:
{
  "findings": [
    {
      "category": "string (e.g. Broken Object Level Authorization (BOLA / IDOR), SQL Injection, Missing Authentication, Hardcoded Secret, Suspicious Dependency / Typosquat, Vulnerable Dependency (CVE))",
      "severity": "critical|high|medium|low",
      "status": "suspected",
      "title": "short summary",
      "description": "brief explanation",
      "location": "file path with line or endpoint or package@version"
    }
  ]
}
If you find no issues, return {"findings": []}. Do not include markdown fences or extra commentary.

Application files:
"""


def collect_app_bundle(repo_path: Path) -> str:
    """Concatenate relevant app source and manifest files for a single plain LLM review prompt."""
    chunks: list[str] = []
    total = 0

    candidates: list[Path] = []
    for path in iter_repo_files(repo_path):
        if path.name in REVIEW_FILENAMES or path.suffix.lower() in REVIEW_EXTENSIONS:
            candidates.append(path)

    for path in candidates:
        if total >= MAX_TOTAL_CHARS:
            break
        rel = relative_posix(repo_path, path)
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if len(content) > MAX_CHARS_PER_FILE:
            content = content[:MAX_CHARS_PER_FILE] + "\n... [truncated]"
        block = f"\n=== FILE: {rel} ===\n{content}\n"
        if total + len(block) > MAX_TOTAL_CHARS:
            break
        chunks.append(block)
        total += len(block)
    return "".join(chunks)


def _extract_json_object(raw_text: str) -> dict[str, Any]:
    text = raw_text.strip()
    fence_match = re.search(r"```(?:json)?\s*(\{.*\})\s*```", text, re.DOTALL)
    if fence_match:
        text = fence_match.group(1)
    else:
        brace_start = text.find("{")
        brace_end = text.rfind("}")
        if brace_start != -1 and brace_end != -1 and brace_end > brace_start:
            text = text[brace_start : brace_end + 1]
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("Expected JSON object from LLM baseline")
    return data


def normalize_baseline_findings(raw_findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Normalize plain LLM review findings to VibeGuard's schema (always 'suspected')."""
    if not isinstance(raw_findings, list):
        return []
    out: list[dict[str, Any]] = []
    for item in raw_findings:
        if not isinstance(item, dict):
            continue
        out.append(
            {
                "id": f"LLM-{len(out) + 1:03d}",
                "category": str(item.get("category") or "General Security Issue"),
                "severity": normalize_severity(item.get("severity")),
                "status": "suspected",
                "title": str(item.get("title") or "LLM finding"),
                "description": str(item.get("description") or ""),
                "location": str(item.get("location") or ""),
                "evidence": {"source": "llm_baseline", "screenshot": None},
                "fix_prompt": "",
            }
        )
    return out


def load_saved_baseline(path: Path) -> list[dict[str, Any]]:
    """Load previously saved plain LLM code-review findings JSON (handles markdown fences)."""
    raw = path.read_text(encoding="utf-8")
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        data = _extract_json_object(raw)
    if isinstance(data, list):
        return normalize_baseline_findings(data)
    if isinstance(data, dict) and isinstance(data.get("findings"), list):
        return normalize_baseline_findings(data["findings"])
    return []


def _call_json_api(url: str, headers: dict[str, str], payload: dict[str, Any], timeout: float = 90.0) -> dict[str, Any]:
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", **headers},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def run_llm_baseline(repo_path: Path, *, provider: str | None = None) -> dict[str, Any]:
    """Run a plain LLM code review using whichever API key is set in environment variables."""
    prompt = REVIEW_PROMPT + collect_app_bundle(repo_path)

    openai_key = os.environ.get("OPENAI_API_KEY")
    anthropic_key = os.environ.get("ANTHROPIC_API_KEY")
    gemini_key = os.environ.get("GEMINI_API_KEY")

    chosen = provider
    if chosen is None:
        if gemini_key:
            chosen = "gemini"
        elif openai_key:
            chosen = "openai"
        elif anthropic_key:
            chosen = "anthropic"
        else:
            return {
                "status": "skipped",
                "provider": None,
                "findings": [],
                "error": "No LLM API key found (set GEMINI_API_KEY, OPENAI_API_KEY, or ANTHROPIC_API_KEY)",
            }

    try:
        if chosen == "openai" and openai_key:
            model = os.environ.get("OPENAI_MODEL", "gpt-4o-mini")
            resp = _call_json_api(
                "https://api.openai.com/v1/chat/completions",
                {"Authorization": f"Bearer {openai_key}"},
                {
                    "model": model,
                    "messages": [{"role": "user", "content": prompt}],
                    "temperature": 0,
                },
            )
            raw_text = resp["choices"][0]["message"]["content"]
        elif chosen == "anthropic" and anthropic_key:
            model = os.environ.get("ANTHROPIC_MODEL", "claude-3-5-sonnet-latest")
            resp = _call_json_api(
                "https://api.anthropic.com/v1/messages",
                {"x-api-key": anthropic_key, "anthropic-version": "2023-06-01"},
                {
                    "model": model,
                    "max_tokens": 2048,
                    "messages": [{"role": "user", "content": prompt}],
                },
            )
            raw_text = resp["content"][0]["text"]
        elif chosen == "gemini" and gemini_key:
            model = os.environ.get("GEMINI_MODEL", "gemini-2.0-flash")
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={gemini_key}"
            resp = _call_json_api(
                url,
                {},
                {
                    "contents": [{"parts": [{"text": prompt}]}],
                    "generationConfig": {"temperature": 0},
                },
            )
            raw_text = resp["candidates"][0]["content"]["parts"][0]["text"]
        else:
            return {
                "status": "skipped",
                "provider": chosen,
                "findings": [],
                "error": f"API key missing for provider '{chosen}'",
            }

        parsed = _extract_json_object(raw_text)
        findings = normalize_baseline_findings(parsed.get("findings") or [])
        return {"status": "passed", "provider": chosen, "findings": findings, "error": None}
    except (urllib.error.URLError, urllib.error.HTTPError, KeyError, ValueError, json.JSONDecodeError, OSError) as exc:
        return {"status": "failed", "provider": chosen, "findings": [], "error": str(exc)}
