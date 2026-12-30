# VibeGuard

VibeGuard is an automated security and requirement-verification harness for AI-generated web applications. It combines:
1. **Static & Dependency Scanner** (`scanner/`) — Semgrep, Bandit, custom DB/config/secret rules, typosquatting, and OSV.dev CVE checks.
2. **Isolated Docker Sandbox** (`sandbox/`) — boots the app in an isolated container and runs cross-user (BOLA/IDOR), unauthenticated access, injection, and input-abuse checks.
3. **Requirement Verifier** (`verifier/`) — extracts testable requirements from the original app prompt, runs Playwright browser/API checks, generates fix prompts, and supports before/after re-testing.
4. **Platform & Web UI** (`platform_core/`, `api/`, `web/`) — orchestrates the pipeline, computes a deterministic verdict, and serves a React + Vite dashboard.

## Prerequisites

- **Python 3.12** (recommended; 3.10+ supported)
- **Node.js & npm** (for `web/`)
- **Docker** (Docker Desktop or OrbStack running)

## Setup

```bash
git clone -b integration https://github.com/Rajaneesh0705/VibeGuard.git
cd VibeGuard

python3.12 -m venv .venv
.venv/bin/pip install -r scanner/requirements.txt fastapi playwright
.venv/bin/playwright install chromium

cd web
npm install
cd ..
```

## Starting the Backend and Web App

1. Ensure Docker (OrbStack or Docker Desktop) is running:
   ```bash
   docker info
   ```
2. Start the FastAPI backend (binds to `127.0.0.1:8000`):
   ```bash
   .venv/bin/python -m api.main
   ```
3. In another terminal, start the React + Vite frontend (proxies `/api/*` to `127.0.0.1:8000`):
   ```bash
   cd web
   npm run dev -- --host 127.0.0.1 --port 5173
   ```
4. Open **http://127.0.0.1:5173/** in your browser.

## How to Use

### Web UI
1. Enter a `https://github.com/<owner>/<repo>` URL and the original app prompt.
2. Click **Run VibeGuard** and monitor live stage progress (`clone` → `static` → `sandbox` → `verifier` → `cleanup` → `done`).
3. Review the **Verdict** banner, category summary, findings (ordered by risk, with masked evidence and copyable fix prompts), and use **Re-test** after pushing fixes to see Before/After verdicts and diffs.

### CLI
```bash
.venv/bin/python -m platform_core.pipeline <repo_path> <prompt_file> --out output/<name>
```

## Verdict Rules (`platform_core/verdict.py`)

Verdicts are computed deterministically (no LLM):
- **NOT READY**: Any confirmed cross-user access (BOLA/IDOR), exposed/hardcoded secret, missing authentication, or injection, or any failed requirement.
- **INCOMPLETE**: The app failed to boot in the sandbox, any pipeline stage failed (including missing/failed Semgrep or Bandit), or any requirement could not be tested.
- **READY**: All security checks and requirements passed.

## Known Limits

- **Supported stack**: Node.js/Express with a Vite frontend and SQLite only.
- **Prompt injection**: Not tested (reported as untested if an LLM library is detected).
- **Offline requirement extraction**: Without `GEMINI_API_KEY`, `OPENAI_API_KEY`, or `ANTHROPIC_API_KEY` set, requirement extraction and fix-prompt wording use deterministic fallbacks (`heuristic_fallback` / `template_fallback`).

## Running Tests

```bash
.venv/bin/python -m unittest discover -s tests -v
```
