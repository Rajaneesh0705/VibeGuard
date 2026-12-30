# 🛡️ VibeGuard

**Is your AI-built app actually safe to ship?**

VibeGuard runs an AI-generated web app in an isolated sandbox, attacks it, checks it against the prompt that created it, and gives one clear verdict: **READY**, **NOT READY** or **INCOMPLETE**. For each problem it offers a fix prompt you can paste into your AI coding tool, then re-tests to show what changed.

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white" alt="Python" />
  <img src="https://img.shields.io/badge/FastAPI-backend-009688?logo=fastapi&logoColor=white" alt="FastAPI" />
  <img src="https://img.shields.io/badge/React-Vite-61DAFB?logo=react&logoColor=black" alt="React" />
  <img src="https://img.shields.io/badge/Docker-sandbox-2496ED?logo=docker&logoColor=white" alt="Docker" />
</p>


## The problem

An AI-built app can look finished and still let one user read, edit or delete another user's data. Clicking through the screens won't show it. VibeGuard creates two test users and tries.

## How it works

```mermaid
flowchart LR
    A[GitHub repo<br/>+ original prompt] --> B[Static and<br/>dependency scan]
    B --> C[Docker sandbox<br/>attacks]
    C --> D[Requirement<br/>checks]
    D --> E{Verdict}
    E --> F[Fix prompts]
    F --> G[Re-test]
    G --> E
```

| Stage | What it checks | Code |
|---|---|---|
| **Static and dependency scan** | Semgrep, Bandit, database, config and secret rules, typosquatted packages, known CVEs (OSV.dev) | `scanner/` |
| **Sandbox attacks** | Cross-user access (BOLA/IDOR), unauthenticated access, injection, input abuse | `sandbox/` |
| **Requirement verifier** | Turns your prompt into testable requirements and runs them with Playwright and API checks | `verifier/` |
| **Platform and web UI** | Runs the pipeline, decides the verdict, shows the report | `platform_core/`, `api/`, `web/` |

## Demo

Try it on [vibeguard-demo-buggy](https://github.com/Vamsi0413F/vibeguard-demo-buggy), a notes app used for testing with planted cross-user bugs. Use [`benchmark/prompts/notes_app.md`](benchmark/prompts/notes_app.md) as the original prompt.

| Demo app state | Verdict |
|---|---|
| Ownership checks missing | ❌ **NOT READY**: cross-user read, update and delete |
| Ownership checks added | ✅ **READY** |

## Quick start

### You need

- Python 3.12 (3.10+ supported)
- Node.js and npm
- Docker, through Docker Desktop or OrbStack, **running**

### 1. Install

```bash
git clone https://github.com/Rajaneesh0705/VibeGuard.git
cd VibeGuard

python3.12 -m venv .venv
.venv/bin/pip install -r scanner/requirements.txt fastapi uvicorn httpx playwright
.venv/bin/playwright install chromium

cd web && npm install && cd ..
```

### 2. Start the backend

```bash
.venv/bin/python -m api.main
```

It listens on `127.0.0.1:8000`.

### 3. Start the web app (in a second terminal)

```bash
cd web
npm run dev
```

Open **http://127.0.0.1:5173**.

## Using VibeGuard

1. Enter a `https://github.com/<owner>/<repo>` URL and the prompt used to build the app.
2. Click **Run VibeGuard** and watch each stage.
3. Read the verdict and findings. Evidence has tokens masked.
4. Click **Copy Fix Prompt** and paste it into your AI coding tool.
5. Push the fix, then click **Re-test** to compare before and after.

Prefer the terminal?

```bash
.venv/bin/python -m platform_core.pipeline <repo_path> <prompt_file> --out output/<name>
```

## Verdict rules

Verdicts follow fixed rules in [`platform_core/verdict.py`](platform_core/verdict.py). **No LLM decides the result.**

| Verdict | When |
|---|---|
| ❌ **NOT READY** | A confirmed cross-user access, exposed secret, missing authentication or injection issue, or any failed requirement |
| ⚠️ **INCOMPLETE** | Nothing above, but the app didn't boot, a stage failed (including Semgrep or Bandit) or a requirement couldn't be tested |
| ✅ **READY** | Neither of the above |

> **READY does not mean bug-free.** Suspected findings and known dependency advisories don't block the verdict, so read them too.

## What your app needs

- Node.js/Express with a Vite frontend and SQLite
- `package.json` at the repo root, listing `express`
- Listens on port `3000`
- Answers on `/health` (or `/` if `/health` returns 404) within 30 seconds
- Signup and login routes that return a token or session cookie

## Current limits

- Other stacks, such as Next.js without Express, Python backends, mobile apps or external databases, are not supported.
- Prompt injection is not tested. If an LLM library is detected, it's reported as untested.
- Without `GEMINI_API_KEY`, `OPENAI_API_KEY` or `ANTHROPIC_API_KEY`, requirements and fix prompts come from simpler offline rules.

## Running tests

```bash
.venv/bin/python -m unittest discover -s tests -v
```
