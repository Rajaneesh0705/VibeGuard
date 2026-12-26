# VibeGuard Sandbox

Isolated Docker-based security test harness for Node.js/Express + Vite + SQLite applications.

## Prerequisites

- Python 3.10+ (standard library only, no third-party Python packages required)
- Docker Desktop running (Windows/Linux/macOS)

## Commands

### Unified Scan (Recommended)

Boots the target app once in an isolated Docker container, runs `crossuser`, `attacks`, and `inputs` with fresh test users per stage, and writes `<out>/findings.json`:

```bash
python -m sandbox.scan <repo_path> [--out DIR] [--env KEY=VALUE] [--keep-running]
```

Python API:

```python
from sandbox.scan import scan

result = scan("samples/buggy-app", out_dir="output", env_vars=None, keep_running=False)
```

### Individual Commands

- `python -m sandbox.runner start <repo_path> [--env KEY=VALUE]` — build and boot app in Docker
- `python -m sandbox.runner stop <container_id>` — stop and remove app container, proxy container, and internal network
- `python -m sandbox.runner cleanup` — remove all `vibeguard.managed=true` containers, networks, and images
- `python -m sandbox.session <repo_path>` — boot app, discover routes, create `userA` and `userB`, write `output/handoff.json`
- `python -m sandbox.crossuser <repo_path>` — run cross-user access (BOLA/IDOR) tests, write `output/findings.json`
- `python -m sandbox.attacks <repo_path>` — run unauthenticated access and injection tests, write `output/findings_attacks.json`
- `python -m sandbox.inputs <repo_path>` — run input abuse tests, write `output/findings_inputs.json`

## Output Format (`findings.json`)

```json
{
  "status": "completed",
  "repo_path": "...",
  "stack": "node-express-vite",
  "app_url": "http://127.0.0.1:58109",
  "stage_statuses": {
    "boot": "passed",
    "session": "passed",
    "crossuser": "passed",
    "attacks": "passed",
    "inputs": "passed"
  },
  "counts": {
    "total_checks": 94,
    "passed": 87,
    "confirmed": 3,
    "suspected": 2,
    "untested": 0,
    "skipped": 2
  },
  "findings": [
    {
      "id": "VG-001",
      "category": "Broken Object Level Authorization (BOLA / IDOR)",
      "severity": "high",
      "status": "confirmed",
      "title": "Cross-user read allowed on GET /api/notes/:id",
      "description": "...",
      "location": "GET /api/notes/:id",
      "evidence": {
        "control_check": { "request": {}, "status": 200, "body": {} },
        "attack": { "request": {}, "status": 200, "body": {} },
        "verification": { "request": {}, "status": 200, "body": {} },
        "steps_to_reproduce": ["..."],
        "screenshot": null,
        "app_log_excerpt": "..."
      },
      "fix_prompt": ""
    }
  ],
  "untested": [],
  "skipped": [],
  "findings_path": "output/findings.json",
  "error": null
}
```

## Limitations

- **Supported stack:** Node.js/Express with a Vite frontend and SQLite only (`unsupported stack` is returned for other stacks).
- **Build-time network access:** `docker build` has outbound network access to install OS build tools (`apt-get`) and npm packages (`npm ci`/`npm install`); runtime containers are isolated on an `--internal` Docker network with no outbound internet access.
- **Prompt injection:** Not tested (if an LLM library is detected in `package.json`, prompt injection is reported under `untested` / `not_tested`).
- **Playwright UI checks:** API-only findings set `evidence.screenshot` to `null`; UI/browser checks are handled separately using `sandbox.common.build_evidence(..., screenshot=...)`.
