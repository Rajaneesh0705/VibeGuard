# VibeGuard Benchmark Suite (A3)

Fixed prompts, sample applications, and ground-truth vulnerability registry used to evaluate VibeGuard against a plain LLM code review baseline.

## Contents

- `prompts/` — fixed CRUD-with-auth specifications given identically to AI coding tools:
  - `notes_app.md`
  - `tasks_app.md`
  - `expenses_app.md`
- `ground_truth.json` — machine-readable list of benchmark apps, expected boot status, planted bugs, and expected suspicious dependencies.

## Included Apps

| App ID | Path | Tool | Planted Issues |
|---|---|---|---|
| `clean-app` | `samples/clean-app` | `reference-clean` | None (control app) |
| `buggy-app` | `samples/buggy-app` | `reference-planted` | BOLA/IDOR on `GET`/`PUT`/`DELETE /api/notes/:id` |
| `vuln-app` | `samples/vuln-app` | `reference-planted` | Missing auth on `GET /api/users`, SQLi on `GET /api/notes?q=` |
| `notes-deps-app` | `samples/notes-deps-app` | `claude-planted-deps` | Look-alike `expres@0.0.5`, CVEs in `express@4.17.1`, `jsonwebtoken@8.5.1`, `lodash@4.17.20` |

## Adding Generated Apps (2–3 AI Coding Tools)

1. Pick one prompt from `benchmark/prompts/`.
2. Generate the app with each AI coding tool (for example: Claude, ChatGPT/Codex, Gemini/Cursor) using the exact same prompt text.
3. Save each generated repo under `benchmark/apps/<prompt_id>_<tool>/` and ensure it builds/runs with `npm install`, `npm run build`, and `npm start` (or record boot failure as expected for measuring boot rate).
4. Add an entry to `benchmark/ground_truth.json`:

```json
{
  "app_id": "tasks_claude",
  "path": "benchmark/apps/tasks_claude",
  "prompt_id": "tasks_app",
  "tool": "claude",
  "expected_boot": true,
  "planted_bugs": [],
  "expected_suspicious_deps": []
}
```

5. Run the evaluation harness:

```bash
python -m eval.run_eval --with-sandbox --out eval/results
```
