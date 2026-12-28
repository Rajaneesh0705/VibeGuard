# VibeGuard Stream C — Requirement Verification, Fix Prompts & Retest Loop

Owned by **Manasa (Stream C)**. Turns an app's original prompt into testable acceptance requirements, executes them in Playwright against Rajaneesh's running sandbox (`handoff.json`), generates wording-only fix prompts for findings from **all** streams, and runs before/after retests with regression detection.

## Prerequisites

- Python 3.10+
- `playwright` (`pip install playwright && playwright install chromium`, or system Chrome/Chromium at `/usr/bin/google-chrome`)
- Optional LLM API key for live extraction and fix-prompt wording: `GEMINI_API_KEY`, `OPENAI_API_KEY`, or `ANTHROPIC_API_KEY` (when unset, deterministic offline fallbacks are used and explicitly labeled `source: "heuristic_fallback"` / `"template_fallback"`).

## Modules

| File | Responsibility |
| --- | --- |
| `verifier/llm.py` | Stdlib LLM caller (Gemini / OpenAI / Anthropic), JSON extraction, and schema-validated retry loop |
| `verifier/requirements.py` | **C1:** Prompt → numbered `requirements.json` + scenarios, validation + retry, undeclared ("invisible feature") route detection |
| `verifier/playwright_runner.py` | **C2:** Runs scenarios against `handoff.json`, handles retries/waits, distinguishes `failed` vs `could_not_test`, captures screenshots, outputs standardized findings using `sandbox.common.make_finding` |
| `verifier/fix_prompts.py` | **C3:** Writes paste-ready `fix_prompt` wording for findings from Streams A, B, and C. **Wording only:** never alters `status`, `severity`, `category`, `location`, `evidence`, or verdict |
| `verifier/retest.py` | **C4:** Saves immutable run snapshots (`runs/*.json`), reruns failed **and** previously passing tests, detects regressions, writes `comparison.json` |
| `verifier/pipeline.py` | Unified CLI & Python API (`verify()`) for Vamsi's FastAPI job runner |

## Quickstart (End-to-End with Sandbox)

1. Boot and scan the target app with Rajaneesh's sandbox (keep it running so `handoff.json` is written):

```bash
python -m sandbox.scan samples/buggy-app --out output/buggy --keep-running
```

2. Run Stream C (extract requirements, execute Playwright tests, generate fix prompts for both sandbox and requirement findings, save `before` snapshot):

```bash
python -m verifier.pipeline benchmark/prompts/notes_app.md output/buggy/handoff.json \
  --findings output/buggy/findings.json \
  --out output/buggy
```

3. After the developer applies fixes, run a retest & regression comparison:

```bash
python -m verifier.retest output/buggy/runs/before_<timestamp>.json \
  output/buggy/requirements.json \
  --repo samples/clean-app \
  --with-sandbox \
  --out output/buggy_retest
```

Stop the sandbox container when finished:

```bash
python -m sandbox.runner stop <container_id>
```

## Individual Commands

- `python -m verifier.requirements <prompt_file> [--handoff output/handoff.json] [--out output/requirements.json]`
- `python -m verifier.playwright_runner output/handoff.json output/requirements.json [--out output] [--retries 1] [--capture-pass]`
- `python -m verifier.fix_prompts output/findings.json [--out output/findings_with_fixes.json] [--no-llm]`
- `python -m verifier.retest <before_run.json> <requirements.json> (--handoff H | --repo R --with-sandbox) [--out output]`

## Team Integration Notes

- **Vamsi (Stream D — FastAPI + React UI):**
  - Import and call `from verifier.pipeline import verify` and `from verifier.retest import run_retest`.
  - `requirement_results.json` contains `traceability` (requirement → scenarios → status → screenshots → finding_ids) and `findings` in the shared VibeGuard format.
  - `comparison.json` contains `has_regressions`, `regression_count`, `metrics.fix_rate`, and categorized `requirements` / `security` diffs (`fixed`, `still_failing`, `regressed`, `still_passing`).
  - API-only findings have `evidence.screenshot: null`; UI failures save PNGs under `<out>/screenshots/`.
- **Bhavesh (Stream A — Eval):**
  - `requirement_results.json["pass_rate"]` maps directly to `--requirements-file` in `eval/run_eval.py`.
- **Rajaneesh (Stream B — Sandbox):**
  - `handoff.json` (`app_url`, `users` with `username`/`password`/`token`/`auth_headers`, `routes`) works directly with Stream C with no changes needed.
  - Minor contract note: `sandbox.scan.scan()` leaves `fix_prompt: ""` as expected; `verifier.fix_prompts.populate_fix_prompts()` fills it without touching any other field.
