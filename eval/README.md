# VibeGuard Evaluation & Reproducibility Pack (A4)

Reproducible benchmark harness that runs VibeGuard (Stream A static/dependency scanner + optional Stream B Docker sandbox) and optionally compares it against a plain LLM code review baseline.

## Prerequisites

- Python 3.10+
- `semgrep` and `bandit` (`pip install -r scanner/requirements.txt`)
- Docker Desktop / Engine (only required with `--with-sandbox`)
- Optional LLM API key for live baseline reviews: `GEMINI_API_KEY`, `OPENAI_API_KEY`, or `ANTHROPIC_API_KEY`

## Rerun Commands

### Full Benchmark (Static + Dependencies + Docker Sandbox)

```bash
python -m eval.run_eval --with-sandbox --out eval/results
```

### Static + Dependencies Only (No Docker Required)

```bash
python -m eval.run_eval --out eval/results
```

### With Plain LLM Code Review Baseline

Using an API key in environment variables:

```bash
python -m eval.run_eval --with-sandbox --run-llm-baseline --out eval/results
```

Or using saved JSON outputs (`eval/baseline/<app_id>.json`) collected manually from Claude / ChatGPT / Gemini:

```bash
python -m eval.run_eval --with-sandbox --baseline-dir eval/baseline --out eval/results
```

### Plugging in Stream C Requirement Pass Rates

Create a JSON file mapping each `app_id` to its pass rate (`0.0` to `1.0`), or `{ "pass_rate": 0.85 }`:

```json
{
  "clean-app": 1.0,
  "buggy-app": 1.0,
  "vuln-app": 0.9,
  "notes-deps-app": 1.0
}
```

Then pass `--requirements-file path/to/req_rates.json` to `python -m eval.run_eval`.

## Outputs

- `eval/results/RESULTS.md` — Markdown headline table and per-app breakdown
- `eval/results/summary.json` — machine-readable summary of all metrics
- `eval/results/raw_results.json` — full per-app findings and ground-truth matching details
- `eval/results/scans/<app_id>/` — raw `static_findings.json` and `findings.json` per app

## Metrics

1. **Boot rate** — fraction of apps where Stream B's Docker sandbox booted successfully.
2. **Confirmed vulnerability rate** — fraction of apps with at least one `confirmed` finding.
3. **Suspicious dependency rate** — fraction of apps with at least one dependency finding (typosquat, missing/holding package, or CVE).
4. **Requirement pass rate** — average functional test pass rate from Stream C (`N/A` until provided).
5. **Planted-bug detection** — `found`, `missed`, `false_alarms`, `precision`, and `recall` against `benchmark/ground_truth.json`.
