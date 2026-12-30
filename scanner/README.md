# VibeGuard Static & Dependency Scanner (Stream A)

Static code analysis and dependency security checks for AI-generated Node.js and Python applications.

## Prerequisites

- Python 3.10+ (standard library only for `scanner.deps`)
- `semgrep` and `bandit` for full A2 scanning (`pip install -r scanner/requirements.txt`)
  - If `semgrep` is unavailable, `scanner.static` automatically falls back to built-in regex checks.

## Commands

### Unified Scan (Recommended)

Runs A1 (dependency parsing, registry checks, typosquat detection, OSV.dev CVE lookup) and A2 (Semgrep, Bandit, custom rules), deduplicates and ranks findings by severity, and writes `<out>/static_findings.json`:

```bash
python -m scanner.scan <repo_path> [--out DIR] [--offline] [--skip-semgrep] [--skip-bandit] [--registry-rules]
```

Python API:

```python
from scanner.scan import scan

report = scan("samples/notes-deps-app", out_dir="output")
```

### Individual Modules

- `python -m scanner.deps <repo_path> [--offline] [--output FILE]` — dependency and typosquat checks only
- `python -m scanner.static <repo_path> [--skip-semgrep] [--skip-bandit] [--registry-rules] [--output FILE]` — static analysis only

## What It Checks

### A1: Dependencies (`scanner/deps.py`)
- Parses `package.json`, `package-lock.json` (v1/v2/v3), and `requirements.txt`.
- Checks direct dependencies exist on npm or PyPI (flags HTTP 404 packages, missing pinned versions, and npm security holding packages as `confirmed`).
- Detects typosquats against popular npm/PyPI packages (adjacent character swaps, edit distance, delimiter confusion, suspicious prefixes/suffixes) as `suspected`.
- Queries OSV.dev batch API for known CVEs across all versioned direct and transitive packages (flagged as `confirmed` with fixed version when available).

### A2: Static Analysis (`scanner/static.py`, `scanner/rules/vibeguard.yml`)
- Runs Semgrep with bundled custom rules for SQL injection (template literals and concatenation), hardcoded secrets/keys, missing auth middleware on Express routes, direct `req.body` ORM writes, `eval`/`new Function`, `dangerouslySetInnerHTML`, and `jwt.decode`.
- Runs Bandit on Python files when present.
- Runs custom config/database checks for Supabase RLS disabled or `USING (true)` policies, Firebase Firestore/Storage `if true` rules, Firebase RTDB `.read`/`.write: true`, and committed `.env` files containing non-placeholder secrets.
- Marks all pattern-only static hits as `suspected`, deduplicates overlaps, and ranks findings `critical` > `high` > `medium` > `low`.

## Shared Finding Format

Matches `sandbox/README.md` top-level keys (`id`, `category`, `severity`, `status`, `title`, `description`, `location`, `evidence`, `fix_prompt`). `evidence.screenshot` is `null` for static/dependency findings.
