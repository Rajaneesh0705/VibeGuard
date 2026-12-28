# VibeGuard Evaluation Results

Generated: `2026-12-27T10:01:15.596397+00:00`

## Headline Metrics

| Metric | VibeGuard |
|---|---:|
| Apps evaluated | 4 |
| Boot rate | 100.0% (4/4) |
| Confirmed vulnerability rate | 100.0% (4/4) |
| Suspicious dependency rate | 100.0% (4/4) |
| Requirement pass rate (Stream C) | N/A |
| Planted bugs found | 9/9 |
| Planted bugs missed | 0 |
| False alarms (non-dep) | 9 |
| Precision (non-dep) | 50.0% |
| Recall (planted bugs) | 100.0% |

## Per-App Breakdown (VibeGuard)

| App | Tool | Boot | Static | Runtime | Deps | Confirmed | Planted Found | Missed | False Alarms |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| `clean-app` | `reference-clean` | `passed` | 0 | 2 | 18 | 18 | 0/0 | 0 | 2 |
| `buggy-app` | `reference-planted` | `passed` | 0 | 5 | 18 | 21 | 3/3 | 0 | 2 |
| `vuln-app` | `reference-planted` | `passed` | 2 | 5 | 18 | 21 | 2/2 | 0 | 3 |
| `notes-deps-app` | `claude-planted-deps` | `passed` | 0 | 2 | 23 | 22 | 4/4 | 0 | 2 |

## Notes

- Non-dependency findings not matching a ground-truth entry are counted as false alarms.
- Dependency CVE/typosquat findings are tracked under **Suspicious dependency rate** and excluded from false-alarm counts so real CVEs in shared lockfiles (e.g., `vite@6.2.0`) do not distort code-bug precision.
- Plain LLM baselines cannot execute apps or verify exploitability, so their findings are always classified as `suspected` (never `confirmed`).
