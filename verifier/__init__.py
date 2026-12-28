"""VibeGuard Stream C: Requirement verification, fix prompts, and retest loop."""

from __future__ import annotations

__all__ = [
    "extract_requirements",
    "detect_undeclared_routes",
    "run_requirements",
    "populate_fix_prompts",
    "compare_runs",
    "run_retest",
]


def __getattr__(name: str):
    """Lazy-export public functions to avoid runpy RuntimeWarnings on `python -m verifier.*`."""
    if name in ("extract_requirements", "detect_undeclared_routes"):
        from verifier import requirements

        return getattr(requirements, name)
    if name == "run_requirements":
        from verifier.playwright_runner import run_requirements

        return run_requirements
    if name == "populate_fix_prompts":
        from verifier.fix_prompts import populate_fix_prompts

        return populate_fix_prompts
    if name in ("compare_runs", "run_retest"):
        from verifier import retest

        return getattr(retest, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
