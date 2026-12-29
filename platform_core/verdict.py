"""Deterministic verdict rules for VibeGuard (no LLM)."""

from __future__ import annotations

from typing import Any

_NOT_READY_CATEGORY_KEYWORDS = (
    ("cross-user", "confirmed cross-user access"),
    ("cross user", "confirmed cross-user access"),
    ("bola", "confirmed cross-user access"),
    ("idor", "confirmed cross-user access"),
    ("exposed secret", "confirmed exposed secret"),
    ("hardcoded secret", "confirmed exposed secret"),
    ("missing auth", "confirmed missing authentication"),
    ("unauthenticated", "confirmed missing authentication"),
    ("injection", "confirmed injection"),
)


def compute_verdict(
    findings: list[dict[str, Any]],
    stage_statuses: dict[str, str],
    *,
    sandbox_report: dict[str, Any] | None = None,
    verifier_report: dict[str, Any] | None = None,
) -> tuple[str, list[str]]:
    """Compute (verdict, reasons) using fixed rules only.

    Verdict is one of: "NOT READY", "INCOMPLETE", "READY".
    """
    not_ready_reasons: list[str] = []
    incomplete_reasons: list[str] = []

    # 1. Check findings for confirmed critical/high security issues
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        status = str(finding.get("status") or "").lower()
        category = str(finding.get("category") or "").lower()
        title = str(finding.get("title") or "").lower()
        loc = str(finding.get("location") or "")

        if status == "confirmed":
            combined = f"{category} {title}"
            for keyword, label in _NOT_READY_CATEGORY_KEYWORDS:
                if keyword in combined:
                    detail = f"{label}: {finding.get('title') or category}"
                    if loc:
                        detail += f" ({loc})"
                    if detail not in not_ready_reasons:
                        not_ready_reasons.append(detail)
                    break

    # 2. Check for failed requirements
    if isinstance(verifier_report, dict):
        counts = verifier_report.get("counts") or {}
        failed_reqs = int(counts.get("failed") or 0)
        if failed_reqs > 0:
            not_ready_reasons.append(f"{failed_reqs} requirement(s) failed")

        could_not_test = int(counts.get("could_not_test") or 0)
        if could_not_test > 0:
            incomplete_reasons.append(f"{could_not_test} requirement(s) could not be tested")

    # 3. Check app boot status
    if isinstance(sandbox_report, dict):
        sb_stages = sandbox_report.get("stage_statuses") or {}
        if sb_stages.get("boot") == "failed":
            incomplete_reasons.append("App did not boot in sandbox")

    # 4. Check pipeline stage statuses
    for stage_name, stage_status in stage_statuses.items():
        if stage_status == "failed":
            incomplete_reasons.append(f"Stage '{stage_name}' failed")
        elif stage_name == "verifier" and stage_status == "skipped":
            incomplete_reasons.append("Requirements could not be tested (verifier skipped)")

    if not_ready_reasons:
        return "NOT READY", not_ready_reasons
    if incomplete_reasons:
        return "INCOMPLETE", incomplete_reasons
    return "READY", ["All security checks and requirements passed"]
