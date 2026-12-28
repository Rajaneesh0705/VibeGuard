"""Metric calculation for VibeGuard benchmark evaluation (A4)."""

from __future__ import annotations

from typing import Any

SUSPICIOUS_DEP_CATEGORIES = {
    "Suspicious Dependency / Typosquat",
    "Non-existent / Hallucinated Package",
    "Suspicious Dependency / Security Holding Package",
    "Vulnerable Dependency (CVE)",
}


def _is_dep_finding(finding: dict[str, Any]) -> bool:
    ev = finding.get("evidence") or {}
    if ev.get("source") == "deps":
        return True
    cat = str(finding.get("category", ""))
    return cat in SUSPICIOUS_DEP_CATEGORIES or any(
        tok in cat.lower() for tok in ("typosquat", "dependency", "cve", "hallucinated package")
    )


def _matches_bug(finding: dict[str, Any], bug: dict[str, Any]) -> bool:
    cat = str(finding.get("category", "")).lower()
    loc = str(finding.get("location", "")).lower()
    title = str(finding.get("title", "")).lower()
    desc = str(finding.get("description", "")).lower()
    text = f"{title} {desc}"

    # Category match
    expected_cat = bug.get("category")
    cat_keywords = [str(k).lower() for k in (bug.get("category_keywords") or [])]
    if expected_cat:
        if str(expected_cat).lower() != cat and str(expected_cat).lower() not in cat:
            return False
    elif cat_keywords:
        if not any(kw in cat for kw in cat_keywords):
            return False

    # Location match (primary or alternate)
    loc_sub = str(bug.get("location_contains") or "").lower()
    alt_loc_sub = str(bug.get("alt_location_contains") or "").lower()
    if loc_sub or alt_loc_sub:
        loc_ok = bool(loc_sub and loc_sub in loc) or bool(alt_loc_sub and alt_loc_sub in loc)
        if not loc_ok:
            return False

    # Optional title/description keywords (all must appear in title or description)
    title_kws = [str(k).lower() for k in (bug.get("title_keywords") or [])]
    if title_kws and not all(kw in text for kw in title_kws):
        return False

    return True


def score_planted_bugs(
    findings: list[dict[str, Any]],
    planted_bugs: list[dict[str, Any]],
    *,
    ignore_dep_findings_for_fp: bool = True,
) -> dict[str, Any]:
    """Score detected findings against a single app's ground-truth planted bugs."""
    found_ids: list[str] = []
    missed_ids: list[str] = []
    matched_finding_indices: set[int] = set()

    for bug in planted_bugs:
        matched_any = False
        for idx, finding in enumerate(findings):
            if _matches_bug(finding, bug):
                matched_any = True
                matched_finding_indices.add(idx)
        if matched_any:
            found_ids.append(str(bug["id"]))
        else:
            missed_ids.append(str(bug["id"]))

    false_alarms: list[dict[str, Any]] = []
    for idx, finding in enumerate(findings):
        if idx in matched_finding_indices:
            continue
        if ignore_dep_findings_for_fp and _is_dep_finding(finding):
            # Real transitive/dev CVEs (e.g. vite@6.2.0 in shared sample lockfile) aren't false alarms
            continue
        false_alarms.append(
            {
                "id": finding.get("id"),
                "category": finding.get("category"),
                "severity": finding.get("severity"),
                "status": finding.get("status"),
                "location": finding.get("location"),
                "title": finding.get("title"),
            }
        )

    tp = len(found_ids)
    fn = len(missed_ids)
    fp = len(false_alarms)
    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else (1.0 if fp == 0 and tp == 0 else 0.0)
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else None

    return {
        "total_planted": len(planted_bugs),
        "found": found_ids,
        "missed": missed_ids,
        "found_count": tp,
        "missed_count": fn,
        "false_alarm_count": fp,
        "false_alarms": false_alarms,
        "precision": precision,
        "recall": recall,
    }


def _rate(num: int, den: int) -> float | None:
    if den <= 0:
        return None
    return round(num / den, 4)


def aggregate_metrics(app_results: list[dict[str, Any]], *, system_name: str = "VibeGuard") -> dict[str, Any]:
    """Compute the 4 VibeGuard headline metrics plus planted-bug detection totals."""
    total_apps = len(app_results)

    # 1. Boot rate (only over apps where sandbox ran)
    boot_tested = [a for a in app_results if a.get("boot_status") in ("passed", "failed")]
    boot_passed = sum(1 for a in boot_tested if a.get("boot_status") == "passed")

    # 2. Confirmed vulnerability rate
    apps_with_confirmed = sum(
        1 for a in app_results if any(f.get("status") == "confirmed" for f in a.get("findings", []))
    )
    total_confirmed = sum(
        sum(1 for f in a.get("findings", []) if f.get("status") == "confirmed") for a in app_results
    )

    # 3. Suspicious dependency rate
    apps_with_dep_issue = sum(
        1 for a in app_results if any(_is_dep_finding(f) for f in a.get("findings", []))
    )
    total_dep_findings = sum(
        sum(1 for f in a.get("findings", []) if _is_dep_finding(f)) for a in app_results
    )

    # 4. Requirement pass rate (from Stream C if provided)
    req_values = [
        float(a["requirement_pass_rate"])
        for a in app_results
        if a.get("requirement_pass_rate") is not None
    ]
    req_pass_rate = round(sum(req_values) / len(req_values), 4) if req_values else None

    # Planted-bug detection totals
    total_planted = 0
    total_found = 0
    total_missed = 0
    total_false_alarms = 0
    for app in app_results:
        score = app.get("planted_bug_score") or {}
        total_planted += int(score.get("total_planted", 0))
        total_found += int(score.get("found_count", 0))
        total_missed += int(score.get("missed_count", 0))
        total_false_alarms += int(score.get("false_alarm_count", 0))

    precision = _rate(total_found, total_found + total_false_alarms)
    recall = _rate(total_found, total_planted)

    return {
        "system": system_name,
        "total_apps": total_apps,
        "boot_rate": _rate(boot_passed, len(boot_tested)),
        "boot_passed": boot_passed,
        "boot_tested": len(boot_tested),
        "confirmed_vulnerability_rate": _rate(apps_with_confirmed, total_apps),
        "apps_with_confirmed": apps_with_confirmed,
        "total_confirmed_findings": total_confirmed,
        "suspicious_dependency_rate": _rate(apps_with_dep_issue, total_apps),
        "apps_with_dep_issue": apps_with_dep_issue,
        "total_dep_findings": total_dep_findings,
        "requirement_pass_rate": req_pass_rate,
        "requirement_apps_tested": len(req_values),
        "planted_bugs": {
            "total": total_planted,
            "found": total_found,
            "missed": total_missed,
            "false_alarms": total_false_alarms,
            "precision": precision,
            "recall": recall,
        },
    }
