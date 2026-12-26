"""A1: Dependency parsing, registry existence checks, typosquat detection, and OSV.dev CVE lookup."""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from scanner.common import dedupe_and_rank, iter_repo_files, make_static_finding, normalize_severity, relative_posix
from scanner.popular_packages import (
    POPULAR_NPM_PACKAGES,
    POPULAR_PYPI_PACKAGES,
    SUSPICIOUS_PREFIXES,
    SUSPICIOUS_SUFFIXES,
)

NPM_REGISTRY_URL = "https://registry.npmjs.org"
PYPI_REGISTRY_URL = "https://pypi.org/pypi"
OSV_QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns"

USER_AGENT = "VibeGuard-Scanner/1.0"
DEFAULT_TIMEOUT = 8.0
OSV_BATCH_SIZE = 100
MAX_HTTP_WORKERS = 8

POPULAR_NPM_SET = {p.lower() for p in POPULAR_NPM_PACKAGES}
POPULAR_PYPI_SET = {p.lower().replace("_", "-") for p in POPULAR_PYPI_PACKAGES}
# Known legitimate packages that happen to be edit-distance 1-2 from another popular package
SAFE_NEIGHBORS: dict[str, set[str]] = {
    "npm": {"react", "react-dom", "bcrypt", "bcryptjs", "eslint", "vitest", "jest", "pg", "ws", "qs", "ts-node", "tsx", "yup", "zod", "joi", "ejs", "pug", "tar", "next", "vue", "vite", "rxjs", "pino", "got", "ora", "ms"},
    "PyPI": {"six", "pip", "toml", "ruff", "mypy", "rich", "pyjwt", "torch", "numpy", "scipy", "redis", "click", "typer", "bcrypt", "black", "flask", "wheel", "boto3", "lxml", "httpx", "pyyaml", "wtforms"},
}

REQ_LINE_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]+\])?\s*(==|~=|>=|<=|>|<|!=)?\s*([^\s;#]+)?"
)


@dataclass(frozen=True)
class Dependency:
    ecosystem: str  # "npm" | "PyPI"
    name: str
    version: str | None
    source_file: str
    direct: bool


def _clean_version(raw: str | None) -> str | None:
    if not raw:
        return None
    v = raw.strip()
    if not v or v in ("*", "latest") or v.startswith(("file:", "git+", "http:", "https:", "workspace:", "link:", "npm:")):
        return None
    # Strip range operators like ^, ~, >=, =
    v = re.sub(r"^[\^~>=<!=\s]+", "", v)
    # If still a compound range like "1.0.0 <2.0.0", take exact-looking leading version only if unambiguous
    if " " in v or "||" in v or v.lower().endswith(".x"):
        return None
    return v if re.match(r"^\d+(\.\d+)*([+-][0-9A-Za-z.-]+)?$", v) else None


def parse_package_json(path: Path, repo_path: Path) -> list[Dependency]:
    rel = relative_posix(repo_path, path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    if not isinstance(data, dict):
        return []

    deps: list[Dependency] = []
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        mapping = data.get(section)
        if not isinstance(mapping, dict):
            continue
        for name, spec in mapping.items():
            if not isinstance(name, str) or not name.strip():
                continue
            version = _clean_version(spec if isinstance(spec, str) else None)
            deps.append(Dependency(ecosystem="npm", name=name.strip(), version=version, source_file=rel, direct=True))
    return deps


def _extract_lock_pkg_name(lock_key: str) -> str | None:
    if not lock_key:
        return None
    marker = "node_modules/"
    if marker not in lock_key:
        return None
    return lock_key.rsplit(marker, 1)[-1].strip() or None


def _parse_v1_deps(node: dict[str, Any], rel: str, out: list[Dependency], *, direct: bool) -> None:
    dependencies = node.get("dependencies")
    if not isinstance(dependencies, dict):
        return
    for name, meta in dependencies.items():
        if not isinstance(meta, dict):
            continue
        ver = _clean_version(meta.get("version") if isinstance(meta.get("version"), str) else None)
        out.append(Dependency(ecosystem="npm", name=name, version=ver, source_file=rel, direct=direct))
        _parse_v1_deps(meta, rel, out, direct=False)


def parse_package_lock(path: Path, repo_path: Path) -> list[Dependency]:
    rel = relative_posix(repo_path, path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    if not isinstance(data, dict):
        return []

    deps: list[Dependency] = []
    packages = data.get("packages")
    if isinstance(packages, dict):
        root_entry = packages.get("") if isinstance(packages.get(""), dict) else {}
        direct_names: set[str] = set()
        for sec in ("dependencies", "devDependencies", "optionalDependencies"):
            if isinstance(root_entry.get(sec), dict):
                direct_names.update(root_entry[sec].keys())
        for key, meta in packages.items():
            if not key or not isinstance(meta, dict):
                continue
            pkg_name = _extract_lock_pkg_name(key)
            if not pkg_name:
                continue
            # Top-level node_modules/<pkg> is direct if listed in root deps
            is_top_level = key.count("node_modules/") == 1
            is_direct = is_top_level and pkg_name in direct_names
            ver = _clean_version(meta.get("version") if isinstance(meta.get("version"), str) else None)
            deps.append(Dependency(ecosystem="npm", name=pkg_name, version=ver, source_file=rel, direct=is_direct))
    else:
        _parse_v1_deps(data, rel, deps, direct=True)
    return deps


def parse_requirements_txt(path: Path, repo_path: Path) -> list[Dependency]:
    rel = relative_posix(repo_path, path)
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return []

    deps: list[Dependency] = []
    for raw_line in lines:
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http://", "https://")):
            continue
        # Strip environment markers like "; python_version >= '3.8'"
        line = line.split(";", 1)[0].strip()
        match = REQ_LINE_RE.match(line)
        if not match:
            continue
        name = match.group(1).strip()
        op = match.group(2)
        ver_raw = match.group(3)
        version = _clean_version(ver_raw) if op in ("==", "===") else None
        deps.append(Dependency(ecosystem="PyPI", name=name, version=version, source_file=rel, direct=True))
    return deps


def collect_dependencies(repo_path: Path) -> tuple[list[Dependency], list[str]]:
    """Collect deduplicated dependencies across package.json, package-lock.json, and requirements.txt."""
    manifest_files: list[str] = []
    all_deps: list[Dependency] = []

    for pkg_json in iter_repo_files(repo_path, filenames={"package.json"}):
        manifest_files.append(relative_posix(repo_path, pkg_json))
        all_deps.extend(parse_package_json(pkg_json, repo_path))

    for lock_json in iter_repo_files(repo_path, filenames={"package-lock.json"}):
        manifest_files.append(relative_posix(repo_path, lock_json))
        all_deps.extend(parse_package_lock(lock_json, repo_path))

    for req_txt in iter_repo_files(repo_path, filenames={"requirements.txt"}):
        manifest_files.append(relative_posix(repo_path, req_txt))
        all_deps.extend(parse_requirements_txt(req_txt, repo_path))

    # Deduplicate by (ecosystem, normalized_name, version); prefer direct & package.json/requirements.txt source
    merged: dict[tuple[str, str, str | None], Dependency] = {}
    for dep in all_deps:
        norm_name = dep.name.lower() if dep.ecosystem == "npm" else dep.name.lower().replace("_", "-")
        key = (dep.ecosystem, norm_name, dep.version)
        existing = merged.get(key)
        if existing is None or (dep.direct and not existing.direct):
            merged[key] = dep
    return list(merged.values()), sorted(set(manifest_files))


def damerau_levenshtein(a: str, b: str) -> int:
    """Compute Optimal String Alignment (Damerau-Levenshtein) distance treating adjacent swaps as cost 1."""
    la, lb = len(a), len(b)
    if a == b:
        return 0
    if la == 0:
        return lb
    if lb == 0:
        return la
    dp = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        dp[i][0] = i
    for j in range(lb + 1):
        dp[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            best = min(
                dp[i - 1][j] + 1,
                dp[i][j - 1] + 1,
                dp[i - 1][j - 1] + cost,
            )
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                best = min(best, dp[i - 2][j - 2] + 1)
            dp[i][j] = best
    return dp[la][lb]


def _has_adjacent_swap(a: str, b: str) -> bool:
    if len(a) != len(b):
        return False
    diffs = [i for i in range(len(a)) if a[i] != b[i]]
    return len(diffs) == 2 and diffs[1] == diffs[0] + 1 and a[diffs[0]] == b[diffs[1]] and a[diffs[1]] == b[diffs[0]]


def detect_typosquat(name: str, ecosystem: str) -> tuple[str, str] | None:
    """Return (matched_popular_package, reason) if name looks like a typosquat, else None."""
    if ecosystem == "npm" and name.startswith("@"):
        return None

    popular_set = POPULAR_NPM_SET if ecosystem == "npm" else POPULAR_PYPI_SET
    norm = name.lower() if ecosystem == "npm" else name.lower().replace("_", "-")
    if norm in popular_set or norm in SAFE_NEIGHBORS.get(ecosystem, set()):
        return None

    # 1. Extra suspicious suffix or prefix on top of a popular package
    for suffix in SUSPICIOUS_SUFFIXES:
        if norm.endswith(suffix) and len(norm) > len(suffix) + 2:
            base = norm[: -len(suffix)]
            if base in popular_set and len(base) >= 4:
                return base, f"suspicious suffix '{suffix}' appended to popular package '{base}'"

    for prefix in SUSPICIOUS_PREFIXES:
        if norm.startswith(prefix) and len(norm) > len(prefix) + 2:
            base = norm[len(prefix) :]
            if base in popular_set and len(base) >= 4:
                return base, f"suspicious prefix '{prefix}' prepended to popular package '{base}'"

    # 2. Delimiter confusion (e.g., underscore vs hyphen or stripped hyphens)
    stripped = norm.replace("-", "").replace("_", "")
    for pop in sorted(popular_set):
        if len(pop) < 4:
            continue
        pop_stripped = pop.replace("-", "").replace("_", "")
        if stripped == pop_stripped and norm != pop:
            return pop, f"delimiter mismatch against popular package '{pop}'"

    # 3. Adjacent character swap or small edit distance
    best_match: tuple[int, str, str] | None = None
    for pop in sorted(popular_set):
        if len(pop) < 4 or abs(len(norm) - len(pop)) > 2:
            continue
        dist = damerau_levenshtein(norm, pop)
        if _has_adjacent_swap(norm, pop):
            return pop, f"adjacent character swap of popular package '{pop}'"
        if dist == 1 and len(pop) >= 4:
            candidate = (dist, pop, f"edit distance 1 from popular package '{pop}'")
        elif dist == 2 and len(pop) >= 7:
            # Skip common legitimate multi-word hyphenated variants
            if "-" in norm and norm.startswith(pop + "-"):
                continue
            candidate = (dist, pop, f"edit distance 2 from popular package '{pop}'")
        else:
            continue
        if best_match is None or candidate[0] < best_match[0]:
            best_match = candidate

    if best_match is not None:
        return best_match[1], best_match[2]
    return None


def _http_get_json(url: str, *, headers: dict[str, str] | None = None, timeout: float = DEFAULT_TIMEOUT) -> tuple[int, Any]:
    req_headers = {"User-Agent": USER_AGENT, **(headers or {})}
    req = urllib.request.Request(url, headers=req_headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="ignore")
            return int(resp.status), json.loads(raw) if raw else {}
    except urllib.error.HTTPError as err:
        return int(err.code), None
    except (urllib.error.URLError, OSError, json.JSONDecodeError):
        return 0, None


def _http_post_json(url: str, payload: dict[str, Any], *, timeout: float = DEFAULT_TIMEOUT) -> tuple[int, Any]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"User-Agent": USER_AGENT, "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="ignore")
            return int(resp.status), json.loads(raw) if raw else {}
    except urllib.error.HTTPError as err:
        return int(err.code), None
    except (urllib.error.URLError, OSError, json.JSONDecodeError):
        return 0, None


def check_registry_package(dep: Dependency) -> dict[str, Any]:
    """Check whether dep exists on npm/PyPI and whether it is a security-holding package."""
    if dep.ecosystem == "npm":
        encoded = urllib.parse.quote(dep.name, safe="")
        status, data = _http_get_json(
            f"{NPM_REGISTRY_URL}/{encoded}",
            headers={"Accept": "application/vnd.npm.install-v1+json"},
        )
        if status == 404:
            return {"exists": False, "security_holder": False, "status": 404}
        if status == 200 and isinstance(data, dict):
            dist_tags = data.get("dist-tags") or {}
            versions = data.get("versions") or {}
            latest = dist_tags.get("latest")
            is_holder = latest == "0.0.1-security" or (
                dep.version is not None
                and dep.version == "0.0.1-security"
            )
            if not is_holder and isinstance(versions, dict) and latest in versions:
                desc = str((versions[latest] or {}).get("description", "")).lower()
                is_holder = "security holding package" in desc
            version_missing = bool(
                dep.version and isinstance(versions, dict) and versions and dep.version not in versions
            )
            return {
                "exists": True,
                "security_holder": is_holder,
                "version_missing": version_missing,
                "latest": latest,
                "status": 200,
            }
        return {"exists": None, "security_holder": False, "status": status}

    encoded = urllib.parse.quote(dep.name, safe="")
    status, data = _http_get_json(f"{PYPI_REGISTRY_URL}/{encoded}/json")
    if status == 404:
        return {"exists": False, "security_holder": False, "status": 404}
    if status == 200 and isinstance(data, dict):
        releases = data.get("releases") or {}
        info = data.get("info") or {}
        version_missing = bool(dep.version and isinstance(releases, dict) and releases and dep.version not in releases)
        return {
            "exists": True,
            "security_holder": False,
            "version_missing": version_missing,
            "latest": info.get("version"),
            "status": 200,
        }
    return {"exists": None, "security_holder": False, "status": status}


def _cvss_to_severity(score_val: Any) -> str | None:
    try:
        score = float(score_val)
    except (TypeError, ValueError):
        return None
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


def _extract_osv_severity(vuln: dict[str, Any]) -> str:
    db_spec = vuln.get("database_specific") or {}
    if isinstance(db_spec, dict) and db_spec.get("severity"):
        return normalize_severity(str(db_spec["severity"]))
    for entry in vuln.get("severity") or []:
        if not isinstance(entry, dict):
            continue
        score = entry.get("score")
        if isinstance(score, (int, float)):
            mapped = _cvss_to_severity(score)
            if mapped:
                return mapped
        # CVSS vectors don't carry the numeric score directly; fall back below
    return "medium"


def _extract_fixed_version(vuln: dict[str, Any], pkg_name: str, ecosystem: str) -> str | None:
    norm_target = pkg_name.lower() if ecosystem == "npm" else pkg_name.lower().replace("_", "-")
    for affected in vuln.get("affected") or []:
        if not isinstance(affected, dict):
            continue
        pkg = affected.get("package") or {}
        name = str(pkg.get("name", ""))
        norm_name = name.lower() if ecosystem == "npm" else name.lower().replace("_", "-")
        if norm_name != norm_target:
            continue
        for rng in affected.get("ranges") or []:
            if not isinstance(rng, dict):
                continue
            for evt in rng.get("events") or []:
                if isinstance(evt, dict) and evt.get("fixed"):
                    return str(evt["fixed"])
    return None


def query_osv_batch(deps: list[Dependency]) -> tuple[dict[tuple[str, str, str], list[str]], dict[str, dict[str, Any]], list[str]]:
    """Query OSV.dev batch API for known vulnerabilities across all versioned dependencies."""
    queryable = [d for d in deps if d.version]
    vuln_ids_by_dep: dict[tuple[str, str, str], list[str]] = {}
    unique_vuln_ids: set[str] = set()
    errors: list[str] = []

    for start in range(0, len(queryable), OSV_BATCH_SIZE):
        chunk = queryable[start : start + OSV_BATCH_SIZE]
        queries = [
            {"package": {"name": d.name, "ecosystem": d.ecosystem}, "version": d.version}
            for d in chunk
        ]
        status, data = _http_post_json(OSV_QUERYBATCH_URL, {"queries": queries})
        if status != 200 or not isinstance(data, dict):
            errors.append(f"OSV.dev batch query failed (status {status})")
            continue
        results = data.get("results") or []
        for dep, res in zip(chunk, results):
            if not isinstance(res, dict):
                continue
            ids = [str(v["id"]) for v in (res.get("vulns") or []) if isinstance(v, dict) and v.get("id")]
            if ids:
                vuln_ids_by_dep[(dep.ecosystem, dep.name, str(dep.version))] = ids
                unique_vuln_ids.update(ids)

    vuln_details: dict[str, dict[str, Any]] = {}
    if unique_vuln_ids:
        def fetch_one(vid: str) -> tuple[str, dict[str, Any] | None]:
            st, body = _http_get_json(f"{OSV_VULN_URL}/{urllib.parse.quote(vid, safe='')}")
            return vid, (body if st == 200 and isinstance(body, dict) else None)

        with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_HTTP_WORKERS) as pool:
            for vid, body in pool.map(fetch_one, sorted(unique_vuln_ids)):
                if body is not None:
                    vuln_details[vid] = body
    return vuln_ids_by_dep, vuln_details, errors


def scan_dependencies(repo_path: str | Path, *, offline: bool = False) -> dict[str, Any]:
    """Run A1 dependency scanning on repo_path and return structured findings + metadata."""
    root = Path(repo_path).resolve()
    deps, manifest_files = collect_dependencies(root)
    findings: list[dict[str, Any]] = []
    untested: list[dict[str, Any]] = []
    errors: list[str] = []

    if not manifest_files:
        return {
            "manifest_files": [],
            "dependency_count": 0,
            "direct_count": 0,
            "findings": [],
            "untested": [],
            "errors": [],
        }

    # 1. Local typosquat detection (works offline too)
    typosquat_candidates: set[tuple[str, str]] = set()
    for dep in deps:
        match = detect_typosquat(dep.name, dep.ecosystem)
        if match is None:
            continue
        popular_pkg, reason = match
        typosquat_candidates.add((dep.ecosystem, dep.name))
        loc = f"{dep.source_file}:{dep.name}@{dep.version}" if dep.version else f"{dep.source_file}:{dep.name}"
        findings.append(
            make_static_finding(
                finding_id="DEP-000",
                category="Suspicious Dependency / Typosquat",
                severity="high",
                status="suspected",
                title=f"Possible typosquat package '{dep.name}' (resembles '{popular_pkg}')",
                description=(
                    f"Package '{dep.name}' in {dep.source_file} ({dep.ecosystem}) closely resembles "
                    f"popular package '{popular_pkg}' ({reason}). Verify this dependency is intentional."
                ),
                location=loc,
                evidence={
                    "source": "deps",
                    "rule_id": "vibeguard.typosquat",
                    "ecosystem": dep.ecosystem,
                    "package": dep.name,
                    "version": dep.version,
                    "direct": dep.direct,
                    "matched_package": popular_pkg,
                    "match_reason": reason,
                },
            )
        )

    if offline:
        untested.append(
            {
                "stage": "deps_network",
                "status": "not tested",
                "reason": "Offline mode enabled; skipped npm/PyPI registry and OSV.dev checks.",
            }
        )
    else:
        # 2. Registry existence checks for direct deps (plus any typosquat-flagged transitive deps)
        to_check: dict[tuple[str, str], Dependency] = {}
        for dep in deps:
            if dep.direct or (dep.ecosystem, dep.name) in typosquat_candidates:
                key = (dep.ecosystem, dep.name)
                if key not in to_check or (dep.version and not to_check[key].version):
                    to_check[key] = dep

        unreachable = 0
        with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_HTTP_WORKERS) as pool:
            future_map = {pool.submit(check_registry_package, dep): dep for dep in to_check.values()}
            for fut in concurrent.futures.as_completed(future_map):
                dep = future_map[fut]
                res = fut.result()
                loc = f"{dep.source_file}:{dep.name}@{dep.version}" if dep.version else f"{dep.source_file}:{dep.name}"
                if res.get("exists") is None:
                    unreachable += 1
                    continue
                if res.get("exists") is False:
                    findings.append(
                        make_static_finding(
                            finding_id="DEP-000",
                            category="Non-existent / Hallucinated Package",
                            severity="critical",
                            status="confirmed",
                            title=f"Package '{dep.name}' does not exist on {dep.ecosystem}",
                            description=(
                                f"Declared dependency '{dep.name}' in {dep.source_file} returned HTTP 404 "
                                f"on {dep.ecosystem}. It may be hallucinated or removed (dependency confusion / slopsquatting risk)."
                            ),
                            location=loc,
                            evidence={
                                "source": "deps",
                                "rule_id": "vibeguard.missing-package",
                                "ecosystem": dep.ecosystem,
                                "package": dep.name,
                                "version": dep.version,
                                "direct": dep.direct,
                                "registry_status": 404,
                            },
                        )
                    )
                elif res.get("security_holder"):
                    findings.append(
                        make_static_finding(
                            finding_id="DEP-000",
                            category="Suspicious Dependency / Security Holding Package",
                            severity="critical",
                            status="confirmed",
                            title=f"Package '{dep.name}' is an npm security holding package",
                            description=(
                                f"Package '{dep.name}' has been replaced on npm by a security holding package, "
                                f"indicating a previously removed or malicious package."
                            ),
                            location=loc,
                            evidence={
                                "source": "deps",
                                "rule_id": "vibeguard.security-holder",
                                "ecosystem": dep.ecosystem,
                                "package": dep.name,
                                "version": dep.version,
                                "direct": dep.direct,
                                "latest": res.get("latest"),
                            },
                        )
                    )
                elif res.get("version_missing"):
                    findings.append(
                        make_static_finding(
                            finding_id="DEP-000",
                            category="Non-existent / Hallucinated Package",
                            severity="high",
                            status="confirmed",
                            title=f"Version '{dep.version}' of '{dep.name}' does not exist on {dep.ecosystem}",
                            description=(
                                f"Package '{dep.name}' exists on {dep.ecosystem}, but pinned version "
                                f"'{dep.version}' in {dep.source_file} is not published."
                            ),
                            location=loc,
                            evidence={
                                "source": "deps",
                                "rule_id": "vibeguard.missing-version",
                                "ecosystem": dep.ecosystem,
                                "package": dep.name,
                                "version": dep.version,
                                "direct": dep.direct,
                                "latest": res.get("latest"),
                            },
                        )
                    )

        if unreachable:
            errors.append(f"Registry lookup unreachable for {unreachable} package(s)")

        # 3. OSV.dev batch vulnerability query across all versioned deps (direct + transitive)
        vuln_ids_by_dep, vuln_details, osv_errors = query_osv_batch(deps)
        errors.extend(osv_errors)

        dep_by_key = {(d.ecosystem, d.name, str(d.version)): d for d in deps if d.version}
        for key, vids in vuln_ids_by_dep.items():
            dep = dep_by_key[key]
            loc = f"{dep.source_file}:{dep.name}@{dep.version}"
            for vid in vids:
                detail = vuln_details.get(vid, {})
                aliases = list(detail.get("aliases") or [])
                summary = str(detail.get("summary") or detail.get("details") or f"Known vulnerability {vid}").strip()
                if len(summary) > 220:
                    summary = summary[:220] + "..."
                severity = _extract_osv_severity(detail) if detail else "medium"
                fixed = _extract_fixed_version(detail, dep.name, dep.ecosystem) if detail else None
                display_id = aliases[0] if aliases else vid
                findings.append(
                    make_static_finding(
                        finding_id="DEP-000",
                        category="Vulnerable Dependency (CVE)",
                        severity=severity,
                        status="confirmed",
                        title=f"{dep.name}@{dep.version} affected by {display_id}",
                        description=(
                            f"{summary}"
                            + (f" Fixed in version {fixed}." if fixed else "")
                        ),
                        location=loc,
                        evidence={
                            "source": "deps",
                            "rule_id": vid,
                            "ecosystem": dep.ecosystem,
                            "package": dep.name,
                            "version": dep.version,
                            "direct": dep.direct,
                            "osv_id": vid,
                            "aliases": aliases,
                            "fixed_version": fixed,
                        },
                    )
                )

    ranked = dedupe_and_rank(findings, id_prefix="DEP")
    return {
        "manifest_files": manifest_files,
        "dependency_count": len(deps),
        "direct_count": sum(1 for d in deps if d.direct),
        "findings": ranked,
        "untested": untested,
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m scanner.deps")
    parser.add_argument("repo_path", help="Path to the target repository")
    parser.add_argument("--offline", action="store_true", help="Skip registry and OSV.dev network checks")
    parser.add_argument("--output", help="Optional path to write JSON results")
    args = parser.parse_args(argv)

    result = scan_dependencies(args.repo_path, offline=args.offline)
    text = json.dumps(result, indent=2) + "\n"
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(text, encoding="utf-8")
    print(text, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
