"""C3: Plain-English fix-prompt generator (strictly wording only; never alters findings or verdict)."""

from __future__ import annotations

import argparse
import copy
import json
import sys
from pathlib import Path
from typing import Any, Callable

from verifier.llm import call_llm

SYSTEM_PROMPT = (
    "You write concise, ready-to-paste fix prompts for non-expert builders using AI coding tools "
    "(Cursor, Lovable, Bolt, Claude Code). "
    "IMPORTANT: You only provide wording for the fix prompt. "
    "Do NOT decide whether an app is safe to launch, do NOT downgrade severity, and do NOT dispute the finding."
)


def _deterministic_fix_prompt(finding: dict[str, Any]) -> str:
    """Build a concrete, paste-ready fix prompt from finding fields without calling an LLM."""
    category = str(finding.get("category") or "Security or Functional Issue")
    cat_lower = category.lower()
    location = str(finding.get("location") or "the affected endpoint/file")
    title = str(finding.get("title") or "Issue detected")
    description = str(finding.get("description") or "").strip()
    steps = list((finding.get("evidence") or {}).get("steps_to_reproduce") or [])
    steps_hint = f"\nHow VibeGuard reproduced it:\n- " + "\n- ".join(str(s) for s in steps[:5]) if steps else ""

    if "bola" in cat_lower or "idor" in cat_lower or "object level" in cat_lower or "cross-user" in cat_lower:
        guidance = (
            f"Add strict ownership verification on `{location}`. "
            "Confirm the authenticated user owns the requested record (e.g., `record.user_id === req.user.id` "
            "and scope SQL `UPDATE`/`DELETE` queries with `AND user_id = ?`). "
            "Return `403 Forbidden` (or `404 Not Found`) when another user tries to access it. "
            "Do not remove `requireAuth` middleware."
        )
    elif "sql injection" in cat_lower:
        guidance = (
            f"Replace all string interpolation/concatenation in SQL queries at `{location}` "
            "with parameterized placeholders (e.g., `?` bindings). "
            "Keep the `user_id = ?` filter applied so search parameters cannot bypass ownership scoping."
        )
    elif "missing authentication" in cat_lower or "unauthenticated" in cat_lower or "auth" in cat_lower:
        guidance = (
            f"Protect `{location}` with authentication middleware (e.g., `requireAuth`) so unauthenticated "
            "requests or invalid tokens return `401 Unauthorized`. "
            "Ensure sensitive fields (password hashes, tokens) are never returned in responses."
        )
    elif "xss" in cat_lower or "script" in cat_lower or "injection" in cat_lower:
        guidance = (
            f"Validate and sanitize untrusted input handled by `{location}`. "
            "Avoid raw HTML injection (`dangerouslySetInnerHTML`, `innerHTML`) and encode output safely."
        )
    elif "typosquat" in cat_lower or "hallucinated" in cat_lower or "missing package" in cat_lower:
        guidance = (
            f"Inspect the suspicious dependency at `{location}`. "
            "Remove it immediately, install the verified official package instead, update `package-lock.json` / "
            "`requirements.txt`, and verify the app still builds and starts cleanly."
        )
    elif "cve" in cat_lower or "vulnerable dependency" in cat_lower:
        guidance = (
            f"Upgrade the vulnerable dependency at `{location}` to the latest patched version that resolves "
            "the advisory, regenerate the lockfile, and rerun build/tests to confirm compatibility."
        )
    elif "secret" in cat_lower or "api key" in cat_lower:
        guidance = (
            f"Remove the hardcoded secret from `{location}`, rotate the exposed key immediately, "
            "load it from environment variables (documented in `.env.example`), and ensure no secrets are "
            "bundled into client-side code."
        )
    elif "undeclared" in cat_lower or "invisible" in cat_lower:
        guidance = (
            f"Review `{location}`, which was not requested in the original app prompt. "
            "If it is unintended or exposes sensitive data, remove it. "
            "If it is intentionally required, protect it with proper authentication/authorization and document it."
        )
    elif "requirement" in cat_lower:
        guidance = (
            f"Implement or fix the failing behavior described below for `{location}` so users can complete "
            "the flow end-to-end and changes persist after reloading the page. "
            "Keep authentication and per-user ownership checks intact."
        )
    elif "input" in cat_lower or "validation" in cat_lower:
        guidance = (
            f"Add server-side input validation for `{location}`: reject empty, malformed, wrong-type, "
            "and oversized payloads with `400 Bad Request` and clear JSON error messages instead of crashing (`500`)."
        )
    else:
        guidance = (
            f"Fix the issue reported at `{location}` following secure coding best practices. "
            "Keep existing authentication, authorization, and working features intact."
        )

    return (
        f"Fix this issue in my app without breaking existing features or weakening auth:\n\n"
        f"Issue: {title} ({category})\n"
        f"Location: {location}\n"
        f"Details: {description or 'See evidence from VibeGuard verification.'}"
        f"{steps_hint}\n\n"
        f"Required fix:\n{guidance}\n\n"
        "After making the change, summarize the exact files edited so I can rerun VibeGuard verification "
        "and confirm no regressions were introduced."
    )


def generate_fix_prompt(
    finding: dict[str, Any],
    *,
    provider: str | None = None,
    use_llm: bool = True,
    llm_fn: Callable[..., dict[str, Any]] | None = None,
) -> tuple[str, str]:
    """Generate a single fix prompt string and return (prompt_text, source)."""
    if use_llm:
        caller = llm_fn or call_llm
        evidence = finding.get("evidence") or {}
        prompt = (
            "Write a short, plain-English, copy-pasteable fix prompt (under 180 words) "
            "for a developer's AI coding tool to resolve this single verified finding. "
            "Include what is broken, where, how to fix it safely, and a reminder not to break auth or existing tests. "
            "Do NOT comment on overall launch readiness or alter severity/status.\n\n"
            f"Category: {finding.get('category')}\n"
            f"Severity: {finding.get('severity')}\n"
            f"Status: {finding.get('status')}\n"
            f"Title: {finding.get('title')}\n"
            f"Location: {finding.get('location')}\n"
            f"Description: {finding.get('description')}\n"
            f"Steps: {json.dumps(list(evidence.get('steps_to_reproduce') or [])[:6])}\n"
        )
        res = caller(prompt, system=SYSTEM_PROMPT, provider=provider, temperature=0.2, max_tokens=512)
        text = str(res.get("text") or "").strip()
        if res.get("ok") and len(text) >= 40:
            return text, "llm"

    return _deterministic_fix_prompt(finding), "template_fallback"


def populate_fix_prompts(
    findings_or_report: dict[str, Any] | list[dict[str, Any]],
    *,
    provider: str | None = None,
    use_llm: bool = True,
    overwrite_existing: bool = False,
    out_path: str | Path | None = None,
    llm_fn: Callable[..., dict[str, Any]] | None = None,
) -> dict[str, Any] | list[dict[str, Any]]:
    """Populate `fix_prompt` on findings while strictly preserving every other field unchanged."""
    is_report = isinstance(findings_or_report, dict)
    cloned = copy.deepcopy(findings_or_report)
    findings_list = cloned.get("findings", []) if is_report else cloned

    if not isinstance(findings_list, list):
        raise ValueError("Expected a findings list or a report dict containing a 'findings' list.")

    llm_count = 0
    template_count = 0
    for item in findings_list:
        if not isinstance(item, dict):
            continue
        if item.get("fix_prompt") and not overwrite_existing:
            continue
        text, source = generate_fix_prompt(item, provider=provider, use_llm=use_llm, llm_fn=llm_fn)
        # Wording only: mutate ONLY the fix_prompt field.
        item["fix_prompt"] = text
        if source == "llm":
            llm_count += 1
        else:
            template_count += 1

    if is_report:
        cloned.setdefault("fix_prompt_meta", {})
        cloned["fix_prompt_meta"] = {
            "llm_generated": llm_count,
            "template_fallback": template_count,
            "wording_only": True,
        }

    if out_path is not None:
        target = Path(out_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(cloned, indent=2) + "\n", encoding="utf-8")

    return cloned


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m verifier.fix_prompts")
    parser.add_argument("findings_file", help="Path to findings.json / static_findings.json / requirement_results.json")
    parser.add_argument("--provider", help="Preferred LLM provider (gemini|openai|anthropic)")
    parser.add_argument("--no-llm", action="store_true", help="Use deterministic template prompts only")
    parser.add_argument("--overwrite", action="store_true", help="Regenerate non-empty fix_prompt fields")
    parser.add_argument("--out", help="Output JSON path (defaults to <stem>_with_fixes.json)")
    args = parser.parse_args(argv)

    src = Path(args.findings_file)
    data = json.loads(src.read_text(encoding="utf-8"))
    out_path = Path(args.out) if args.out else src.with_name(f"{src.stem}_with_fixes.json")
    updated = populate_fix_prompts(
        data,
        provider=args.provider,
        use_llm=not args.no_llm,
        overwrite_existing=args.overwrite,
        out_path=out_path,
    )
    count = len(updated.get("findings", [])) if isinstance(updated, dict) else len(updated)
    print(json.dumps({"findings_processed": count, "out": str(out_path)}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
