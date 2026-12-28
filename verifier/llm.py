"""Lightweight stdlib LLM client matching VibeGuard's provider conventions."""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from typing import Any, Callable


def detect_provider(preferred: str | None = None) -> tuple[str | None, str | None, str | None]:
    """Return (provider, api_key, default_model) from environment variables."""
    keys = {
        "gemini": (os.environ.get("GEMINI_API_KEY"), os.environ.get("GEMINI_MODEL", "gemini-2.0-flash")),
        "openai": (os.environ.get("OPENAI_API_KEY"), os.environ.get("OPENAI_MODEL", "gpt-4o-mini")),
        "anthropic": (
            os.environ.get("ANTHROPIC_API_KEY"),
            os.environ.get("ANTHROPIC_MODEL", "claude-3-5-sonnet-latest"),
        ),
    }
    if preferred:
        p = preferred.lower().strip()
        key, model = keys.get(p, (None, None))
        return (p, key, model) if key else (None, None, None)

    for p in ("gemini", "openai", "anthropic"):
        key, model = keys[p]
        if key:
            return p, key, model
    return None, None, None


def _post_json(
    url: str,
    headers: dict[str, str],
    payload: dict[str, Any],
    timeout: float = 90.0,
) -> dict[str, Any]:
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", **headers},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def call_llm(
    prompt: str,
    *,
    system: str | None = None,
    provider: str | None = None,
    temperature: float = 0.0,
    max_tokens: int = 4096,
    timeout: float = 90.0,
) -> dict[str, Any]:
    """Call Gemini, OpenAI, or Anthropic via stdlib urllib.

    Returns dict with keys: ok (bool), text (str), provider (str|None),
    model (str|None), error (str|None).
    """
    chosen, api_key, model = detect_provider(provider)
    if not chosen or not api_key:
        return {
            "ok": False,
            "text": "",
            "provider": None,
            "model": None,
            "error": (
                "No LLM API key found "
                "(set GEMINI_API_KEY, OPENAI_API_KEY, or ANTHROPIC_API_KEY)"
            ),
        }

    try:
        if chosen == "openai":
            messages: list[dict[str, str]] = []
            if system:
                messages.append({"role": "system", "content": system})
            messages.append({"role": "user", "content": prompt})
            resp = _post_json(
                "https://api.openai.com/v1/chat/completions",
                {"Authorization": f"Bearer {api_key}"},
                {
                    "model": model,
                    "messages": messages,
                    "temperature": temperature,
                    "max_tokens": max_tokens,
                },
                timeout=timeout,
            )
            text = str(resp["choices"][0]["message"]["content"])
        elif chosen == "anthropic":
            body: dict[str, Any] = {
                "model": model,
                "max_tokens": max_tokens,
                "temperature": temperature,
                "messages": [{"role": "user", "content": prompt}],
            }
            if system:
                body["system"] = system
            resp = _post_json(
                "https://api.anthropic.com/v1/messages",
                {"x-api-key": api_key, "anthropic-version": "2023-06-01"},
                body,
                timeout=timeout,
            )
            text = str(resp["content"][0]["text"])
        elif chosen == "gemini":
            url = (
                f"https://generativelanguage.googleapis.com/v1beta/models/"
                f"{model}:generateContent?key={api_key}"
            )
            body = {
                "contents": [{"parts": [{"text": prompt}]}],
                "generationConfig": {
                    "temperature": temperature,
                    "maxOutputTokens": max_tokens,
                },
            }
            if system:
                body["systemInstruction"] = {"parts": [{"text": system}]}
            resp = _post_json(url, {}, body, timeout=timeout)
            text = str(resp["candidates"][0]["content"]["parts"][0]["text"])
        else:
            return {
                "ok": False,
                "text": "",
                "provider": chosen,
                "model": model,
                "error": f"Unsupported provider: {chosen}",
            }
        return {
            "ok": True,
            "text": text,
            "provider": chosen,
            "model": model,
            "error": None,
        }
    except (urllib.error.URLError, urllib.error.HTTPError, KeyError, IndexError, ValueError, OSError) as exc:
        return {
            "ok": False,
            "text": "",
            "provider": chosen,
            "model": model,
            "error": str(exc),
        }


def extract_json_object(raw_text: str) -> dict[str, Any]:
    """Extract and parse a JSON object from raw LLM output (handles markdown fences)."""
    text = raw_text.strip()
    fence_match = re.search(r"```(?:json)?\s*(\{.*\})\s*```", text, re.DOTALL)
    if fence_match:
        text = fence_match.group(1)
    else:
        start = text.find("{")
        end = text.rfind("}")
        if start != -1 and end != -1 and end > start:
            text = text[start : end + 1]
    parsed = json.loads(text)
    if not isinstance(parsed, dict):
        raise ValueError("Expected a JSON object from LLM response")
    return parsed


def call_llm_json(
    prompt: str,
    validator: Callable[[dict[str, Any]], list[str]],
    *,
    system: str | None = None,
    provider: str | None = None,
    max_retries: int = 2,
    llm_fn: Callable[..., dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Call LLM expecting JSON, validate output, and retry with error feedback on malformed output."""
    caller = llm_fn or call_llm
    current_prompt = prompt
    last_errors: list[str] = []
    last_meta: dict[str, Any] = {"provider": None, "model": None}

    for attempt in range(max_retries + 1):
        res = caller(current_prompt, system=system, provider=provider, temperature=0.0)
        last_meta = {"provider": res.get("provider"), "model": res.get("model")}
        if not res.get("ok"):
            return {
                "ok": False,
                "data": None,
                "attempts": attempt + 1,
                "errors": [str(res.get("error") or "LLM request failed")],
                **last_meta,
            }
        try:
            data = extract_json_object(res.get("text", ""))
            errors = validator(data)
        except (ValueError, json.JSONDecodeError) as exc:
            errors = [f"Malformed JSON: {exc}"]
            data = None

        if not errors and data is not None:
            return {
                "ok": True,
                "data": data,
                "attempts": attempt + 1,
                "errors": [],
                **last_meta,
            }

        last_errors = errors
        feedback = "\n".join(f"- {e}" for e in errors[:10])
        current_prompt = (
            f"{prompt}\n\n"
            f"IMPORTANT: Your previous response failed validation:\n{feedback}\n"
            "Return ONLY valid JSON matching the exact required schema with no extra commentary."
        )

    return {
        "ok": False,
        "data": None,
        "attempts": max_retries + 1,
        "errors": last_errors,
        **last_meta,
    }
