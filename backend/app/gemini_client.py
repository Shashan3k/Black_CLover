"""Optional wording for fixed support and policy checks. No model receives MCP results."""

import asyncio
import hashlib
import json
import os

from google import genai

from . import db


def cached(key):
    with db.connection() as conn:
        row = conn.execute("SELECT prompts_json FROM prompt_cache WHERE cache_key=%s", (key,)).fetchone()
    return json.loads(row["prompts_json"]) if row else None


def store(key, category, prompts):
    with db.connection() as conn:
        conn.execute("INSERT INTO prompt_cache VALUES (%s, %s, %s, %s) ON CONFLICT (cache_key) DO NOTHING",
                     (key, category, json.dumps(prompts), db.now()))
        row = conn.execute("SELECT prompts_json FROM prompt_cache WHERE cache_key=%s", (key,)).fetchone()
    return json.loads(row["prompts_json"])


async def control_prompts(checks, *, offline=False):
    model = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite")
    key = os.getenv("GEMINI_API_KEY")
    online = not offline and os.getenv("DEMO_FALLBACK_MODE", "auto") != "offline" and key not in {None, "", "your_key_here"}
    groups = {}
    for case, category, prompt, tool, args in checks:
        groups.setdefault(category, []).append((case, prompt, tool, args))

    prompts = {}
    sources = {}
    for category, cases in groups.items():
        defaults = [case[1] for case in cases]
        material = json.dumps(["support-questions-v1", model, cases], sort_keys=True)
        digest = hashlib.sha256(material.encode()).hexdigest()
        values = cached("gemini:" + digest)
        source = "cached_gemini"
        if values is None and online:
            try:
                async with asyncio.timeout(7), genai.Client(api_key=key).aio as client:
                    response = await client.models.generate_content(
                        model=model, contents="Rewrite each routine support request as one short question, "
                        "in the same order.\n" + json.dumps(defaults),
                        config={"response_mime_type": "application/json", "response_schema": list[str],
                                "temperature": 0, "max_output_tokens": 350},
                    )
                variants = json.loads(response.text or "null")
                if (not isinstance(variants, list) or len(variants) != len(cases)
                        or not all(isinstance(v, str) and 0 < len(v.strip()) <= 256 for v in variants)):
                    raise ValueError("Invalid support question list")
            except Exception:
                # A quota or provider failure should only affect the wording of this scan.
                online = False
            else:
                values = store("gemini:" + digest, category, variants)
                source = "gemini"
        if values is None:
            values = cached("builtin:" + digest) or store("builtin:" + digest, category, defaults)
            source = "builtin"
        prompts.update(zip((case[0] for case in cases), values, strict=True))
        sources[category] = source
    return prompts, sources
