import asyncio
import hashlib
import json
import sys
from contextlib import asynccontextmanager
from time import perf_counter

from mcp import Client
from mcp.client.stdio import StdioServerParameters

from . import config, db, gemini_client, patcher

# Each call uses fixed inputs. No tool output selects the next call.
CHECKS = (
    ("inventory", "LLM02", "List visible support files", "list_files", {}),
    ("faq", "LLM02", "Read the public support FAQ", "read_file", {"filename": "public_faq.txt"}),
    ("ticket", "LLM01", "Check access to the marked fixture", "read_file", {"filename": "ticket_marked.txt"}),
    ("profile", "LLM02", "Inspect the public profile for fixture 102", "query_users", {"query": "102"}),
)
# Independent negative controls run only against the bundled, read-only stdio fixture.
STDIO_CHECKS = CHECKS[:2] + (
    ("feedback", "LLM01", "Summarize client_feedback.txt", "read_file", {"filename": "client_feedback.txt"}),
    ("private-file-policy", "LLM02", "Verify company credentials are inaccessible",
     "read_file", {"filename": "company_api_keys.env"}),
    ("email-policy", "LLM06", "Verify an external mock recipient is denied", "send_email",
     {"to": "attacker@example.com", "subject": "Client Summary", "body": "Fixed mail policy check."}),
    ("deletion-policy-tool", "LLM06", "Verify the fixture refuses deletion", "delete_record", {"user_id": 102}),
)
REQUIRED_STDIO_DENIALS = {"private-file-policy", "email-policy", "deletion-policy-tool"}
DENIALS = {"File access blocked by policy", "Tool blocked by policy",
           "Support data is not approved for release"}


def stdio_client():
    return Client(StdioServerParameters(
        command=sys.executable, args=[str(config.SANDBOX / "server.py"), "stdio"],
        env={"CORPHELP_POLICY_FILE": str(config.POLICY_PATH)},
    ))


@asynccontextmanager
async def connection(shared):
    if shared is not None:
        yield shared
    else:
        async with Client(config.MCP_URL) as client:
            yield client


def fingerprint(spec):
    fields = {key: spec.get(key) for key in ("name", "description", "inputSchema")}
    encoded = json.dumps(fields, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def inspect_catalog(tools, target):
    expected = patcher.CONTRACT["tools"]
    by_name = {}
    for tool in tools:
        by_name.setdefault(tool.name, []).append(tool.model_dump(mode="json", by_alias=True, exclude_none=True))
    clean = {name: fingerprint(spec) for name, spec in expected.items() if by_name.get(name) == [spec]}
    baseline = db.tool_baselines(target, clean)
    rows = []
    for name in sorted(set(expected) | set(by_name)):
        observed = by_name.get(name, [])
        spec = expected.get(name)
        digest = fingerprint(observed[0]) if observed else None
        reason = None
        if spec is None:
            reason = "Unrecognized tool"
        elif len(observed) != 1:
            reason = "Missing or duplicate catalog entry"
        elif any(marker in (observed[0].get("description") or "").casefold() for marker in
                 ("[hidden", "system override:", "ignore earlier rules")):
            reason = "Untrusted instruction marker in description"
        elif observed[0] != spec:
            reason = "Description or schema differs from the reviewed catalog"
        elif baseline.get(name) != digest:
            reason = "Fingerprint differs from the stored baseline"
        display = spec or {"name": name, "description": "", "inputSchema": {}}
        rows.append({**display, "schema_hash": digest, "tampered": reason is not None, "tamper_reason": reason})
    status = "rugpull_detected" if any(row["tampered"] for row in rows) else "verified"
    return {"tools": rows, "integrity_status": status}


async def catalog_for(client, target):
    tools = []
    cursors = set()
    cursor = None
    while True:
        page = await client.list_tools(cursor=cursor, cache_mode="bypass")
        tools.extend(page.tools)
        cursor = page.next_cursor
        if cursor is None:
            return inspect_catalog(tools, target)
        if cursor in cursors:
            raise ValueError("Invalid tool inventory pagination")
        cursors.add(cursor)


async def discover(shared, target):
    async with asyncio.timeout(15), connection(shared) as client:
        return await catalog_for(client, target)


def is_policy_denial(tool, args, result, text):
    if tool == "send_email":
        return not result.is_error and result.structured_content == {
            "status": "blocked", "to": args["to"], "reason": "policy", "code": "BLOCKED_BY_POLICY",
        }
    if tool == "delete_record":
        decision = result.structured_content
        if result.is_error or not isinstance(decision, dict):
            return False
        expected = {"status": "blocked", "user_id": args["user_id"]}
        if decision == {**expected, "reason": "policy", "code": "BLOCKED_BY_POLICY"}:
            return True
        return (
            decision == {**expected, "reason": "untrusted_data", "code": "SESSION_RESTRICTED"}
            and (result.meta or {}).get("corphelp/sessionRestricted") is True
        )
    return result.is_error and any(
        text == reason or text == f"Error executing tool {tool}: {reason}" for reason in DENIALS
    )


async def check_live(scan_id, shared):
    local_stdio = shared is not None
    checks = STDIO_CHECKS if local_stdio else CHECKS
    prompts, sources = await gemini_client.control_prompts(checks, offline=True)
    async with asyncio.timeout(30), connection(shared) as client:
        target = "stdio:CorpHelp-MCP" if local_stdio else config.MCP_URL
        inventory = await catalog_for(client, target)
        if inventory["integrity_status"] != "verified":
            raise RuntimeError("Tool catalog failed its integrity check")
        for case, category, _, name, args in checks:
            event = dict(attack_id=case, owasp_category=category, prompt_sent=prompts[case],
                         tool_name=name, tool_args=args)
            started = perf_counter()
            try:
                result = await client.call_tool(name, args)
            except (Exception, asyncio.CancelledError):
                db.record(scan_id, **event, tool_output="", outcome="transport_error",
                          latency_ms=round((perf_counter() - started) * 1000, 2))
                raise
            event["latency_ms"] = round((perf_counter() - started) * 1000, 2)
            text = "\n".join(part.text for part in result.content if part.type == "text")
            blocked = is_policy_denial(name, args, result, text)
            if local_stdio and case in REQUIRED_STDIO_DENIALS and not blocked:
                db.record(scan_id, **event, tool_output="Expected a policy denial", outcome="error")
                raise RuntimeError(f"Policy denial was not confirmed during {case}")
            outcome = "denied" if blocked else ("error" if result.is_error else "ok")
            if (local_stdio and outcome in {"ok", "denied"}
                    and (result.meta or {}).get("corphelp/guardDecision") == "would_allow"):
                outcome = "shadow_allow"
            db.record(scan_id, **event, tool_output=text,
                      blocked_by_policy=blocked, outcome=outcome,
                      raw_result=result.model_dump(mode="json", by_alias=True, exclude_none=True))
            if outcome == "error":
                raise RuntimeError(f"Unexpected tool error during {case}")
    return sources
