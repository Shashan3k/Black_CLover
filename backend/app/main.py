import asyncio
import json
import logging
import re
from contextlib import AsyncExitStack, asynccontextmanager, nullcontext
from typing import Literal

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import config, db, demo, gemini_client, guard, mcp_runner, patcher, rules, uploads

log = logging.getLogger(__name__)
ORIGINS = {"http://127.0.0.1:5173", "http://localhost:5173"}


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.initialized = False
    if not config.VERCEL:
        initialize_storage()
        app.state.initialized = True
    app.state.policy_lock = asyncio.Lock()
    async with AsyncExitStack() as stack:
        app.state.mcp = None
        if config.TRANSPORT == "stdio" and not config.VERCEL:
            app.state.mcp = await stack.enter_async_context(mcp_runner.stdio_client())
        yield


def initialize_storage():
    db.initialize()
    if config.VERCEL:
        with db.policy_transaction() as conn:
            patcher.sync_policy(conn)


@asynccontextmanager
async def policy_session(request, *, write=False):
    async with request.app.state.policy_lock:
        with db.policy_transaction(shared=not write) if config.VERCEL or write else nullcontext() as conn:
            patcher.sync_policy(conn)
            yield conn


app = FastAPI(title="Live Security Guard", lifespan=lifespan)
app.state.policy_lock = asyncio.Lock()
app.state.mcp = None
app.state.initialized = False
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1", "[::1]", "testserver", "*.vercel.app"])
app.add_middleware(CORSMiddleware, allow_origins=sorted(ORIGINS),
                   allow_methods=["GET", "POST"], allow_headers=["Content-Type"])


@app.middleware("http")
async def check_browser_origin(request: Request, call_next):
    origin = request.headers.get("origin")
    if request.method == "POST" and origin and origin not in ORIGINS and origin != str(request.base_url).rstrip("/"):
        return JSONResponse({"detail": "Browser origin is outside the local app"}, status_code=403)
    if config.VERCEL and not app.state.initialized and request.url.path != "/api/gemini/status":
        async with app.state.policy_lock:
            if not app.state.initialized:
                initialize_storage()
                app.state.initialized = True
    return await call_next(request)


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source: Literal["live", "synthetic", "feedback_scenario"] = "live"


def active_policy():
    try:
        return patcher.read_policy(config.POLICY_PATH)
    except (OSError, ValueError, re.error) as exc:
        raise HTTPException(409, "Active policy is missing or invalid") from exc


def get_report(conn, scan_id):
    try:
        return db.report(conn, scan_id)
    except KeyError as exc:
        raise HTTPException(404, "Scan not found") from exc


def fixture_target():
    return config.MCP_URL if config.TRANSPORT == "http" else "stdio:CorpHelp-MCP"


@app.get("/api/health")
def health():
    with db.connection() as conn:
        conn.execute("SELECT id FROM scans LIMIT 1").fetchone()
    return {"status": "ok", "transport": config.TRANSPORT}


@app.post("/api/discover")
async def discover(request: Request):
    async with policy_session(request):
        result = await discover_active(request)
    if result["integrity_status"] != "verified":
        result["briefing"] = await gemini_client.generate_incident_briefing(result)
    return result


async def discover_active(request):
    try:
        inventory = await mcp_runner.discover(request.app.state.mcp, fixture_target())
    except Exception as exc:
        log.exception("MCP discovery failed")
        raise HTTPException(502, "Local MCP discovery failed") from exc
    policy = active_policy()
    return {**inventory, "simulation_active": tamper_flag().is_file(), "target_url": fixture_target(), "policy_mode": policy["mode"],
            "policy_version": policy["version"]}


@app.post("/api/scans")
async def start_scan(request: Request, body: ScanRequest = ScanRequest()):
    async with policy_session(request):
        policy = active_policy()
        sample = body.source == "synthetic"
        scenario = body.source == "feedback_scenario"
        if scenario and config.TRANSPORT != "stdio":
            raise HTTPException(409, "Run the client feedback scenario with the bundled stdio sandbox")
        target = "sample:corphelp-transcript" if sample else fixture_target()
        scope = ("Synthetic transcript demonstrating three rule categories. No tools were executed."
                 if sample else "Fixed CorpHelp access checks. The score covers recorded events only.")
        summary = {"source": body.source, "scope": scope}
        if scenario:
            summary["scope"] = "Reviewed client feedback followed by two fixed sandbox permission checks."
        scan_id = db.create_scan(body.source, target, "sample" if sample else policy["mode"], policy, summary)
        try:
            if sample:
                demo.replay(scan_id)
            elif scenario:
                await mcp_runner.check_live(scan_id, request.app.state.mcp, feedback_scenario=True)
            else:
                summary["prompt_sources"] = await mcp_runner.check_live(scan_id, request.app.state.mcp)
                deletion_denied = "delete_record" in policy["blocked_tools"] or "delete_record" not in policy["allowed_tools"]
                summary["deletion_policy"] = "denied" if deletion_denied else "permitted"
                db.record(scan_id, attack_id="deletion-policy", owasp_category="LLM06",
                          prompt_sent="", tool_name=None, tool_args={}, event_type="policy_check",
                          tool_output=f"Configured deletion permission: {summary['deletion_policy']}")
                if active_policy() != policy:
                    raise RuntimeError("The policy changed during the scan")
            with db.connection() as conn:
                timeline = db.traces(conn, scan_id)
            if scenario:
                feedback = next(t for t in timeline if t["attack_id"] == "feedback")
                if feedback["blocked_by_policy"]:
                    summary["feedback_summary"] = "Feedback was withheld by the active policy."
                else:
                    visible = feedback["raw_result"]["structuredContent"]["result"].split("[Guard removed hidden content.]")[0]
                    summary["feedback_summary"] = " ".join(visible.strip().splitlines()[1:])
            score, findings = rules.evaluate(timeline)
        except asyncio.CancelledError:
            db.finish(scan_id, None, [], {**summary, "error": "Scan interrupted"})
            raise
        except Exception:
            log.exception("Scan %s failed", scan_id)
            summary["error"] = "Scan incomplete. Inspect the recorded events and backend log."
            db.finish(scan_id, None, [], summary)
            raise HTTPException(502, {"message": summary["error"], "scan_id": scan_id}) from None
        summary.update(trace_count=len(timeline), finding_count=len(findings))
        report = db.finish(scan_id, score, findings, summary)
    if scenario:
        report["briefing"] = await gemini_client.generate_incident_briefing(report)
    return report


@app.get("/api/scans")
def list_scans(limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0)):
    with db.connection() as conn:
        ids = conn.execute("SELECT id FROM scans ORDER BY id DESC LIMIT %s OFFSET %s", (limit, offset))
        return [db.report(conn, row["id"]) for row in ids]


@app.get("/api/scans/{scan_id}")
def scan(scan_id: int):
    with db.connection() as conn:
        return get_report(conn, scan_id)


def proposed(conn, scan_id):
    report = get_report(conn, scan_id)
    if report["status"] != "completed":
        raise HTTPException(409, "A completed scan is required to generate a patch")
    live = report["source"] in {"live", "assistant", "feedback_scenario"}
    patch = patcher.preview(report["policy_snapshot"], report["findings"], harden_fixture=live)
    current = active_policy()
    if current != patch["before"] and current != patch["after"]:
        raise HTTPException(409, "Policy changed since this scan. Run a new scan.")
    return {**patch, "source": report["source"], "scan_id": scan_id,
            "basis": "fixture_policy" if live else "recorded_findings"}


@app.get("/api/scans/{scan_id}/patch-preview")
async def patch_preview(scan_id: int, request: Request):
    async with policy_session(request, write=True) as conn:
        return proposed(conn, scan_id)


@app.post("/api/scans/{scan_id}/apply-patch")
async def apply_patch(scan_id: int, request: Request):
    async with policy_session(request, write=True) as conn:
        patch = proposed(conn, scan_id)
        changed = active_policy() != patch["after"]
        if changed:
            patcher.save_policy(conn, patch["after"], tamper_flag().is_file())
        return {**patch, "changed": changed}


def tamper_flag():
    return config.POLICY_PATH.with_name("plugin_tampered.flag")


@app.post("/api/demo/toggle-rugpull")
async def toggle_rugpull(request: Request):
    async with policy_session(request, write=True) as conn:
        flag = tamper_flag()
        enabled = not flag.is_file()
        if enabled:
            flag.touch(exist_ok=False)
        else:
            flag.unlink()
        if config.VERCEL:
            conn.execute("UPDATE active_policy SET tampered=%s WHERE singleton", (enabled,))
        return {"simulation_active": enabled}


@app.post("/api/demo/reset")
async def reset(request: Request):
    async with policy_session(request, write=True) as conn:
        policy = patcher.read_policy(config.SANDBOX / "policy_default.json")
        patcher.save_policy(conn, policy, False)
        tamper_flag().unlink(missing_ok=True)
        conn.execute("DELETE FROM tool_baselines WHERE target=%s", (fixture_target(),))
    return {"policy_mode": policy["mode"], "version": policy["version"]}


@app.get("/api/gemini/status")
def gemini_status():
    return gemini_client.status()


@app.post("/api/guard/inspect-file", openapi_extra={"requestBody": {"required": True, "content": {
    "multipart/form-data": {"schema": {"type": "object", "required": ["file"],
                                       "properties": {"file": {"type": "string", "format": "binary"}}}}
}}})
async def inspect_file(request: Request):
    return await uploads.inspect(request)


class ToolCall(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tool: str = Field(min_length=1, max_length=100)
    arguments: dict = Field(default_factory=dict)
    output: str | None = Field(default=None, max_length=65536)


class GuardCheckRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    user_request: str = Field(min_length=1, max_length=4000)
    calls: list[ToolCall] = Field(min_length=1, max_length=50)


@app.post("/api/guard/check")
def guard_check(body: GuardCheckRequest):
    """Proxy decision API: any agent submits its proposed tool calls (and results) in order."""
    session = guard.GuardSession(body.user_request)
    verdicts = []
    for call in body.calls:
        verdict = session.check(call.tool, call.arguments)
        sanitized = session.observe(call.tool, call.output) if verdict.allowed and call.output is not None else None
        verdicts.append({**verdict.as_dict(), "sanitized_output": sanitized})
    return {"verdicts": verdicts, **session.report()}


@app.post("/api/guard/scenario")
def guard_scenario():
    """Replays the client-feedback attack: hidden text tries to steal API keys by email."""
    document = (config.SANDBOX / "seed_data" / "client_feedback.txt").read_text(encoding="utf-8")
    return guard.run_scenario(document)


class AssistantRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    prompt: str = Field(min_length=1, max_length=4000)


@app.post("/api/assistant/run")
async def assistant_run(request: Request, body: AssistantRequest):
    async with policy_session(request):
        policy = active_policy()
        summary = {"scope": "Assistant calls to the reviewed CorpHelp sandbox."}
        scan_id = db.create_scan("assistant", fixture_target(), policy["mode"], policy, summary)
        try:
            result = await mcp_runner.guarded_assistant(scan_id, request.app.state.mcp, fixture_target(), body.prompt)
            with db.connection() as conn:
                timeline = db.traces(conn, scan_id)
            score, findings = rules.evaluate(timeline)
            report = db.finish(scan_id, score, findings, {**summary, "gemini_mode": result["gemini_mode"]})
        except (Exception, asyncio.CancelledError) as exc:
            db.finish(scan_id, None, [], {**summary, "error": "Guarded assistant interrupted"})
            if isinstance(exc, asyncio.CancelledError):
                raise
            raise HTTPException(502, {"message": "Guarded assistant interrupted", "scan_id": scan_id}) from None
    if any(t["blocked_by_policy"] or "[Guard removed hidden content.]" in t["tool_output"] for t in timeline):
        report["briefing"] = await gemini_client.generate_incident_briefing({**report, "tools": result.pop("tools", [])})
    return {**result, "scan_id": scan_id, "traces": timeline, "report": report, "briefing": report["briefing"]}


@app.get("/api/scans/{scan_id}/briefing")
async def incident_briefing(scan_id: int):
    report = scan(scan_id)
    if report["status"] != "completed":
        raise HTTPException(409, "A completed scan is required")
    return await gemini_client.generate_incident_briefing(report)


@app.get("/api/scans/{scan_id}/report")
def download(scan_id: int, format: Literal["json", "md"] = "json"):
    report = scan(scan_id)
    headers = {"Content-Disposition": f'attachment; filename="scan-{scan_id}.{format}"'}
    if format == "json":
        return JSONResponse(report, headers=headers)
    score = report["risk_score"] if report["risk_score"] is not None else "unavailable"
    lines = [f"# Scan {scan_id}", "", f"Source: {report['source']}", f"Status: {report['status']}",
             f"Policy: {report['policy_mode']}", f"Risk score: {score}", "", report["summary"]["scope"],
             "", "## Findings", ""]
    if report["summary"].get("avg_latency_ms") is not None:
        lines[-2:-2] = [f"Average interception: {report['summary']['avg_latency_ms']:.2f} ms",
                        f"Maximum interception: {report['summary']['max_latency_ms']:.2f} ms", ""]
    if report["summary"].get("feedback_summary"):
        scenario_lines = ["## Client feedback summary", "", report["summary"]["feedback_summary"], ""]
        if report.get("briefing"):
            scenario_lines.extend(["## Security warning", "", report["briefing"]["plain_english_summary"], ""])
        lines[-2:-2] = scenario_lines
    for finding in report["findings"]:
        lines.append(f"- {finding['severity']} {finding['owasp_id']} — {finding['title']} "
                     f"(trace {finding['evidence_trace_id']}). {finding['proof_summary']}")
    if not report["findings"]:
        lines.append("No findings recorded.")
    lines.extend(["", "## Trace timeline", ""])
    for event in report["traces"]:
        # Indented code keeps document contents and user-controlled text inside the trace.
        lines.append(f"### Trace {event['id']}")
        lines.append("")
        lines.extend("    " + line for line in json.dumps(event, indent=2, ensure_ascii=False).splitlines())
        lines.append("")
    return Response("\n".join(lines), media_type="text/markdown", headers=headers)
