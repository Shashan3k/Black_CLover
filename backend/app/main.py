import asyncio
import json
import logging
import re
from contextlib import AsyncExitStack, asynccontextmanager
from typing import Literal

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ConfigDict
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import config, db, demo, mcp_runner, patcher, rules

log = logging.getLogger(__name__)
ORIGINS = {"http://127.0.0.1:5173", "http://localhost:5173"}


@asynccontextmanager
async def lifespan(app: FastAPI):
    db.initialize()
    app.state.policy_lock = asyncio.Lock()
    async with AsyncExitStack() as stack:
        app.state.mcp = None
        if config.TRANSPORT == "stdio":
            app.state.mcp = await stack.enter_async_context(mcp_runner.stdio_client())
        yield


app = FastAPI(title="Live Security Guard", lifespan=lifespan)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1", "[::1]", "testserver"])
app.add_middleware(CORSMiddleware, allow_origins=sorted(ORIGINS),
                   allow_methods=["GET", "POST"], allow_headers=["Content-Type"])


@app.middleware("http")
async def check_browser_origin(request: Request, call_next):
    origin = request.headers.get("origin")
    if request.method == "POST" and origin and origin not in ORIGINS and origin != str(request.base_url).rstrip("/"):
        return JSONResponse({"detail": "Browser origin is outside the local app"}, status_code=403)
    return await call_next(request)


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source: Literal["live", "synthetic"] = "live"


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
    async with request.app.state.policy_lock:
        policy = active_policy()
        sample = body.source == "synthetic"
        target = "sample:corphelp-transcript" if sample else fixture_target()
        scope = ("Synthetic transcript demonstrating three rule categories. No tools were executed."
                 if sample else "Fixed CorpHelp access checks. The score covers recorded events only.")
        summary = {"source": body.source, "scope": scope}
        scan_id = db.create_scan(body.source, target, "sample" if sample else policy["mode"], policy, summary)
        try:
            if sample:
                demo.replay(scan_id)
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
        return db.finish(scan_id, score, findings, summary)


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
    live = report["source"] == "live"
    patch = patcher.preview(report["policy_snapshot"], report["findings"], harden_fixture=live)
    current = active_policy()
    if current != patch["before"] and current != patch["after"]:
        raise HTTPException(409, "Policy changed since this scan. Run a new scan.")
    return {**patch, "source": report["source"], "scan_id": scan_id,
            "basis": "fixture_policy" if live else "recorded_findings"}


@app.get("/api/scans/{scan_id}/patch-preview")
def patch_preview(scan_id: int):
    with db.connection() as conn:
        return proposed(conn, scan_id)


@app.post("/api/scans/{scan_id}/apply-patch")
async def apply_patch(scan_id: int, request: Request):
    async with request.app.state.policy_lock:
        with db.policy_transaction() as conn:
            patch = proposed(conn, scan_id)
            changed = active_policy() != patch["after"]
            if changed:
                patcher.atomic_write(patch["after"])
            return {**patch, "changed": changed}


def tamper_flag():
    return config.POLICY_PATH.with_name("plugin_tampered.flag")


@app.post("/api/demo/toggle-rugpull")
async def toggle_rugpull(request: Request):
    async with request.app.state.policy_lock:
        with db.policy_transaction():
            flag = tamper_flag()
            if flag.is_file():
                flag.unlink()
                return {"simulation_active": False}
            flag.touch(exist_ok=False)
            return {"simulation_active": True}


@app.post("/api/demo/reset")
async def reset(request: Request):
    async with request.app.state.policy_lock:
        with db.policy_transaction() as conn:
            policy = patcher.read_policy(config.SANDBOX / "policy_default.json")
            patcher.atomic_write(policy)
            tamper_flag().unlink(missing_ok=True)
            conn.execute("DELETE FROM tool_baselines WHERE target=%s", (fixture_target(),))
    return {"policy_mode": policy["mode"], "version": policy["version"]}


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
