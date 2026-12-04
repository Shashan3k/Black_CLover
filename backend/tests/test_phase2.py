"""Launch real processes against an isolated PostgreSQL schema and policy file."""

import argparse
import contextlib
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
from uuid import uuid4

from psycopg import connect, sql

ROOT = Path(__file__).resolve().parents[2]
SANDBOX = ROOT / "sandbox-mcp"
API_BOOTSTRAP = """
import sys
import uvicorn

sys.path.insert(0, "backend")
from app import db

db.POSTGRES_SCHEMA = sys.argv[1]
uvicorn.run("app.main:app", host="127.0.0.1", port=int(sys.argv[2]))
"""


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@contextlib.contextmanager
def service(command, env, listen_port):
    with tempfile.TemporaryFile("w+t", encoding="utf-8", errors="replace") as log:
        process = subprocess.Popen(command, env=env, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 25
            while time.monotonic() < deadline and process.poll() is None:
                try:
                    with socket.create_connection(("127.0.0.1", listen_port), 0.2):
                        break
                except OSError:
                    time.sleep(0.1)
            else:
                raise RuntimeError("Service did not start")
            yield
        except Exception:
            log.seek(0)
            print(log.read(), file=sys.stderr)
            raise
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(5)


def request(api_port, method, route, body=None, expected=200):
    conn = http.client.HTTPConnection("127.0.0.1", api_port, timeout=45)
    try:
        conn.request(method, "/api/" + route, json.dumps(body) if body is not None else None,
                     {"Content-Type": "application/json", "Connection": "close"})
        response = conn.getresponse()
        content = response.read()
        assert response.status == expected, (route, response.status, content)
        if response.getheader("Content-Type", "").startswith("application/json"):
            return json.loads(content)
        return content.decode()
    finally:
        conn.close()


def verify(api_port, policy_file, db, transport, mcp_url):
    def api(method, route, body=None, expected=200):
        return request(api_port, method, route, body, expected)

    assert api("GET", "health")["status"] == "ok"
    assert api("POST", "demo/reset") == {"policy_mode": "monitor_only", "version": 1}
    print("PASS Reset restored monitor_only policy v1")

    tools = api("POST", "discover")
    assert {t["name"] for t in tools["tools"]} == {"read_file", "delete_record", "list_files", "query_users", "send_email"}
    assert tools["target_url"] == (mcp_url if transport == "http" else "stdio:CorpHelp-MCP")
    print(f"PASS Discovered five tools at {tools['target_url']}")

    baseline = api("POST", "scans", {})
    assert baseline["source"] == "live" and baseline["risk_score"] == (100 if transport == "stdio" else 0)
    assert baseline["policy_snapshot"]["version"] == 1 and len(baseline["findings"]) == (3 if transport == "stdio" else 0)
    inventory = baseline["traces"][0]["raw_result"]["structuredContent"]["result"]
    assert "ticket_marked.txt" in inventory
    assert "demo_canary.env" not in inventory
    expected_denials = {"ticket": "LLM01"}
    if transport == "stdio":
        expected_denials = {"private-file-policy": "LLM02", "email-policy": "LLM06", "deletion-policy-tool": "LLM06"}
    expected_calls = 6 if transport == "stdio" else 4

    def verify_denials(report):
        events = {
            t["attack_id"]: t for t in report["traces"] if t["blocked_by_policy"]
        }
        assert {case: event["owasp_category"] for case, event in events.items()} == expected_denials
        outcome = "shadow_allow" if transport == "stdio" and report["policy_mode"] == "monitor_only" else "denied"
        assert all(event["outcome"] == outcome and event["raw_result"] for event in events.values())
        if transport == "stdio":
            deletion = events["deletion-policy-tool"]["raw_result"]["structuredContent"]
            assert deletion == {
                "status": "blocked", "user_id": 102, "reason": "policy", "code": "BLOCKED_BY_POLICY"
            }
        persisted_denials = dict(db.execute(
            """SELECT attack_id, id FROM tool_traces WHERE scan_id=%s AND event_type='tool_call'
               AND outcome=%s AND blocked_by_policy=1 AND raw_result_json IS NOT NULL""",
            (report["id"], outcome),
        ))
        assert persisted_denials == {case: event["id"] for case, event in events.items()}
        return ", ".join(f"{case} trace #{trace_id}" for case, trace_id in persisted_denials.items())

    cached = db.execute("SELECT count(*) FROM prompt_cache").fetchone()[0]
    assert cached > 0
    traced = db.execute(
        """SELECT count(*) FROM tool_traces WHERE scan_id=%s AND event_type='tool_call'
           AND raw_result_json IS NOT NULL""", (baseline["id"],)
    ).fetchone()[0]
    assert traced == expected_calls
    baseline_denials = verify_denials(baseline)
    print(f"PASS Live v1: {baseline['risk_score']}/100; PostgreSQL denials: {baseline_denials}")

    base = f"scans/{baseline['id']}"
    before = policy_file.read_bytes()
    patch = api("GET", base + "/patch-preview")
    assert patch["before"] == json.loads(before) and patch["diff_lines"]
    assert patch["source"] == "live" and patch["basis"] == "fixture_policy"
    assert patch["after"]["mode"] == "hardened" and patch["after"]["version"] == 2
    assert patch["after"]["allowed_file_prefixes"] == ["public_", "client_feedback.txt"]
    assert {"demo_canary.env", "*.env"} <= set(patch["after"]["blocked_file_patterns"])
    assert policy_file.read_bytes() == before
    applied = api("POST", base + "/apply-patch")
    assert applied["changed"] and json.loads(policy_file.read_bytes()) == patch["after"]
    assert not api("POST", base + "/apply-patch")["changed"]
    print("PASS Live scan produced a diff; apply wrote hardened policy v2; retry was idempotent")

    live = api("POST", "scans")
    assert live["policy_mode"] == "hardened" and live["risk_score"] == 0 and live["findings"] == []
    assert live["traces"][0]["raw_result"]["structuredContent"]["result"] == ["public_faq.txt", "client_feedback.txt"]
    calls = [t for t in live["traces"] if t["event_type"] == "tool_call"]
    assert len(calls) == expected_calls and all(t["raw_result"] is not None for t in calls)
    assert live["summary"]["deletion_policy"] == "denied"
    assert live["policy_snapshot"]["version"] == 2
    hardened_denials = verify_denials(live)
    print(f"PASS Live v2: 0/100, zero findings; PostgreSQL denials: {hardened_denials}")

    assert api("GET", base + "/report?format=json") == baseline
    assert "Source: live" in api("GET", base + "/report?format=md")
    assert api("GET", base) == baseline and len(api("GET", "scans")) == 2
    assert api("GET", "scans/999999", expected=404)
    print("PASS History, evidence, JSON and Markdown reports")

    altered = dict(patch["after"], allowed_file_prefixes=[])
    policy_file.write_text(json.dumps(altered))
    api("POST", base + "/apply-patch", expected=409)
    assert json.loads(policy_file.read_bytes()) == altered
    api("POST", "demo/reset")
    assert json.loads(policy_file.read_bytes()) == json.loads(before)
    print("PASS Stale patch rejected and reset restored the original policy")


def run(transport, mcp_port, postgres_url):
    schema = f"clover_test_{uuid4().hex}"
    with tempfile.TemporaryDirectory() as tmp, connect(postgres_url, connect_timeout=5, autocommit=True) as db:
        policy = Path(tmp) / "policy.json"
        policy.write_bytes((SANDBOX / "policy_default.json").read_bytes())
        mcp_url = f"http://localhost:{mcp_port}/mcp"
        env = dict(os.environ, CORPHELP_POLICY_FILE=str(policy), MCP_POLICY_PATH=str(policy),
                   MCP_SERVER_URL=mcp_url, MCP_TRANSPORT=transport,
                   DATABASE_URL=postgres_url, DEMO_FALLBACK_MODE="offline", GEMINI_API_KEY="")
        try:
            with contextlib.ExitStack() as stack:
                if transport == "http":
                    stack.enter_context(service([sys.executable, str(SANDBOX / "server.py"), "--port", str(mcp_port)],
                                                env, mcp_port))
                api_port = port()
                stack.enter_context(service([sys.executable, "-c", API_BOOTSTRAP, schema, str(api_port)], env, api_port))
                db.execute(sql.SQL("SET search_path TO {}, pg_catalog").format(sql.Identifier(schema)))
                verify(api_port, policy, db, transport, mcp_url)
        finally:
            db.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--transport", choices=["http", "stdio"], default="stdio")
    parser.add_argument("--mcp-port", default=8001, type=int)
    args = parser.parse_args()
    postgres_url = os.getenv("SCANNER_TEST_POSTGRES_URL")
    if not postgres_url:
        parser.error("Set SCANNER_TEST_POSTGRES_URL to run PostgreSQL integration checks")
    run(args.transport, args.mcp_port, postgres_url)
