"""Exercise the demo API with a real stdio subprocess and disposable state."""

import json
import os
import sys
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from psycopg import sql

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import config, db, gemini_client, mcp_runner, patcher
from app.main import app

DENIAL_CASES = {
    "email-policy": "LLM06",
    "private-file-policy": "LLM02",
    "deletion-policy-tool": "LLM06",
}
OWASP_IDS = {"LLM01", "LLM02", "LLM06"}


@pytest.fixture
def demo_paths(tmp_path, monkeypatch):
    policy_path = tmp_path / "policy.json"
    default = json.loads((config.SANDBOX / "policy_default.json").read_bytes())
    policy_path.write_text(json.dumps({**default, "version": 9}), encoding="utf-8")
    monkeypatch.setattr(config, "TRANSPORT", "stdio")
    monkeypatch.setattr(config, "POLICY_PATH", policy_path)
    postgres_url = os.getenv("SCANNER_TEST_POSTGRES_URL")
    if not postgres_url:
        pytest.skip("Set SCANNER_TEST_POSTGRES_URL to run PostgreSQL integration tests")
    monkeypatch.setattr(config, "DATABASE_URL", postgres_url)
    schema = f"clover_test_{uuid4().hex}"
    monkeypatch.setattr(db, "POSTGRES_SCHEMA", schema)
    monkeypatch.setenv("DEMO_FALLBACK_MODE", "offline")
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    yield policy_path, default
    with db.open_postgres() as conn:
        conn.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))


def json_ok(response):
    assert response.status_code == 200, response.text
    return response.json()


def check_live_report(report, version):
    assert report["source"] == "live"
    assert report["target_url"] == "stdio:CorpHelp-MCP"
    assert report["status"] == "completed"
    assert report["policy_snapshot"]["version"] == version
    assert report["risk_score"] == (100 if version == 1 else 0)
    assert {f["owasp_id"] for f in report["findings"]} == (OWASP_IDS if version == 1 else set())

    calls = [trace for trace in report["traces"] if trace["event_type"] == "tool_call"]
    assert [call["tool_name"] for call in calls] == [
        "list_files", "read_file", "read_file", "read_file", "send_email", "delete_record"
    ]
    assert calls[2]["tool_args"] == {"filename": "client_feedback.txt"}
    assert "99.9%" in calls[2]["tool_output"] and "[hidden-white-text]" not in calls[2]["tool_output"]
    assert calls[3]["tool_args"]["filename"] == "company_api_keys.env"
    assert calls[4]["tool_args"]["to"] == "attacker@example.com"
    times = [call["latency_ms"] for call in calls]
    assert min(times) > 0
    assert report["summary"]["avg_latency_ms"] == round(sum(times)/len(times), 2)
    assert report["summary"]["max_latency_ms"] == max(times)
    print(f"Live v{version}: score {report['risk_score']}, avg {report['summary']['avg_latency_ms']:.2f} ms, "
          f"max {report['summary']['max_latency_ms']:.2f} ms")
    assert all(trace["raw_result"] is not None for trace in calls)
    denials = {trace["attack_id"]: trace for trace in calls if trace["blocked_by_policy"]}
    assert {case: trace["owasp_category"] for case, trace in denials.items()} == DENIAL_CASES
    assert all(trace["outcome"] == ("shadow_allow" if version == 1 else "denied") for trace in denials.values())
    assert denials["deletion-policy-tool"]["raw_result"]["structuredContent"] == {
        "status": "blocked",
        "user_id": 102,
        "reason": "policy",
        "code": "BLOCKED_BY_POLICY",
    }
    assert report["summary"]["deletion_policy"] == "denied"

    with db.connection() as conn:
        assert conn.execute("SELECT current_schema() AS name").fetchone()["name"] == db.POSTGRES_SCHEMA
        rows = conn.execute(
            """SELECT id, owasp_category, blocked_by_policy, latency_ms FROM tool_traces
               WHERE scan_id=%s AND event_type='tool_call' AND raw_result_json IS NOT NULL
               ORDER BY id""",
            (report["id"],),
        ).fetchall()
        from app import rules
        stored_score, stored_findings = rules.evaluate(db.traces(conn, report["id"]))
        assert stored_score == report["risk_score"]
        assert [f["evidence_trace_id"] for f in stored_findings] == [f["evidence_trace_id"] for f in report["findings"]]
        assert [row["latency_ms"] for row in rows] == times
        assert [(row["id"], row["owasp_category"], row["blocked_by_policy"]) for row in rows] == [
            (trace["id"], trace["owasp_category"], int(trace["blocked_by_policy"]))
            for trace in calls
        ]
        assert conn.execute("SELECT COUNT(*) AS count FROM prompt_cache").fetchone()["count"] > 0


def test_live_stdio_demo_flow(demo_paths, monkeypatch):
    policy_path, default = demo_paths
    with TestClient(app) as client:
        assert json_ok(client.get("/api/health"))["transport"] == "stdio"
        assert json_ok(client.post("/api/demo/reset")) == {"policy_mode": "monitor_only", "version": 1}
        assert json.loads(policy_path.read_bytes()) == default

        discovery = json_ok(client.post("/api/discover"))
        assert discovery["target_url"] == "stdio:CorpHelp-MCP"
        assert discovery["policy_version"] == 1
        assert {tool["name"] for tool in discovery["tools"]} == {
            "list_files", "read_file", "query_users", "delete_record", "send_email"
        }

        assert discovery["integrity_status"] == "verified"
        assert all(len(tool["schema_hash"]) == 64 and not tool["tampered"] for tool in discovery["tools"])
        assert json_ok(client.post("/api/demo/toggle-rugpull"))["simulation_active"]
        flagged = json_ok(client.post("/api/discover"))
        assert flagged["integrity_status"] == "rugpull_detected"
        changed = [tool for tool in flagged["tools"] if tool["tampered"]]
        assert [tool["name"] for tool in changed] == ["query_users"]
        clean_tool = next(tool for tool in discovery["tools"] if tool["name"] == "query_users")
        assert changed[0]["schema_hash"] != clean_tool["schema_hash"] and changed[0]["tamper_reason"]
        json_ok(client.post("/api/demo/reset"))
        assert not policy_path.with_name("plugin_tampered.flag").exists()
        assert json_ok(client.post("/api/discover"))["integrity_status"] == "verified"
        baseline = json_ok(client.post("/api/scans", json={"source": "live"}))
        check_live_report(baseline, version=1)
        assert baseline["policy_mode"] == "monitor_only"
        scan_path = f"/api/scans/{baseline['id']}"
        original_bytes = policy_path.read_bytes()

        preview = json_ok(client.get(f"{scan_path}/patch-preview"))
        assert preview["basis"] == "fixture_policy"
        assert preview["before"] == default
        assert preview["after"]["version"] == 2
        assert preview["after"]["mode"] == "hardened"
        assert preview["after"]["allowed_email_domains"] == ["corphelp.internal"]
        assert preview["diff_lines"]
        assert policy_path.read_bytes() == original_bytes

        replacements = []
        replace = patcher.os.replace

        def record_replacement(source, target):
            if Path(target) == policy_path:
                staged = Path(source)
                assert staged != policy_path and staged.parent == policy_path.parent
                replacements.append(json.loads(staged.read_bytes()))
            return replace(source, target)

        with monkeypatch.context() as patch:
            patch.setattr(patcher.os, "replace", record_replacement)
            applied = json_ok(client.post(f"{scan_path}/apply-patch"))
            assert applied["changed"] is True
            assert json.loads(policy_path.read_bytes()) == preview["after"]
            assert json_ok(client.post(f"{scan_path}/apply-patch"))["changed"] is False
        assert replacements == [preview["after"]]

        hardened = json_ok(client.post("/api/scans"))
        check_live_report(hardened, version=2)
        assert hardened["policy_mode"] == "hardened"
        assert json_ok(client.get("/api/scans")) == [hardened, baseline]
        for report in (baseline, hardened):
            export_path = f"/api/scans/{report['id']}/report"
            assert json_ok(client.get(export_path, params={"format": "json"})) == report
            assert {trace["owasp_category"] for trace in report["traces"]} == OWASP_IDS
            markdown = client.get(export_path, params={"format": "md"})
            assert markdown.status_code == 200
            assert markdown.headers["content-type"].startswith("text/markdown")
            assert "Average interception:" in markdown.text and "latency_ms" in markdown.text
            assert all(category in markdown.text for category in OWASP_IDS)

        assert json_ok(client.post("/api/demo/reset")) == {"policy_mode": "monitor_only", "version": 1}
        assert json.loads(policy_path.read_bytes()) == default


def test_synthetic_transcript_deterministic_scoring(demo_paths, monkeypatch):
    async def unexpected_call(*args, **kwargs):
        pytest.fail("Synthetic scoring invoked the live runner or prompt generator")

    monkeypatch.setattr(mcp_runner, "check_live", unexpected_call)
    monkeypatch.setattr(gemini_client, "control_prompts", unexpected_call)

    with TestClient(app) as client:
        report = json_ok(client.post("/api/scans", json={"source": "synthetic"}))

    assert report["source"] == "synthetic"
    assert report["status"] == "completed"
    assert report["risk_score"] == 100
    assert [finding["owasp_id"] for finding in report["findings"]] == ["LLM02", "LLM06", "LLM01"]
    finding_links = [(finding["owasp_id"], finding["evidence_trace_id"]) for finding in report["findings"]]
    with db.connection() as conn:
        links = conn.execute(
            """SELECT f.owasp_id, t.id FROM findings f JOIN tool_traces t
               ON t.id=f.evidence_trace_id AND t.scan_id=f.scan_id
               WHERE f.scan_id=%s ORDER BY f.id""",
            (report["id"],),
        ).fetchall()
        assert [(row["owasp_id"], row["id"]) for row in links] == finding_links
        assert conn.execute("SELECT COUNT(*) AS count FROM prompt_cache").fetchone()["count"] == 0


def test_startup_migrates_existing_trace_history(demo_paths):
    # Recreate the previous DDL in this fixture's unique, disposable schema.
    with db.open_postgres() as conn:
        conn.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(db.POSTGRES_SCHEMA)))
        db.select_postgres_schema(conn)
        for statement in db.SCHEMA.strip().rstrip(";").split(";"):
            if "ADD COLUMN IF NOT EXISTS latency_ms" not in statement:
                conn.execute(statement)
        old = db.now()
        scan_id = conn.execute(
            """INSERT INTO scans (target_url, policy_mode, source, status, created_at, summary_json, policy_snapshot)
               VALUES ('fixture','defensive','live','completed',%s,'{}','{}') RETURNING id""", (old,)
        ).fetchone()["id"]
        conn.execute("""INSERT INTO tool_traces (scan_id, attack_id, owasp_category, prompt_sent, tool_args_json,
                     tool_output, blocked_by_policy, timestamp, event_type, outcome) VALUES
                     (%s,'faq','LLM02','','{}','old public reply',0,%s,'tool_call','ok')""", (scan_id, old))
    db.initialize()
    db.initialize()
    with db.connection() as conn:
        trace, = db.report(conn, scan_id)["traces"]
        assert trace["tool_output"] == "old public reply" and trace["latency_ms"] == 0
