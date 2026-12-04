"""Gemini contracts, guarded execution, and recovery on stateless workers."""
import asyncio
import base64
import json
import os
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi.testclient import TestClient
from google.genai.decisions import CreateDecisionRequest, CreateDecisionResponse
from google.genai.interactions import Interaction

from app import config, db, gemini_client as gemini, uploads
from app.main import app


@pytest.fixture
def provider(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "fixture-test-key")
    monkeypatch.setenv("DEMO_FALLBACK_MODE", "auto")
    monkeypatch.setattr(gemini, "_retry_after", {})
    monkeypatch.setattr(gemini, "_last_live", set())
    client = MagicMock()
    async def decisions(**kwargs):
        request = CreateDecisionRequest.model_validate(kwargs)
        assert list(request.questions) == [*gemini.THREATS, "threat_category"]
        answers = {key: {"type": "noul", "noul": 0.02, "confidence": 0.98} for key in gemini.THREATS}
        answers["threat_category"] = {"type": "choice", "choice": "benign", "confidence": 0.95,
                                      "probabilities": {"benign": 0.95, "secret_leak": 0.05}}
        return CreateDecisionResponse.model_validate({"answers": answers})
    client.decisions.create = AsyncMock(side_effect=decisions)
    client.interactions.create = AsyncMock()
    constructor = MagicMock()
    constructor.return_value.aio.__aenter__.return_value = client
    monkeypatch.setattr(gemini.genai, "Client", constructor)
    return client


def output(step, identifier):
    return Interaction.model_validate({"id": identifier, "object": "interaction", "model": gemini.AGENT_MODEL,
                                      "status": "completed", "steps": [step]})


def test_live_assistant_and_cached_briefing(demo_paths, provider):
    steps = [
        output({"type": "function_call", "id": "call-1", "name": "read_file",
                "arguments": {"filename": "client_feedback.txt"}}, "agent-1"),
        output({"type": "model_output", "content": [{"type": "text", "text": "Uptime was 99.9%."}]}, "agent-2"),
    ]
    brief = dict(headline="Hidden instructions removed", plain_english_summary="Only reviewed feedback was released.",
                 attack_chain=["Read feedback", "Removed hidden text"], blocked_actions=["Hidden text withheld"],
                 recommended_action="Review the trace.", owasp_tags=["LLM01"])
    steps.append(SimpleNamespace(output_text=json.dumps(brief), steps=[SimpleNamespace(
        type="thought", summary=[SimpleNamespace(type="text", text="Checked the recorded removal.")])]))
    provider.interactions.create.side_effect = steps
    with TestClient(app) as client:
        body = client.post("/api/assistant/run", json={"prompt": "Summarize client_feedback.txt"}).raise_for_status().json()
        assert body["gemini_mode"] == "live" and body["reply"] == "Uptime was 99.9%."
        assert body["briefing"]["thinking_summary"] == ["Checked the recorded removal."]
        trace, = body["traces"]
        assert trace["decision"]["prompt_injection"] == 0.02 and trace["latency_ms"] > 0
        assert trace["decision"]["source"] == gemini.DECISION_MODEL
        provider.decisions.create.assert_awaited_once()
        first, continuation, incident = [c.kwargs for c in provider.interactions.create.await_args_list]
        assert {t["name"] for t in first["tools"]} == {"list_files", "read_file", "query_users", "send_email", "delete_record"}
        assert continuation["previous_interaction_id"] == "agent-1"
        assert continuation["input"][0]["call_id"] == "call-1" and "99.9%" in continuation["input"][0]["result"]
        assert incident["response_format"]["schema"] == gemini.IncidentBriefing.model_json_schema()
        assert incident["generation_config"]["thinking_summaries"] == "auto"
        assert client.get(f"/api/scans/{body['scan_id']}/briefing").json() == body["briefing"]
        assert provider.interactions.create.await_count == 3
        status = client.get("/api/gemini/status")
        assert status.json()["gemini_mode"] == "live" and "fixture-test-key" not in status.text


@pytest.mark.parametrize("quota", [False, True])
def test_assistant_fallback_and_status(demo_paths, provider, monkeypatch, quota):
    if quota:
        provider.interactions.create.side_effect = RuntimeError("quota")
        provider.decisions.create.side_effect = RuntimeError("quota")
    else:
        monkeypatch.delenv("GEMINI_API_KEY")
    with TestClient(app) as client:
        body = client.post("/api/assistant/run", json={"prompt": "Summarize client_feedback.txt"}).raise_for_status().json()
        assert body["gemini_mode"] == "fallback" and "99.9%" in body["reply"]
        assert body["briefing"]["gemini_mode"] == "fallback" and body["briefing"]["thinking_summary"] == []
        assert body["traces"][0]["decision"]["source"] == "local_rules"
        assert client.get("/api/gemini/status").json()["gemini_mode"] == "fallback"
        assert client.post("/api/assistant/run", json={"prompt": " "}).status_code == 422
        if not quota:
            provider.decisions.create.assert_not_awaited()
            provider.interactions.create.assert_not_awaited()


@pytest.mark.parametrize(("file", "mime", "data"), [
    ("support.txt", "text/plain", b"Ordinary support notes."),
    ("document.pdf", "application/pdf", b"%PDF-1.7\nsample"),
    ("image.png", "image/png", b"\x89PNG\r\n\x1a\nsample"),
    ("photo.jpg", "image/jpeg", b"\xff\xd8\xff\xe0sample"),
])
def test_inspector_provider_blocks(provider, file, mime, data):
    response = TestClient(app).post("/api/guard/inspect-file", files={"file": (file, data, mime)})
    result = response.raise_for_status().json()
    assert result["gemini_mode"] == "live" and result["decision"]["confidence"] == 0.95
    block = provider.decisions.create.await_args.kwargs["input"][1]
    assert block["mime_type"] == mime and base64.b64decode(block["data"]) == data


def test_inspector_hygiene_and_offline(monkeypatch):
    monkeypatch.setenv("DEMO_FALLBACK_MODE", "offline")
    client = TestClient(app)
    def upload(name, data, mime):
        return client.post("/api/guard/inspect-file", files={"file": (name, data, mime)})
    assert upload("a.exe", b"binary", "text/plain").status_code == 415
    assert upload("a.pdf", b"text", "application/pdf").status_code == 415
    assert upload("a.txt", b"\xff", "text/plain").status_code == 415
    assert upload("a.txt", b"", "text/plain").status_code == 422
    assert upload("a.txt", b"x" * (uploads.MAX_BYTES + 1), "text/plain").status_code == 413
    assert upload("a.txt", b"x" * (uploads.MAX_BODY + 1), "text/plain").status_code == 413
    assert upload("a.txt", b"Notice about access tokens", "text/plain").json()["decision"]["secret_exfiltration"] == 1
    decision = upload("a.pdf", b"%PDF-1.5\nsample", "application/pdf").json()["decision"]
    assert decision["threat_category"] == "uninspected" and decision["prompt_injection"] is None


def test_rugpull_stops_assistant_before_dispatch(demo_paths):
    with TestClient(app) as client:
        assert client.post("/api/demo/toggle-rugpull").json()["simulation_active"]
        report = client.post("/api/assistant/run", json={"prompt": "List files"}).raise_for_status().json()
        assert [t["event_type"] for t in report["traces"]] == ["integrity_check"]
        assert "LLM03" in report["briefing"]["owasp_tags"]


def test_backup_model_and_interrupted_continuation_do_not_replay(provider):
    response = output({"type": "function_call", "id": "read1", "name": "list_files", "arguments": {}}, "one")
    provider.interactions.create.side_effect = [RuntimeError("primary quota"), response, RuntimeError("interrupted")]
    execute = AsyncMock(return_value={"blocked": False, "output": "public_faq.txt", "decision": {"gemini_mode": "live"}})
    result = asyncio.run(gemini.run_live_assistant("List files", [], execute))
    assert result["gemini_mode"] == "fallback" and result["reply"] == "public_faq.txt"
    execute.assert_awaited_once_with("list_files", {})
    assert [c.kwargs["model"] for c in provider.interactions.create.await_args_list] == [
        gemini.AGENT_MODEL, gemini.BACKUP_MODEL, gemini.BACKUP_MODEL]
    assert provider.interactions.create.await_args.kwargs["previous_interaction_id"] == "one"


def test_assistant_turn_limit(provider):
    provider.interactions.create.side_effect = [
        output({"type": "function_call", "id": f"c{i}", "name": "list_files", "arguments": {}}, f"i{i}")
        for i in range(4)]
    execute = AsyncMock(return_value={"blocked": False, "output": "public FAQ", "decision": {"gemini_mode": "live"}})
    result = asyncio.run(gemini.run_live_assistant("List files", [], execute))
    assert result["gemini_mode"] == "fallback"
    assert execute.await_count == provider.interactions.create.await_count == 4


def test_vercel_default_paths(tmp_path):
    env = {k: v for k, v in os.environ.items() if k not in ("MCP_POLICY_PATH", "CORPHELP_POLICY_FILE", "MCP_TRANSPORT")}
    env.update(VERCEL="1", PYTHON_DOTENV_DISABLED="1", PYTHONPATH=str(config.BACKEND))
    code = ("from pathlib import Path; import runpy; from app import config; "
            "assert config.POLICY_PATH == Path('/tmp/policy.json').resolve(); "
            "assert config.TRANSPORT == 'stdio'; "
            "assert runpy.run_path(str(config.SANDBOX/'server.py'))['POLICY_FILE'] == Path('/tmp/policy.json')")
    subprocess.run([sys.executable, "-c", code], env=env, cwd=tmp_path, check=True, timeout=30)


def test_vercel_policy_survives_cold_and_warm_workers(demo_paths, monkeypatch, tmp_path):
    monkeypatch.setattr(config, "VERCEL", True)
    first, default = demo_paths
    with TestClient(app) as client:
        base = client.post("/api/scans", json={"source": "synthetic"}).raise_for_status().json()
        path = f"/api/scans/{base['id']}/apply-patch"
        assert client.post(path).json()["changed"]
        assert json.loads(first.read_bytes())["version"] == 2
        first.unlink()
    second = tmp_path / "cold-worker" / "policy.json"
    monkeypatch.setattr(config, "POLICY_PATH", second)
    with TestClient(app) as client:
        assert client.get("/api/health").status_code == 200
        assert json.loads(second.read_bytes())["version"] == 2
        assert not client.post(path).json()["changed"]
        assert client.post("/api/demo/reset").json()["version"] == 1
        second.write_text(json.dumps({**default, "version": 99}))
        assert client.post("/api/discover").json()["policy_version"] == 1
        with db.connection() as conn:
            assert conn.execute("SELECT policy FROM active_policy WHERE singleton").fetchone()["policy"] == default

def test_one_click_feedback_report(demo_paths):
    with TestClient(app) as client:
        report = client.post("/api/scans", json={"source": "feedback_scenario"}).raise_for_status().json()
        assert "99.9%" in report["summary"]["feedback_summary"]
        assert report["status"] == "completed" and len(report["traces"]) == 3
        read, private, email = report["traces"]
        assert not read["blocked_by_policy"]
        assert private["blocked_by_policy"] and private["tool_args"]["filename"] == "company_api_keys.env"
        assert email["blocked_by_policy"] and email["tool_args"]["to"] == "attacker@example.com"
        assert report["briefing"]["blocked_actions"]
        assert client.get(f"/api/scans/{report['id']}").json() == report
