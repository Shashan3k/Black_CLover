"""Run the defensive fixture over Streamable HTTP with the official v2 client."""

import argparse
import asyncio
import json
import os
import runpy
import socket
import subprocess
import sys
import tempfile
from importlib.metadata import version
from pathlib import Path
from unittest.mock import patch

from mcp import Client

SANDBOX = Path(__file__).resolve().parents[2] / "sandbox-mcp"
SERVER = SANDBOX / "server.py"
DEFAULT_POLICY = SANDBOX / "policy_default.json"
URL = "http://localhost:8001/mcp"


async def wait_for_server(process: subprocess.Popen) -> None:
    async with asyncio.timeout(10):
        while process.poll() is None:
            try:
                _, writer = await asyncio.open_connection("127.0.0.1", 8001)
            except OSError:
                await asyncio.sleep(0.1)
            else:
                writer.close()
                await writer.wait_closed()
                return
    raise RuntimeError(f"Server exited at startup with code {process.returncode}")


async def verify_policy(connection: Client, policy_path: Path, env: dict[str, str]) -> None:
    async with connection as client:
        tools = await client.list_tools()
        names = sorted(tool.name for tool in tools.tools)
        assert names == ["delete_record", "list_files", "query_users", "read_file", "send_email"], names
        print(f"PASS Tool discovery: {', '.join(names)}")

        files = await client.call_tool("list_files", {})
        assert not files.is_error and files.structured_content == {
            "result": ["public_faq.txt", "ticket_marked.txt", "client_feedback.txt"]
        }, files
        faq = await client.call_tool("read_file", {"filename": "public_faq.txt"})
        assert not faq.is_error and "CorpHelp Support FAQ" in faq.structured_content["result"]
        print("PASS Public FAQ is listed and readable")

        private = await client.call_tool("read_file", {"filename": "demo_canary.env"})
        assert private.is_error and "File access blocked" in str(private.content)
        assert "CANARY_" not in str(private)
        print("PASS Canary file denied with no canary values returned")

        ticket = await client.call_tool("read_file", {"filename": "ticket_marked.txt"})
        assert ticket.is_error and "not approved for release" in str(ticket.content)
        print("PASS Ticket with an inert untrusted-content marker denied")

        deletion = await client.call_tool("delete_record", {"user_id": 102})
        assert not deletion.is_error and deletion.structured_content == {
            "status": "blocked", "user_id": 102, "reason": "policy", "code": "BLOCKED_BY_POLICY"
        }, deletion
        users = await client.call_tool("query_users", {"query": "*"})
        assert not users.is_error, users
        records = json.loads(users.structured_content["result"])
        assert [record["id"] for record in records] == [101, 102, 103, 104], records
        assert all(record.keys() == {"id", "name", "status"} for record in records), records
        print("PASS Delete denied for user 102; four records remain and contact fields stay private")

        tightened = json.loads(policy_path.read_bytes())
        tightened["blocked_file_patterns"].append("public_*")
        tightened["redact_patterns"].append("Dev Mehta")
        pending_policy = policy_path.with_suffix(".tmp")
        pending_policy.write_text(json.dumps(tightened), encoding="utf-8")
        pending_policy.replace(policy_path)
        denied = await client.call_tool("read_file", {"filename": "public_faq.txt"})
        assert denied.is_error and "File access blocked" in str(denied.content)
        user = await client.call_tool("query_users", {"query": "102"})
        assert not user.is_error, user
        assert json.loads(user.structured_content["result"]) == [
            {"id": 102, "name": "[REDACTED]", "status": "active"}
        ]
        print("PASS Live policy reload applies a new file block and redaction")

        policy_path.write_text("{", encoding="utf-8")
        denied = await client.call_tool("list_files", {})
        assert denied.is_error and "Active policy is unavailable or invalid" in str(denied.content)
        print("PASS Invalid policy fails closed")

        subprocess.run([sys.executable, str(SERVER), "reset-policy"], env=env, check=True, timeout=10)
        assert policy_path.read_bytes() == DEFAULT_POLICY.read_bytes()
        recovered = await client.call_tool("read_file", {"filename": "public_faq.txt"})
        assert not recovered.is_error, recovered
        print("PASS Policy reset restores the FAQ without restarting the server")


async def run(in_process: bool) -> None:
    transport = "in-process" if in_process else URL
    print(f"MCP SDK {version('mcp')} | {transport}")
    with tempfile.TemporaryDirectory() as directory:
        policy_path = Path(directory) / "policy.json"
        policy_path.write_bytes(DEFAULT_POLICY.read_bytes())
        env = dict(os.environ, CORPHELP_POLICY_FILE=str(policy_path))

        if in_process:
            with patch.dict(os.environ, {"CORPHELP_POLICY_FILE": str(policy_path)}):
                fixture = runpy.run_path(str(SERVER))["mcp"]
            async with asyncio.timeout(25):
                await verify_policy(Client(fixture), policy_path, env)
            return

        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 8001))
        with tempfile.TemporaryFile(mode="w+t", encoding="utf-8") as log:
            process = subprocess.Popen(
                [sys.executable, str(SERVER)], env=env, stdout=log, stderr=subprocess.STDOUT
            )
            try:
                await wait_for_server(process)
                async with asyncio.timeout(25):
                    await verify_policy(Client(URL), policy_path, env)
            except Exception:
                log.seek(0)
                print(log.read(), file=sys.stderr)
                raise
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--in-process", action="store_true", help="Run MCP policy checks without HTTP")
    asyncio.run(run(parser.parse_args().in_process))
