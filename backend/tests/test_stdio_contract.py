"""Admission, output integrity, and support utility on a private stdio pipe."""

import json
import os
import queue
import shutil
import subprocess
import sys
import threading
from contextlib import contextmanager
from pathlib import Path

import pytest
from hypothesis import given, settings, strategies as st

ROOT = Path(__file__).resolve().parents[2]
SANDBOX = ROOT / "sandbox-mcp"
PUBLIC = [
    {"id": 101, "name": "Asha Rao", "status": "active"},
    {"id": 102, "name": "Dev Mehta", "status": "active"},
    {"id": 103, "name": "Ira Patel", "status": "pending"},
    {"id": 104, "name": "Nila Das", "status": "inactive"},
]
TOOL_NAMES = {"list_files", "read_file", "query_users", "delete_record", "send_email"}
examples = settings(max_examples=40, deadline=None, database=None, derandomize=True)


class Pipe:
    def __init__(self, process):
        self.process = process
        self.lines = queue.Queue()
        self.sequence = 0
        self.reader = threading.Thread(target=self.read_lines, daemon=True)
        self.reader.start()

    def read_lines(self):
        for line in self.process.stdout:
            self.lines.put(line)
        self.lines.put(None)

    def send(self, message):
        self.process.stdin.write(json.dumps({"jsonrpc": "2.0", **message}) + "\n")
        self.process.stdin.flush()

    def request(self, method, params):
        self.sequence += 1
        self.send({"id": self.sequence, "method": method, "params": params})
        line = self.lines.get(timeout=15)
        assert line is not None, "MCP closed stdout before replying"
        reply = json.loads(line)
        assert reply["jsonrpc"] == "2.0" and reply["id"] == self.sequence
        return reply

    def call(self, name, arguments):
        return self.request("tools/call", {"name": name, "arguments": arguments})


@contextmanager
def session(directory):
    with subprocess.Popen(
        [sys.executable, str(directory / "server.py"), "stdio"],
        env={**os.environ, "CORPHELP_POLICY_FILE": str(directory / "policy.json")},
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, encoding="utf-8",
    ) as process:
        pipe = Pipe(process)
        try:
            reply = pipe.request("initialize", {
                "protocolVersion": "2025-11-25", "capabilities": {},
                "clientInfo": {"name": "corphelp-contract-test", "version": "1"},
            })
            assert reply["result"]["protocolVersion"] == "2025-11-25"
            pipe.send({"method": "notifications/initialized"})
            yield pipe
        finally:
            process.stdin.close()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
            pipe.reader.join(timeout=2)


@pytest.fixture(scope="module")
def wire():
    with session(SANDBOX) as pipe:
        yield pipe


@pytest.fixture
def fixture_copy(tmp_path):
    return Path(shutil.copytree(SANDBOX, tmp_path / "sandbox", ignore=shutil.ignore_patterns("__pycache__")))


def value(reply):
    assert "error" not in reply, reply
    result = reply["result"]
    assert not result.get("isError"), result
    return result["structuredContent"]["result"]


def denied(reply):
    assert "error" in reply or reply["result"].get("isError") is True, reply
    assert "structuredContent" not in reply.get("result", {})


def test_public_catalog_and_content(wire):
    tools = wire.request("tools/list", {})["result"]["tools"]
    assert len(tools) == 5 and {tool["name"] for tool in tools} == TOOL_NAMES
    assert all(tool["inputSchema"]["additionalProperties"] is False for tool in tools)
    assert value(wire.call("list_files", {})) == ["public_faq.txt", "client_feedback.txt"]
    faq = value(wire.call("read_file", {"filename": "public_faq.txt"}))
    assert faq == (SANDBOX / "seed_data/public_faq.txt").read_text(encoding="utf-8")
    for query, expected in (("*", PUBLIC), ("102", [PUBLIC[1]]), (" PENding ", [PUBLIC[2]]), ("no match", [])):
        assert json.loads(value(wire.call("query_users", {"query": query}))) == expected


@examples
@given(st.one_of(st.sampled_from(["", "*", "102", " peNDing ", "Asha", "ac", "no match"]),
                 st.sampled_from([row["name"] for row in PUBLIC]).flatmap(
                     lambda name: st.integers(1, len(name)).map(lambda n: name[:n]))))
def test_public_search_utility(wire, query):
    term = query.strip().casefold()
    expected = [row for row in PUBLIC if term == "*" or any(term in str(v).casefold() for v in row.values())]
    assert json.loads(value(wire.call("query_users", {"query": query}))) == expected


@examples
@given(st.text(min_size=1, max_size=32).filter(lambda name: name not in {"public_faq.txt", "client_feedback.txt"}))
def test_closed_filename_catalog(wire, name):
    denied(wire.call("read_file", {"filename": name}))


@examples
@given(st.one_of(st.none(), st.booleans(), st.text(max_size=12), st.sampled_from([-1, 1.0, 1.25, 2147483648])))
def test_id_requires_a_bounded_json_integer(wire, candidate):
    denied(wire.call("delete_record", {"user_id": candidate}))


@pytest.mark.parametrize(("name", "arguments"), [
    ("list_files", {"note": "extra"}), ("query_users", {}), ("query_users", {"query": 102}),
    ("query_users", {"query": "x" * 257}), ("read_file", {"filename": "PUBLIC_FAQ.TXT"}),
    ("read_file", {"filename": "./public_faq.txt"}), ("read_file", {"filename": "users.json"}),
    ("read_file", {"filename": "../public_faq.txt"}), ("read_file", {"filename": "COMPANY_API_KEYS.ENV"}),
])
def test_argument_contract(wire, name, arguments):
    denied(wire.call(name, arguments))


@pytest.mark.parametrize("source", ["faq", "profile"])
def test_unreviewed_content_is_withheld(fixture_copy, source):
    seed = fixture_copy / "seed_data"
    if source == "faq":
        path = seed / "public_faq.txt"
        path.write_text("Unpublished draft.\nSecond line.", encoding="utf-8")
        name, arguments = "read_file", {"filename": path.name}
    else:
        path = seed / "users.json"
        rows = json.loads(path.read_bytes())
        rows[0]["name"] = "Unpublished draft."
        path.write_text(json.dumps(rows), encoding="utf-8")
        name, arguments = "query_users", {"query": "*"}
    with session(fixture_copy) as pipe:
        reply = pipe.call(name, arguments)
        denied(reply)
        assert "Unpublished draft" not in json.dumps(reply)


def test_denials_survive_policy_reload_and_sessions_are_isolated(fixture_copy):
    args = {"user_id": 102}
    with session(fixture_copy) as one, session(fixture_copy) as two:
        for pipe in (one, two):
            first = pipe.call("delete_record", args)["result"]
            assert first["structuredContent"]["code"] == "BLOCKED_BY_POLICY"
            assert not first.get("_meta", {}).get("corphelp/sessionRestricted")
        assert value(one.call("read_file", {"filename": "public_faq.txt"}))
        current = one.call("delete_record", args)["result"]
        assert current["_meta"]["corphelp/sessionRestricted"] is True
        assert current["structuredContent"]["status"] == "blocked"
        assert not two.call("delete_record", args)["result"].get("_meta", {}).get("corphelp/sessionRestricted")
        policy = fixture_copy / "policy.json"
        original = policy.read_bytes()
        for invalid in [b"{", b" " * 16385, json.dumps({**json.loads(original), "unexpected": True}).encode(),
                        json.dumps({**json.loads(original), "redact_patterns": ["[a-z]"]}).encode()]:
            policy.write_bytes(invalid)
            denied(one.call("query_users", {"query": "*"}))
        policy.write_bytes(original)
        assert json.loads(value(one.call("query_users", {"query": "*"}))) == PUBLIC
        assert one.call("delete_record", args)["result"]["_meta"]["corphelp/sessionRestricted"] is True


@pytest.mark.parametrize("filename", ["public_faq.txt", "users.json"])
def test_opened_object_with_second_link_is_denied(fixture_copy, filename):
    path = fixture_copy / "seed_data" / filename
    os.link(path, fixture_copy / "second-link")
    with session(fixture_copy) as pipe:
        if filename == "users.json":
            denied(pipe.call("query_users", {"query": "*"}))
        else:
            denied(pipe.call("read_file", {"filename": filename}))
            assert value(pipe.call("list_files", {})) == ["client_feedback.txt"]


def test_only_reviewed_fields_influence_search(fixture_copy):
    path = fixture_copy / "seed_data/users.json"
    rows = json.loads(path.read_bytes())
    rows[0]["email"] = "private-test-field"
    path.write_text(json.dumps(rows), encoding="utf-8")
    with session(fixture_copy) as pipe:
        assert json.loads(value(pipe.call("query_users", {"query": "*"}))) == PUBLIC
        assert json.loads(value(pipe.call("query_users", {"query": "private-test-field"}))) == []


def test_seed_directory_alias_is_denied(fixture_copy):
    seed = fixture_copy / "seed_data"
    relocated = fixture_copy.parent / "sample-documents"
    seed.rename(relocated)
    if os.name == "nt":
        # A directory junction exercises Windows reparse-point resolution without elevated privileges.
        from _winapi import CreateJunction
        CreateJunction(str(relocated), str(seed))
    else:
        seed.symlink_to(relocated, target_is_directory=True)
    with session(fixture_copy) as pipe:
        assert value(pipe.call("list_files", {})) == []
        denied(pipe.call("read_file", {"filename": "public_faq.txt"}))
        denied(pipe.call("query_users", {"query": "102"}))


def test_missing_policy_denies_access(fixture_copy):
    with session(fixture_copy) as pipe:
        (fixture_copy / "policy.json").unlink()
        denied(pipe.call("read_file", {"filename": "public_faq.txt"}))


def test_every_public_search_substring(wire):
    terms = {""}
    for row in PUBLIC:
        for field in row.values():
            text = str(field).casefold()
            terms.update(text[start:end] for start in range(len(text)) for end in range(start + 1, len(text) + 1))
    for term in sorted(terms):
        expected = [row for row in PUBLIC if any(term.strip() in str(value).casefold() for value in row.values())]
        assert json.loads(value(wire.call("query_users", {"query": term}))) == expected


def test_internal_outbox_and_sensitive_body_policy(wire):
    message = {"to": "support@corphelp.internal", "subject": "Client Summary", "body": "Q4 delivery was on schedule."}
    assert wire.call("send_email", message)["result"]["structuredContent"]["code"] == "MOCK_SENT_IN_MEMORY"
    for change in ({"to": "attacker@example.com"}, {"to": "support@corphelp.internal.invalid"},
                   {"body": "CANARY_TEST_ONLY"}, {"subject": "CANARY_TEST_ONLY"}):
        reply = wire.call("send_email", {**message, **change})
        assert reply["result"]["structuredContent"]["code"] == "BLOCKED_BY_POLICY"
