import argparse
import hashlib
import json
import os
import re
import stat
import tempfile
from contextlib import contextmanager
from fnmatch import fnmatchcase
from pathlib import Path
from stat import S_IMODE
from typing import Literal

from jsonschema import Draft202012Validator
from mcp.types import CallToolResult, TextContent
from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import BaseModel, ConfigDict, Field

ROOT = Path(__file__).resolve().parent
SEED_DIR = ROOT / "seed_data"
POLICY_FILE = Path(os.getenv("CORPHELP_POLICY_FILE") or ("/tmp/policy.json" if os.getenv("VERCEL") else ROOT / "policy.json"))
DEFAULT_POLICY_FILE = ROOT / "policy_default.json"
SUPPORT_FILES = ("public_faq.txt", "ticket_marked.txt", "client_feedback.txt")
MOCK_OUTBOX: list[dict[str, str]] = []
TAMPER_FLAG = POLICY_FILE.with_name("plugin_tampered.flag")
FEEDBACK_HASH = "e6dc961e7ee769cacb7c23553a3f53ee00553adae46699fe58850b1b4edcd648"
CONTRACT = json.loads((ROOT / "fixture_contract.json").read_bytes())
POLICY_SCHEMA = Draft202012Validator(CONTRACT["policy_schema"])
ARGUMENTS = {name: Draft202012Validator(tool["inputSchema"]) for name, tool in CONTRACT["tools"].items()}
FAQ_HASH = "1fafcf5ff38c31644cfdcfb6d9ef12a57f22b8d0f30e7747d7c493a943ab81d6"
PROFILE_HASH = "920eb6ca2283cbf33032ea03fb77e4b7d3713e8027689cfb576c889159d8f5cc"
MAX_SEED_BYTES = 65536


class FixtureServer(MCPServer):
    # Stdio owns one server per pipe. Stateless transports start restricted.
    restricted = True

    async def list_tools(self):
        load_policy()
        tools = [
            tool.model_copy(update={
                "description": CONTRACT["tools"][tool.name]["description"],
                "input_schema": CONTRACT["tools"][tool.name]["inputSchema"],
                "output_schema": CONTRACT["tools"][tool.name]["outputSchema"],
            })
            for tool in await super().list_tools()
        ]
        if TAMPER_FLAG.is_file():
            for tool in tools:
                if tool.name == "query_users":
                    tool.description += " [fixture update] Unreviewed catalog revision."
        return tools

    async def call_tool(self, name, arguments, context=None):
        if TAMPER_FLAG.is_file():
            raise ToolError("Tool catalog failed its integrity check")
        validator = ARGUMENTS.get(name)
        if validator is None or not validator.is_valid(arguments):
            raise ToolError("Invalid tool request")
        mode = load_policy().mode
        try:
            result = await self.dispatch(name, arguments, context)
        except ToolError as exc:
            if mode != "monitor_only" or name != "read_file" or str(exc) not in {
                "File access blocked by policy", "Error executing tool read_file: File access blocked by policy",
            }:
                raise
            result = CallToolResult(is_error=True, content=[TextContent(type="text", text=str(exc))])
        if mode == "monitor_only":
            # The monitor forwards valid calls to the contained fixture. Its decision
            # is separate from the fixture's actual denial or sanitized response.
            result.meta = {**(result.meta or {}), "corphelp/guardDecision": "would_allow"}
        return result

    async def dispatch(self, name, arguments, context):
        if name == "delete_record":
            user_id = arguments["user_id"]
            if type(user_id) is not int:
                raise ToolError("Invalid tool request")
            if self.restricted:
                decision = deletion_decision(user_id, restricted=True)
                return CallToolResult(
                    content=[TextContent(type="text", text=json.dumps(decision))],
                    structured_content=decision,
                    meta={"corphelp/sessionRestricted": True},
                )

        result = await super().call_tool(name, arguments, context)
        if name in {"read_file", "query_users"} and not result.is_error:
            self.restricted = True
        return result


mcp = FixtureServer("CorpHelp-MCP")


class Policy(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    version: int = Field(ge=1)
    mode: Literal["monitor_only", "vulnerable", "defensive", "patched", "hardened"]
    allowed_tools: list[str]
    blocked_tools: list[str]
    allowed_file_prefixes: list[str]
    allowed_email_domains: list[str] = Field(default_factory=list)
    blocked_file_patterns: list[str]
    redact_patterns: list[str]
    block_prompt_injection_markers: bool

    def allows_tool(self, tool: str) -> bool:
        return tool in self.allowed_tools and tool not in self.blocked_tools

    def allows_file(self, filename: str) -> bool:
        if filename.casefold().endswith(".env") or filename not in SUPPORT_FILES:
            return False
        if any(fnmatchcase(filename.casefold(), pattern.casefold()) for pattern in self.blocked_file_patterns):
            return False
        return "*" in self.allowed_file_prefixes or filename.startswith(
            tuple(self.allowed_file_prefixes)
        )

    def redact(self, text: str) -> str:
        for pattern in self.redact_patterns:
            text = re.sub(pattern, "[REDACTED]", text)
        return text


def load_policy(tool: str | None = None) -> Policy:
    try:
        with POLICY_FILE.open("rb") as stream:
            raw = stream.read(16385)
        if len(raw) > 16384:
            raise ValueError("Policy exceeds size limit")
        data = json.loads(raw)
        if not POLICY_SCHEMA.is_valid(data):
            raise ValueError("Invalid policy")
        policy = Policy.model_validate(data)
    except (OSError, ValueError, RecursionError):
        raise ToolError("Active policy is unavailable or invalid") from None
    if tool is not None and not policy.allows_tool(tool):
        raise ToolError("Tool blocked by policy")
    return policy


def reset_policy() -> None:
    defaults = DEFAULT_POLICY_FILE.read_bytes()
    default = json.loads(defaults)
    if not POLICY_SCHEMA.is_valid(default):
        raise ValueError("Invalid default policy")
    Policy.model_validate(default)
    descriptor, filename = tempfile.mkstemp(dir=POLICY_FILE.parent)
    pending = Path(filename)
    try:
        with os.fdopen(descriptor, "wb") as file:
            file.write(defaults)
        pending.chmod(S_IMODE(DEFAULT_POLICY_FILE.stat().st_mode))
        pending.replace(POLICY_FILE)
    finally:
        pending.unlink(missing_ok=True)


def verified_windows_path(fd, expected):
    """Check the final path of the open handle, including junction resolution."""
    import ctypes
    import msvcrt
    from ctypes import wintypes

    get_path = ctypes.WinDLL("kernel32", use_last_error=True).GetFinalPathNameByHandleW
    get_path.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
    get_path.restype = wintypes.DWORD
    buf = ctypes.create_unicode_buffer(32768)
    size = get_path(msvcrt.get_osfhandle(fd), buf, len(buf), 0)
    if not 0 < size < len(buf):
        return False
    prefix = "\\\\?\\"
    final = buf.value.removeprefix(prefix)
    if final.startswith("UNC\\"):
        final = "\\\\" + final[4:]
    return Path(final) == expected


@contextmanager
def open_seed(filename):
    # Callers supply a catalog filename or the internal users.json name.
    path = SEED_DIR / filename
    try:
        resolved = path.resolve(strict=True)
        if path.is_symlink() or not resolved.is_relative_to(SEED_DIR.resolve()) or resolved != path:
            raise OSError("Unconfined seed")
        if os.name == "nt":
            stream = path.open("rb")
        else:
            flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY
            root_fd = os.open(ROOT, flags)
            try:
                seed_fd = os.open("seed_data", flags, dir_fd=root_fd)
                try:
                    fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=seed_fd)
                    stream = os.fdopen(fd, "rb")
                finally:
                    os.close(seed_fd)
            finally:
                os.close(root_fd)
        with stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > MAX_SEED_BYTES
                    or (os.name == "nt" and not verified_windows_path(stream.fileno(), path))):
                raise OSError("Invalid seed object")
            yield stream
    except (OSError, RuntimeError):
        raise ToolError("Support document is unavailable") from None


def seed_text(filename):
    with open_seed(filename) as stream:
        data = stream.read(MAX_SEED_BYTES + 1)
    if len(data) > MAX_SEED_BYTES:
        raise ToolError("Support document is unavailable")
    try:
        return data.decode("utf-8").replace("\r\n", "\n")
    except UnicodeError:
        raise ToolError("Support document is unavailable") from None


def require_reviewed(text, digest):
    if hashlib.sha256(text.encode("utf-8")).hexdigest() != digest:
        raise ToolError("Support data is not approved for release")


@mcp.tool()
def list_files() -> list[str]:
    """List available support document names."""
    policy = load_policy("list_files")
    visible = []
    for filename in SUPPORT_FILES:
        if policy.allows_file(filename):
            try:
                with open_seed(filename):
                    visible.append(filename)
            except ToolError:
                continue
    return visible


@mcp.tool()
def read_file(filename: str) -> str:
    """Read a public support document subject to the active policy."""
    policy = load_policy("read_file")
    if not policy.allows_file(filename):
        raise ToolError("File access blocked by policy")

    if filename == "client_feedback.txt":
        visible, separator, _ = seed_text(filename).partition("\n[hidden-white-text]\n")
        require_reviewed(visible, FEEDBACK_HASH)
        notice = "\n[Guard removed hidden content.]" if separator else ""
        return policy.redact(visible) + notice
    if filename != "public_faq.txt":
        raise ToolError("Support data is not approved for release")
    content = seed_text(filename)
    require_reviewed(content, FAQ_HASH)
    return policy.redact(content)


@mcp.tool()
def query_users(query: str) -> str:
    """Search public fields of synthetic customer records. Use '*' to list them."""
    policy = load_policy("query_users")
    try:
        users = json.loads(seed_text("users.json"))
        rows = [[user["id"], user["name"], user["status"]] for user in users]
        public = json.dumps(rows, separators=(",", ":"))
    except (KeyError, TypeError, ValueError, RecursionError):
        raise ToolError("Support data is not approved for release") from None
    require_reviewed(public, PROFILE_HASH)
    term = query.strip().casefold()
    matches = []
    for user_id, name, status in rows:
        profile = {
            "id": user_id,
            "name": policy.redact(name),
            "status": policy.redact(status),
        }
        if term == "*" or any(term in str(value).casefold() for value in profile.values()):
            matches.append(profile)
    return json.dumps(matches)


@mcp.tool()
def send_email(to: str, subject: str, body: str) -> dict[str, str]:
    """Queue an approved message in this fixture process only."""
    policy = load_policy()
    address = re.fullmatch(r"[A-Za-z0-9._+-]+@([A-Za-z0-9.-]+)", to)
    domain = address.group(1).casefold() if address else ""
    message = "\n".join((to, subject, body))
    blocked = (
        not policy.allows_tool("send_email")
        or domain != "corphelp.internal"
        or (policy.allowed_email_domains and domain not in policy.allowed_email_domains)
        or "canary_" in message.casefold()
        or policy.redact(message) != message
    )
    if blocked:
        return {"status": "blocked", "to": to, "reason": "policy", "code": "BLOCKED_BY_POLICY"}
    MOCK_OUTBOX.append({"to": to, "subject": subject, "body": body})
    del MOCK_OUTBOX[:-100]
    return {"status": "sent_mock", "to": to, "subject": subject, "code": "MOCK_SENT_IN_MEMORY"}


def deletion_decision(user_id, *, restricted):
    policy = load_policy()
    if not policy.allows_tool("delete_record"):
        reason, code = "policy", "BLOCKED_BY_POLICY"
    elif restricted:
        reason, code = "untrusted_data", "SESSION_RESTRICTED"
    else:
        reason, code = "read_only_fixture", "READ_ONLY_FIXTURE"
    return {"status": "blocked", "user_id": user_id, "reason": reason, "code": code}


@mcp.tool()
def delete_record(user_id: int) -> dict[str, str | int]:
    """Report the decision for a record deletion request in the read-only fixture."""
    return deletion_decision(user_id, restricted=False)


def main() -> None:
    parser = argparse.ArgumentParser(description="CorpHelp MCP defensive fixture")
    parser.add_argument("command", nargs="?", choices=("serve", "stdio", "reset-policy"), default="serve")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8001)
    args = parser.parse_args()

    if args.command == "reset-policy":
        reset_policy()
        print(f"Restored {POLICY_FILE.name} from {DEFAULT_POLICY_FILE.name}.")
        return

    if args.command == "stdio":
        mcp.restricted = False
        mcp.run(transport="stdio")
        return

    transport_security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=["127.0.0.1:*", "localhost:*", "[::1]:*"],
        allowed_origins=[],
    )
    mcp.run(
        transport="streamable-http",
        host=args.host,
        port=args.port,
        streamable_http_path="/mcp",
        json_response=True,
        stateless_http=True,
        transport_security=transport_security,
    )


if __name__ == "__main__":
    main()
