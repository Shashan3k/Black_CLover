import os
from pathlib import Path
from urllib.parse import urlsplit

from dotenv import load_dotenv

BACKEND = Path(__file__).resolve().parents[1]
load_dotenv(BACKEND.parent / ".env", interpolate=False)
SANDBOX = BACKEND.parent / "sandbox-mcp"
POLICY_PATH = (BACKEND / os.getenv("MCP_POLICY_PATH", str(SANDBOX / "policy.json"))).resolve()
DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
MCP_URL = os.getenv("MCP_SERVER_URL", "http://localhost:8001/mcp")
TRANSPORT = os.getenv("MCP_TRANSPORT", "http" if "MCP_SERVER_URL" in os.environ else "stdio")
url = urlsplit(MCP_URL)
if (url.scheme != "http" or url.hostname not in {"localhost", "127.0.0.1", "::1"}
        or url.path != "/mcp" or url.username or url.password or url.query or url.fragment):
    raise ValueError("MCP_SERVER_URL must identify the local CorpHelp /mcp endpoint")
if TRANSPORT not in {"http", "stdio"}:
    raise ValueError("MCP_TRANSPORT must be http or stdio")
