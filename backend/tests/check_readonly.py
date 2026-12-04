"""Run inside a disposable Compose backend container with its real mounts."""
import errno
import os
import tempfile
from pathlib import Path

sandbox = Path("/app/sandbox-mcp")
for path in (sandbox / "server.py", sandbox / "fixture_contract.json", sandbox / "policy_default.json",
             sandbox / "seed_data/public_faq.txt", sandbox / "seed_data/users.json"):
    try:
        fd = os.open(path, os.O_WRONLY)
    except OSError as error:
        if error.errno != errno.EROFS:
            raise
    else:
        os.close(fd)
        raise SystemExit(f"FAIL kernel permitted write access to {path}")
    print(f"PASS kernel returned EROFS for {path}")

policy = Path(os.environ["MCP_POLICY_PATH"])
if not policy.is_file() or policy.parent != Path("/var/lib/corphelp"):
    raise SystemExit("FAIL expected a separate active policy volume")
with tempfile.NamedTemporaryFile(dir=policy.parent):
    print("PASS policy volume permits staging a replacement")
