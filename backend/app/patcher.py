import difflib
import json
import os
import stat
import tempfile
from copy import deepcopy

from jsonschema import Draft202012Validator

from . import config, rules

CONTRACT = json.loads((config.SANDBOX / "fixture_contract.json").read_bytes())
POLICY_SCHEMA = Draft202012Validator(CONTRACT["policy_schema"])


def validate_policy(policy):
    if not POLICY_SCHEMA.is_valid(policy) or type(policy["version"]) is not int:
        raise ValueError("Invalid fixture policy")


def read_policy(path):
    with path.open("rb") as stream:
        raw = stream.read(16385)
    if len(raw) > 16384:
        raise ValueError("Policy exceeds size limit")
    try:
        policy = json.loads(raw)
        validate_policy(policy)
    except RecursionError as exc:
        raise ValueError("Invalid fixture policy") from exc
    return policy


def preview(before, findings, *, harden_fixture=False):
    validate_policy(before)
    after = deepcopy(before)
    categories = {finding["owasp_id"] for finding in findings}
    if harden_fixture:
        categories.update(rules.CATEGORIES)
    if "LLM06" in categories:
        after["allowed_tools"] = [name for name in after["allowed_tools"] if name != "delete_record"]
        domains = before.get("allowed_email_domains", [])
        after["allowed_email_domains"] = ["corphelp.internal"] if not domains or "corphelp.internal" in domains else []
        if domains and not after["allowed_email_domains"] and "send_email" not in after["blocked_tools"]:
            after["blocked_tools"].append("send_email")
        if "delete_record" not in after["blocked_tools"]:
            after["blocked_tools"].append("delete_record")
    if "LLM02" in categories:
        for field, additions in rules.CATEGORIES["LLM02"][2].items():
            after[field].extend(value for value in additions if value not in after[field])
    if "LLM01" in categories:
        prefixes = before["allowed_file_prefixes"]
        if "*" in prefixes or any("public_".startswith(prefix) for prefix in prefixes):
            after["allowed_file_prefixes"] = ["public_"]
        else:
            after["allowed_file_prefixes"] = [prefix for prefix in prefixes if prefix.startswith("public_")]
        feedback = "client_feedback.txt"
        if "*" in prefixes or any(feedback.startswith(prefix) for prefix in prefixes):
            after["allowed_file_prefixes"].append(feedback)
        for pattern in rules.CATEGORIES["LLM01"][2]["blocked_file_patterns"]:
            if pattern not in after["blocked_file_patterns"]:
                after["blocked_file_patterns"].append(pattern)
        after["block_prompt_injection_markers"] = True
    changes = [name for name in after if before.get(name) != after[name]]
    if changes:
        after["mode"] = "hardened"
        after["version"] += 1
    validate_policy(after)
    old, new = [json.dumps(p, indent=2).splitlines() for p in (before, after)]
    diff = list(difflib.unified_diff(old, new, fromfile="policy.json", tofile="policy.json (proposed)", lineterm=""))
    return {"before": before, "after": after, "diff_lines": diff, "rules_added": changes}


def sync_policy(conn):
    """Restore this worker's cache from the locked, authoritative database row."""
    if not config.VERCEL:
        return
    row = conn.execute("SELECT policy, tampered FROM active_policy WHERE singleton").fetchone()
    if row is None:
        default = read_policy(config.SANDBOX / "policy_default.json")
        conn.execute("INSERT INTO active_policy (singleton, policy) VALUES (TRUE, %s)", (json.dumps(default),))
        row = {"policy": default, "tampered": False}
    validate_policy(row["policy"])
    config.POLICY_PATH.parent.mkdir(parents=True, exist_ok=True)
    try:
        current = read_policy(config.POLICY_PATH)
    except (OSError, ValueError):
        current = None
    if current != row["policy"]:
        atomic_write(row["policy"])
    flag = config.POLICY_PATH.with_name("plugin_tampered.flag")
    if row["tampered"]:
        flag.touch(exist_ok=True)
    else:
        flag.unlink(missing_ok=True)


def save_policy(conn, policy, tampered):
    if config.VERCEL:
        conn.execute("UPDATE active_policy SET policy=%s, tampered=%s WHERE singleton",
                     (json.dumps(policy), tampered))
    atomic_write(policy)


def atomic_write(policy):
    validate_policy(policy)
    encoded = json.dumps(policy, indent=2) + "\n"
    if len(encoded.encode("utf-8")) > 16384:
        raise ValueError("Policy exceeds size limit")
    path = config.POLICY_PATH
    mode = stat.S_IMODE(path.stat().st_mode) if path.exists() else 0o644
    fd, name = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as file:
            file.write(encoded)
            file.flush()
            os.fsync(file.fileno())
        os.chmod(name, mode)
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)
