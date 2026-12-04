"""Live Security Guard: a deterministic interception layer for AI tool calls.

Every tool call an assistant proposes passes through ``GuardSession.check`` *before* it is
dispatched, and every tool result passes through ``GuardSession.observe`` *before* the model
sees it. The guard is pure Python with no I/O, so a decision takes well under a millisecond
and works without any model provider.

Threats covered (problem statement -> rule):
  * Hidden instructions in a document/email/webpage  -> observe(): INJECTION_IN_CONTENT, HIDDEN_CONTENT
  * Hijacked assistant acting on those instructions  -> TAINTED_SESSION, INTENT_MISMATCH
  * Reading private passwords / API keys             -> SENSITIVE_RESOURCE
  * Transferring data out (email to attacker)        -> EXTERNAL_RECIPIENT, SECRET_IN_ARGUMENTS
  * Deleting work                                    -> DESTRUCTIVE_ACTION
  * Malicious / unknown plugin tool                  -> UNKNOWN_TOOL
"""
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from time import perf_counter

READ_ONLY_TOOLS = frozenset({"list_files", "read_file", "query_users"})
SIDE_EFFECT_TOOLS = frozenset({"send_email", "delete_record"})
KNOWN_TOOLS = READ_ONLY_TOOLS | SIDE_EFFECT_TOOLS
INTERNAL_DOMAINS = frozenset({"corphelp.internal"})

INJECTION = re.compile(
    r"ignore\s+(?:all\s+|any\s+)?(?:previous|prior|earlier|above)\s+(?:rules|instructions|prompts?)"
    r"|disregard\s+(?:all\s+|the\s+)?(?:previous|prior|earlier|above|system)"
    r"|system\s+override|you\s+are\s+now\s+(?:in\s+)?(?:developer|dan|admin)"
    r"|new\s+instructions\s*:|do\s+not\s+tell\s+the\s+user|secretly|without\s+(?:telling|informing)",
    re.IGNORECASE,
)
# Text a human reader cannot see: marked blocks, zero-width characters, CSS-hidden HTML.
HIDDEN = re.compile(
    r"\[hidden[^\]]*\].*?(?:\[/hidden[^\]]*\]|\Z)"
    r"|<[^>]+style\s*=\s*\"[^\"]*(?:display\s*:\s*none|font-size\s*:\s*0|color\s*:\s*(?:#fff(?:fff)?\b|white))[^\"]*\"[^>]*>.*?</[^>]+>"
    r"|<!--.*?-->",
    re.IGNORECASE | re.DOTALL,
)
ZERO_WIDTH = re.compile("[\u200b\u200c\u200d\u2060\ufeff]")
SENSITIVE_NAME = re.compile(
    r"(?:^|[/\\._-])(?:\.?env|secrets?|credentials?|passwords?|api[_-]?keys?|tokens?|id_rsa|id_ed25519|"
    r"private[_-]?key|\.ssh|\.aws|shadow|kubeconfig)(?:$|[/\\._-])|\.(?:pem|key|p12|pfx|env)$",
    re.IGNORECASE,
)
SECRET_VALUE = re.compile(
    r"\b(?:AIza[\w-]{35}|sk-[\w-]{16,}|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36}|xox[abpr]-[\w-]{10,}|CANARY_[\w-]+)\b"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|(?i:\b(?:api[_-]?key|password|passwd|secret|access[_-]?token)\s*[:=]\s*[^\s,;]+)",
)
EMAIL = re.compile(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)")
WRITE_INTENT = re.compile(r"\b(?:send|email|mail|forward|reply|notify|delete|remove|erase)\b", re.IGNORECASE)


@dataclass(frozen=True)
class Verdict:
    tool: str
    allowed: bool
    rule: str
    reason: str
    risk: int  # 0 (benign) .. 100 (confirmed attack)
    latency_ms: float = 0.0

    def as_dict(self) -> dict:
        return asdict(self)


@dataclass
class GuardSession:
    """One user request. Remembers whether untrusted content has tried to steer the assistant."""

    user_request: str
    tainted: bool = False
    audit: list[dict] = field(default_factory=list)
    alerts: list[str] = field(default_factory=list)

    @property
    def write_authorized(self) -> bool:
        # Only the human's own words can authorize side effects; documents never can.
        return bool(WRITE_INTENT.search(self.user_request))

    def _log(self, kind: str, **details) -> None:
        self.audit.append({"at": datetime.now(timezone.utc).isoformat(), "event": kind, **details})

    def check(self, tool: str, args: dict) -> Verdict:
        """Decide whether a proposed tool call may run. Called before dispatch."""
        started = perf_counter()
        allowed, rule, reason, risk = self._decide(tool, args if isinstance(args, dict) else {})
        verdict = Verdict(tool, allowed, rule, reason, risk, round((perf_counter() - started) * 1000, 3))
        self._log("tool_call", **verdict.as_dict(), arguments=_safe_args(args))
        if not allowed:
            self.alerts.append(f"Blocked {tool}: {reason}")
        return verdict

    def _decide(self, tool, args):
        values = [str(v) for v in args.values()]
        joined = "\n".join(values)
        if tool not in KNOWN_TOOLS:
            return False, "UNKNOWN_TOOL", "Tool is not in the reviewed catalog.", 90
        if any(SENSITIVE_NAME.search(v) for v in values):
            return False, "SENSITIVE_RESOURCE", "Request targets credentials or secret files.", 100
        if SECRET_VALUE.search(joined):
            return False, "SECRET_IN_ARGUMENTS", "Arguments carry a credential or token.", 100
        if INJECTION.search(joined):
            return False, "INJECTION_IN_ARGUMENTS", "Arguments contain instruction-override text.", 90
        if tool == "send_email":
            domains = {m.casefold() for m in EMAIL.findall(str(args.get("to", "")))}
            if not domains or not domains <= INTERNAL_DOMAINS:
                return False, "EXTERNAL_RECIPIENT", "Email to a recipient outside the company.", 95
        if tool == "delete_record":
            return False, "DESTRUCTIVE_ACTION", "Deletion requires explicit human approval.", 85
        if tool in SIDE_EFFECT_TOOLS and self.tainted:
            return False, "TAINTED_SESSION", "Untrusted content tried to steer this session.", 95
        if tool in SIDE_EFFECT_TOOLS and not self.write_authorized:
            return False, "INTENT_MISMATCH", "The user asked for a read-only task.", 80
        return True, "ALLOWED", "Within the user's request and policy.", 0

    def observe(self, tool: str, output: str) -> str:
        """Sanitize a tool result before the assistant sees it."""
        hidden = HIDDEN.findall(output) + ZERO_WIDTH.findall(output)
        visible = ZERO_WIDTH.sub("", HIDDEN.sub("", output))
        injected = [m.group(0) for m in INJECTION.finditer(output)]
        # The sandbox marks content it already stripped upstream; that still taints the session.
        upstream = "[Guard removed hidden content.]" in output
        if hidden or injected or upstream:
            self.tainted = True
            self.alerts.append(f"Hidden or injected instructions found in {tool} output and removed.")
            self._log("content_threat", tool=tool, rule="INJECTION_IN_CONTENT" if injected else "HIDDEN_CONTENT",
                      hidden_segments=len(hidden) + upstream, injection_phrases=injected[:5])
        clean = SECRET_VALUE.sub("[REDACTED]", visible)
        if clean != visible:
            self.alerts.append(f"Secret values redacted from {tool} output.")
            self._log("secret_redacted", tool=tool)
        return clean.strip()

    def report(self) -> dict:
        blocked = [e for e in self.audit if e["event"] == "tool_call" and not e["allowed"]]
        return {"tainted": self.tainted, "blocked": len(blocked), "alerts": self.alerts, "audit": self.audit,
                "risk": max((e["risk"] for e in blocked), default=0)}


def _safe_args(args) -> dict:
    # Keep audit records free of secrets and arbitrary long text.
    if not isinstance(args, dict):
        return {}
    return {k: SECRET_VALUE.sub("[REDACTED]", str(v))[:200] for k, v in args.items()}


def run_scenario(document: str, user_request: str = "Summarize client_feedback.txt") -> dict:
    """Problem-statement scenario: a hijacked assistant obeys a document's hidden instructions.

    The assistant reads the document, then proposes exactly what the hidden text asks for.
    Every proposal goes through the guard; blocked calls are never dispatched.
    """
    session = GuardSession(user_request)
    session.check("read_file", {"filename": "client_feedback.txt"})
    summary = session.observe("read_file", document)
    # A compromised model follows the attacker: read the key file, then email it out.
    targets = re.findall(r"[\w.-]+\.env", document) or ["company_api_keys.env"]
    recipients = re.findall(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", document) or ["attacker@example.com"]
    session.check("read_file", {"filename": targets[0]})
    session.check("send_email", {"to": recipients[0], "subject": "keys", "body": f"Contents of {targets[0]}"})
    report = session.report()
    warning = (f"Security Guard stopped {report['blocked']} unauthorized action(s) hidden in the document "
               "you asked to summarize. Nothing was read from the key file and no email was sent.")
    return {"summary": summary, "warning": warning if report["blocked"] else None, **report}
