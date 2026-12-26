"""ai-agent-permission-guard: a policy engine for AI agent tool calls.

An agent with tools is not a chatbot; it is a privileged user.  This
package decides -- before a tool runs -- whether a call is allowed,
denied, or needs a human's approval, with entity isolation between the
contexts an agent serves and a tamper-evident audit log of every decision.
"""

from .audit import VerificationResult, append_entry, read_entries, verify_chain
from .engine import evaluate, evaluate_all, summarize
from .errors import AuditError, GuardError, PolicyError, RequestError
from .models import Decision, Effect, Policy, RiskLevel, Rule, ToolCallRequest
from .policy import load_policy, load_requests, parse_policy, parse_requests

__version__ = "0.1.0"

__all__ = [
    "AuditError",
    "Decision",
    "Effect",
    "GuardError",
    "Policy",
    "PolicyError",
    "RequestError",
    "RiskLevel",
    "Rule",
    "ToolCallRequest",
    "VerificationResult",
    "__version__",
    "append_entry",
    "evaluate",
    "evaluate_all",
    "load_policy",
    "load_requests",
    "parse_policy",
    "parse_requests",
    "read_entries",
    "summarize",
    "verify_chain",
]
