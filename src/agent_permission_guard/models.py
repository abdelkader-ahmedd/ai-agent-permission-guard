"""Core data model: effects, risk levels, rules, requests and decisions.

The model is deliberately small and explicit.  An AI agent asking to run a
tool is treated the way an operating system treats a privileged user: the
request names *who* is acting (entity + agent), *what* they want to do
(tool + action), *on what* (resource) and *how dangerous* it is (risk).
A policy answers with exactly one of three effects.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Effect(str, Enum):
    """The three possible outcomes of a policy evaluation."""

    ALLOW = "allow"
    DENY = "deny"
    APPROVAL = "approval"

    @property
    def decision_label(self) -> str:
        """Human-facing label used in reports."""
        return {
            Effect.ALLOW: "allow",
            Effect.DENY: "deny",
            Effect.APPROVAL: "approval_required",
        }[self]


class RiskLevel(str, Enum):
    """Ordered risk classification for a tool call."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _RISK_ORDER[self]

    def __le__(self, other: "RiskLevel") -> bool:  # type: ignore[override]
        return self.rank <= other.rank

    def __ge__(self, other: "RiskLevel") -> bool:  # type: ignore[override]
        return self.rank >= other.rank


_RISK_ORDER = {
    RiskLevel.LOW: 0,
    RiskLevel.MEDIUM: 1,
    RiskLevel.HIGH: 2,
    RiskLevel.CRITICAL: 3,
}


def parse_effect(value: Any, *, context: str) -> Effect:
    try:
        return Effect(str(value).strip().lower())
    except ValueError:
        allowed = ", ".join(e.value for e in Effect)
        raise ValueError(f"{context}: effect must be one of {allowed}, got {value!r}") from None


def parse_risk(value: Any, *, context: str) -> RiskLevel:
    try:
        return RiskLevel(str(value).strip().lower())
    except ValueError:
        allowed = ", ".join(r.value for r in RiskLevel)
        raise ValueError(f"{context}: risk must be one of {allowed}, got {value!r}") from None


@dataclass(frozen=True)
class Rule:
    """One policy rule.

    A rule matches a request when *every* dimension matches: tool pattern,
    action pattern, resource pattern, entity scope and risk window.
    ``entities`` empty means "any entity"; ``max_risk``/``min_risk`` bound
    the risk levels the rule applies to (``None`` means unbounded).
    """

    id: str
    effect: Effect
    tools: tuple[str, ...] = ("*",)
    actions: tuple[str, ...] = ("*",)
    resources: tuple[str, ...] = ("*",)
    entities: tuple[str, ...] = ()
    min_risk: RiskLevel | None = None
    max_risk: RiskLevel | None = None
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "effect": self.effect.value,
            "tools": list(self.tools),
            "actions": list(self.actions),
            "resources": list(self.resources),
            "entities": list(self.entities),
            "min_risk": self.min_risk.value if self.min_risk else None,
            "max_risk": self.max_risk.value if self.max_risk else None,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class Policy:
    """A validated policy document."""

    name: str
    version: int
    default_effect: Effect
    rules: tuple[Rule, ...]
    entities: tuple[str, ...] = ()
    description: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "default_effect": self.default_effect.value,
            "entities": list(self.entities),
            "description": self.description,
            "rules": [rule.to_dict() for rule in self.rules],
        }


@dataclass(frozen=True)
class ToolCallRequest:
    """A single tool call an agent wants to make."""

    id: str
    entity: str
    agent: str
    tool: str
    action: str
    resource: str
    risk: RiskLevel = RiskLevel.LOW
    justification: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "entity": self.entity,
            "agent": self.agent,
            "tool": self.tool,
            "action": self.action,
            "resource": self.resource,
            "risk": self.risk.value,
            "justification": self.justification,
        }


@dataclass(frozen=True)
class MatchedRule:
    """A rule that matched, kept for explainability in reports."""

    rule_id: str
    effect: Effect
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"rule_id": self.rule_id, "effect": self.effect.value, "reason": self.reason}


@dataclass(frozen=True)
class Decision:
    """The outcome of evaluating one request against a policy."""

    request: ToolCallRequest
    effect: Effect
    reason: str
    matched_rules: tuple[MatchedRule, ...] = ()
    deciding_rule: str | None = None
    policy_name: str = ""
    checks: tuple[str, ...] = field(default_factory=tuple)

    @property
    def allowed(self) -> bool:
        return self.effect is Effect.ALLOW

    def to_dict(self) -> dict[str, Any]:
        return {
            "request_id": self.request.id,
            "entity": self.request.entity,
            "agent": self.request.agent,
            "tool": self.request.tool,
            "action": self.request.action,
            "resource": self.request.resource,
            "risk": self.request.risk.value,
            "decision": self.effect.decision_label,
            "reason": self.reason,
            "deciding_rule": self.deciding_rule,
            "matched_rules": [m.to_dict() for m in self.matched_rules],
            "checks": list(self.checks),
            "policy": self.policy_name,
        }
