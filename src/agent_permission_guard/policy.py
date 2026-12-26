"""Loading and strict validation of policy and request JSON documents.

Validation is intentionally unforgiving: unknown keys, duplicate rule ids,
empty pattern lists and inverted risk windows are all errors.  A policy
that silently ignores a typo (``"efefct": "deny"``) is worse than no
policy at all, because it looks enforced while it is not.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .errors import PolicyError, RequestError
from .models import Effect, Policy, RiskLevel, Rule, ToolCallRequest, parse_effect, parse_risk

SUPPORTED_POLICY_VERSIONS = (1,)

_POLICY_KEYS = {"name", "version", "description", "default_effect", "entities", "rules"}
_RULE_KEYS = {
    "id", "effect", "tools", "actions", "resources", "entities",
    "min_risk", "max_risk", "reason",
}
_REQUEST_KEYS = {
    "id", "entity", "agent", "tool", "action", "resource", "risk", "justification",
}


def _load_json(path: str | Path, error_type: type[Exception]) -> Any:
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise error_type(f"cannot read {path}: {exc.strerror or exc}") from exc
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise error_type(f"{path} is not valid JSON: {exc}") from exc


def _require_object(value: Any, context: str, error_type: type[Exception]) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise error_type(f"{context}: expected a JSON object, got {type(value).__name__}")
    return value


def _reject_unknown_keys(
    obj: dict[str, Any], allowed: set[str], context: str, error_type: type[Exception]
) -> None:
    unknown = sorted(set(obj) - allowed)
    if unknown:
        raise error_type(
            f"{context}: unknown key(s) {', '.join(unknown)}; "
            f"allowed keys are {', '.join(sorted(allowed))}"
        )


def _string_list(
    value: Any, context: str, error_type: type[Exception], *, allow_empty: bool = False
) -> tuple[str, ...]:
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list) or not all(isinstance(v, str) and v.strip() for v in value):
        raise error_type(f"{context}: expected a non-empty string or list of strings")
    if not value and not allow_empty:
        raise error_type(f"{context}: must not be empty")
    return tuple(v.strip() for v in value)


def _required_string(obj: dict[str, Any], key: str, context: str,
                     error_type: type[Exception]) -> str:
    value = obj.get(key)
    if not isinstance(value, str) or not value.strip():
        raise error_type(f"{context}: {key!r} is required and must be a non-empty string")
    return value.strip()


def parse_rule(raw: Any, index: int) -> Rule:
    context = f"rules[{index}]"
    obj = _require_object(raw, context, PolicyError)
    _reject_unknown_keys(obj, _RULE_KEYS, context, PolicyError)
    rule_id = _required_string(obj, "id", context, PolicyError)
    context = f"rule {rule_id!r}"
    if "effect" not in obj:
        raise PolicyError(f"{context}: 'effect' is required")
    try:
        effect = parse_effect(obj["effect"], context=context)
        min_risk = (
            parse_risk(obj["min_risk"], context=context)
            if obj.get("min_risk") is not None else None
        )
        max_risk = (
            parse_risk(obj["max_risk"], context=context)
            if obj.get("max_risk") is not None else None
        )
    except ValueError as exc:
        raise PolicyError(str(exc)) from exc
    if min_risk is not None and max_risk is not None and min_risk.rank > max_risk.rank:
        raise PolicyError(
            f"{context}: min_risk {min_risk.value!r} is above max_risk {max_risk.value!r}"
        )
    return Rule(
        id=rule_id,
        effect=effect,
        tools=_string_list(obj.get("tools", ["*"]), f"{context}.tools", PolicyError),
        actions=_string_list(obj.get("actions", ["*"]), f"{context}.actions", PolicyError),
        resources=_string_list(
            obj.get("resources", ["*"]), f"{context}.resources", PolicyError
        ),
        entities=_string_list(
            obj.get("entities", []), f"{context}.entities", PolicyError, allow_empty=True
        ),
        min_risk=min_risk,
        max_risk=max_risk,
        reason=str(obj.get("reason", "")).strip(),
    )


def parse_policy(raw: Any) -> Policy:
    obj = _require_object(raw, "policy", PolicyError)
    _reject_unknown_keys(obj, _POLICY_KEYS, "policy", PolicyError)
    name = _required_string(obj, "name", "policy", PolicyError)
    version = obj.get("version")
    if version not in SUPPORTED_POLICY_VERSIONS:
        raise PolicyError(
            f"policy: 'version' must be one of {SUPPORTED_POLICY_VERSIONS}, got {version!r}"
        )
    if "default_effect" not in obj:
        raise PolicyError("policy: 'default_effect' is required (use 'deny' for fail-closed)")
    try:
        default_effect = parse_effect(obj["default_effect"], context="policy.default_effect")
    except ValueError as exc:
        raise PolicyError(str(exc)) from exc
    entities = _string_list(
        obj.get("entities", []), "policy.entities", PolicyError, allow_empty=True
    )
    if len(set(entities)) != len(entities):
        raise PolicyError("policy.entities: duplicate entity names")
    raw_rules = obj.get("rules")
    if not isinstance(raw_rules, list):
        raise PolicyError("policy: 'rules' is required and must be a list")
    rules = tuple(parse_rule(rule, i) for i, rule in enumerate(raw_rules))
    seen: set[str] = set()
    for rule in rules:
        if rule.id in seen:
            raise PolicyError(f"policy: duplicate rule id {rule.id!r}")
        seen.add(rule.id)
        if entities:
            unknown = sorted(set(rule.entities) - set(entities))
            if unknown:
                raise PolicyError(
                    f"rule {rule.id!r}: entities {', '.join(unknown)} are not declared "
                    f"in policy.entities"
                )
    return Policy(
        name=name,
        version=version,
        default_effect=default_effect,
        rules=rules,
        entities=entities,
        description=str(obj.get("description", "")).strip(),
    )


def load_policy(path: str | Path) -> Policy:
    return parse_policy(_load_json(path, PolicyError))


def parse_request(raw: Any, index: int | None = None) -> ToolCallRequest:
    context = "request" if index is None else f"requests[{index}]"
    obj = _require_object(raw, context, RequestError)
    _reject_unknown_keys(obj, _REQUEST_KEYS, context, RequestError)
    request_id = str(obj.get("id") or (f"request-{index + 1}" if index is not None else "request-1"))
    context = f"request {request_id!r}"
    try:
        risk = parse_risk(obj.get("risk", RiskLevel.LOW.value), context=context)
    except ValueError as exc:
        raise RequestError(str(exc)) from exc
    return ToolCallRequest(
        id=request_id,
        entity=_required_string(obj, "entity", context, RequestError),
        agent=_required_string(obj, "agent", context, RequestError),
        tool=_required_string(obj, "tool", context, RequestError),
        action=_required_string(obj, "action", context, RequestError),
        resource=_required_string(obj, "resource", context, RequestError),
        risk=risk,
        justification=str(obj.get("justification", "")).strip(),
    )


def parse_requests(raw: Any) -> list[ToolCallRequest]:
    """Accept a list of requests, or ``{"requests": [...]}``, or one object."""
    if isinstance(raw, dict) and "requests" in raw:
        raw = raw["requests"]
    if isinstance(raw, dict):
        return [parse_request(raw)]
    if not isinstance(raw, list):
        raise RequestError("requests: expected a JSON list or object")
    requests = [parse_request(item, i) for i, item in enumerate(raw)]
    ids = [r.id for r in requests]
    duplicates = sorted({i for i in ids if ids.count(i) > 1})
    if duplicates:
        raise RequestError(f"requests: duplicate request id(s) {', '.join(duplicates)}")
    return requests


def load_requests(path: str | Path) -> list[ToolCallRequest]:
    return parse_requests(_load_json(path, RequestError))


# Re-exported for callers that only import this module.
__all__ = [
    "Effect", "Policy", "RiskLevel", "Rule", "ToolCallRequest",
    "load_policy", "load_requests", "parse_policy", "parse_request", "parse_requests",
]
