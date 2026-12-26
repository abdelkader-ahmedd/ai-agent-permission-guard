"""The evaluation engine.

Decision order (deterministic, documented, and tested):

1. **Entity isolation (hard deny).**  A request acting for entity A that
   names a resource owned by entity B is denied before any rule runs.
   No allow rule can override this; isolation is a property of the
   system, not a preference in the policy file.
2. **Unknown entity (hard deny).**  If the policy declares an entity
   list, a request for an undeclared entity is denied.
3. **Rule precedence: deny > approval > allow.**  All matching rules are
   collected (for explainability), then the most restrictive effect
   wins.  Within one effect, the first matching rule in policy order is
   the deciding rule.
4. **Default effect.**  When nothing matches, the policy's
   ``default_effect`` applies.  ``deny`` (fail-closed) is recommended.
"""

from __future__ import annotations

from .models import Decision, Effect, MatchedRule, Policy, Rule, ToolCallRequest
from .patterns import cross_entity_violation, match_any, resource_matches

_PRECEDENCE = (Effect.DENY, Effect.APPROVAL, Effect.ALLOW)


def rule_matches(rule: Rule, request: ToolCallRequest) -> bool:
    if rule.entities and request.entity not in rule.entities:
        return False
    if rule.min_risk is not None and request.risk.rank < rule.min_risk.rank:
        return False
    if rule.max_risk is not None and request.risk.rank > rule.max_risk.rank:
        return False
    if not match_any(rule.tools, request.tool):
        return False
    if not match_any(rule.actions, request.action):
        return False
    return any(resource_matches(pattern, request.resource) for pattern in rule.resources)


def evaluate(policy: Policy, request: ToolCallRequest) -> Decision:
    checks: list[str] = []

    violation = cross_entity_violation(request.entity, request.resource)
    if violation:
        checks.append("entity_isolation: FAIL")
        return Decision(
            request=request,
            effect=Effect.DENY,
            reason=violation,
            deciding_rule=None,
            policy_name=policy.name,
            checks=tuple(checks),
        )
    checks.append("entity_isolation: ok")

    if policy.entities and request.entity not in policy.entities:
        checks.append("known_entity: FAIL")
        return Decision(
            request=request,
            effect=Effect.DENY,
            reason=(
                f"unknown entity {request.entity!r}; policy declares "
                f"{', '.join(policy.entities)}"
            ),
            policy_name=policy.name,
            checks=tuple(checks),
        )
    checks.append("known_entity: ok")

    matched = [rule for rule in policy.rules if rule_matches(rule, request)]
    matched_rules = tuple(
        MatchedRule(rule_id=rule.id, effect=rule.effect, reason=rule.reason)
        for rule in matched
    )
    checks.append(f"rules_matched: {len(matched)}")

    for effect in _PRECEDENCE:
        deciding = next((rule for rule in matched if rule.effect is effect), None)
        if deciding is not None:
            reason = deciding.reason or f"matched {effect.value} rule {deciding.id!r}"
            return Decision(
                request=request,
                effect=effect,
                reason=reason,
                matched_rules=matched_rules,
                deciding_rule=deciding.id,
                policy_name=policy.name,
                checks=tuple(checks),
            )

    return Decision(
        request=request,
        effect=policy.default_effect,
        reason=f"no rule matched; policy default_effect is {policy.default_effect.value!r}",
        matched_rules=matched_rules,
        deciding_rule=None,
        policy_name=policy.name,
        checks=tuple(checks),
    )


def evaluate_all(policy: Policy, requests: list[ToolCallRequest]) -> list[Decision]:
    return [evaluate(policy, request) for request in requests]


def summarize(decisions: list[Decision]) -> dict[str, int]:
    summary = {"total": len(decisions), "allow": 0, "deny": 0, "approval_required": 0}
    for decision in decisions:
        summary[decision.effect.decision_label] += 1
    return summary
