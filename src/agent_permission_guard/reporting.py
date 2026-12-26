"""JSON and Markdown rendering of decisions and audit verification."""

from __future__ import annotations

import json
from typing import Any

from .audit import VerificationResult
from .engine import summarize
from .models import Decision, Policy


def decisions_to_dict(policy: Policy, decisions: list[Decision]) -> dict[str, Any]:
    return {
        "policy": policy.name,
        "policy_version": policy.version,
        "summary": summarize(decisions),
        "decisions": [decision.to_dict() for decision in decisions],
    }


def decisions_to_json(policy: Policy, decisions: list[Decision]) -> str:
    return json.dumps(decisions_to_dict(policy, decisions), indent=2, ensure_ascii=False)


def _escape_cell(value: Any) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def decisions_to_markdown(policy: Policy, decisions: list[Decision]) -> str:
    summary = summarize(decisions)
    lines = [
        f"# Permission decisions — policy `{policy.name}`",
        "",
        f"Total: {summary['total']} · Allow: {summary['allow']} · "
        f"Deny: {summary['deny']} · Approval required: {summary['approval_required']}",
        "",
        "| Request | Entity | Tool | Action | Resource | Risk | Decision | Deciding rule |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for d in decisions:
        lines.append(
            "| " + " | ".join(_escape_cell(v) for v in (
                d.request.id, d.request.entity, d.request.tool, d.request.action,
                d.request.resource, d.request.risk.value,
                d.effect.decision_label, d.deciding_rule or "—",
            )) + " |"
        )
    lines += ["", "## Reasons", ""]
    for d in decisions:
        lines.append(
            f"- **{_escape_cell(d.request.id)}** "
            f"({d.effect.decision_label}): {_escape_cell(d.reason)}"
        )
        if d.matched_rules:
            matched = ", ".join(
                f"`{m.rule_id}` ({m.effect.value})" for m in d.matched_rules
            )
            lines.append(f"  - Matched rules: {matched}")
    return "\n".join(lines) + "\n"


def verification_to_text(result: VerificationResult, path: str) -> str:
    if result.ok:
        head = result.head_hash or "(empty log)"
        return (
            f"OK: {path} verified, {result.entries_checked} entr"
            f"{'y' if result.entries_checked == 1 else 'ies'}, head hash {head}"
        )
    lines = [f"FAILED: {path} does not verify "
             f"({result.entries_checked} entries checked)"]
    lines += [f"  - {error}" for error in result.errors]
    return "\n".join(lines)


def verification_to_json(result: VerificationResult, path: str) -> str:
    return json.dumps({"log": path, **result.to_dict()}, indent=2, ensure_ascii=False)


def verification_to_markdown(result: VerificationResult, path: str) -> str:
    status = "OK" if result.ok else "FAILED"
    lines = [
        "# Audit log verification",
        "",
        f"- Log: `{path}`",
        f"- Status: **{status}**",
        f"- Entries checked: {result.entries_checked}",
        f"- Head hash: `{result.head_hash or '(empty log)'}`",
    ]
    if result.errors:
        lines += ["", "## Errors", ""] + [f"- {_escape_cell(e)}" for e in result.errors]
    return "\n".join(lines) + "\n"
