"""Command-line interface.

Subcommands:

* ``evaluate``        -- evaluate request(s) against a policy
* ``policy validate`` -- check a policy file and summarise it
* ``audit verify``    -- verify a hash-chained audit log
* ``audit show``      -- print audit log entries

Exit codes: 0 success; 2 invalid input / unreadable file; 3 a decision
matched ``--fail-on``; 4 audit verification failed.  A *deny decision* is
a successful evaluation, so it exits 0 unless ``--fail-on deny`` is given
-- that keeps the tool usable both interactively and as a CI gate.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .audit import append_entry, read_entries, verify_chain
from .engine import evaluate_all, summarize
from .errors import GuardError
from .models import Effect
from .policy import load_policy, load_requests
from .reporting import (
    decisions_to_json,
    decisions_to_markdown,
    verification_to_json,
    verification_to_markdown,
    verification_to_text,
)

EXIT_OK = 0
EXIT_INPUT_ERROR = 2
EXIT_FAIL_ON = 3
EXIT_AUDIT_FAILED = 4


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-permission-guard",
        description=(
            "Policy engine for AI agent tool calls: allow / deny / "
            "approval-required decisions with entity isolation and a "
            "tamper-evident hash-chained audit log."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    evaluate = sub.add_parser(
        "evaluate", help="evaluate tool-call request(s) against a policy"
    )
    evaluate.add_argument("--policy", required=True, help="path to policy JSON")
    group = evaluate.add_mutually_exclusive_group(required=True)
    group.add_argument("--request", help="path to a single request JSON object")
    group.add_argument("--requests", help="path to a JSON list of requests")
    evaluate.add_argument(
        "--format", choices=("json", "markdown"), default="json",
        help="report format (default: json)",
    )
    evaluate.add_argument("--output", help="write the report to this file instead of stdout")
    evaluate.add_argument(
        "--audit-log",
        help="append every decision to this hash-chained audit log (JSONL)",
    )
    evaluate.add_argument(
        "--fail-on", default="",
        help="comma-separated decisions that make the exit code 3, "
             "e.g. --fail-on deny,approval",
    )
    evaluate.set_defaults(func=_cmd_evaluate)

    policy = sub.add_parser("policy", help="inspect policy files")
    policy_sub = policy.add_subparsers(dest="policy_command", required=True)
    validate = policy_sub.add_parser("validate", help="validate a policy and summarise it")
    validate.add_argument("--policy", required=True, help="path to policy JSON")
    validate.add_argument("--format", choices=("text", "json"), default="text")
    validate.set_defaults(func=_cmd_policy_validate)

    audit = sub.add_parser("audit", help="work with the hash-chained audit log")
    audit_sub = audit.add_subparsers(dest="audit_command", required=True)
    verify = audit_sub.add_parser("verify", help="verify the hash chain of an audit log")
    verify.add_argument("--log", required=True, help="path to audit log (JSONL)")
    verify.add_argument(
        "--format", choices=("text", "json", "markdown"), default="text"
    )
    verify.set_defaults(func=_cmd_audit_verify)
    show = audit_sub.add_parser("show", help="print audit log entries as JSON")
    show.add_argument("--log", required=True, help="path to audit log (JSONL)")
    show.add_argument("--limit", type=int, default=0,
                      help="show only the last N entries (0 = all)")
    show.set_defaults(func=_cmd_audit_show)

    return parser


def _parse_fail_on(raw: str) -> set[Effect]:
    effects: set[Effect] = set()
    for token in (t.strip().lower() for t in raw.split(",") if t.strip()):
        if token == "approval_required":
            token = "approval"
        try:
            effects.add(Effect(token))
        except ValueError:
            raise GuardError(
                f"--fail-on: unknown decision {token!r}; use allow, deny and/or approval"
            ) from None
    return effects


def _emit(text: str, output: str | None) -> None:
    if output:
        path = Path(output)
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text if text.endswith("\n") else text + "\n", encoding="utf-8")
        except OSError as exc:
            raise GuardError(f"cannot write {path}: {exc.strerror or exc}") from exc
        print(f"wrote {path}", file=sys.stderr)
    else:
        print(text)


def _cmd_evaluate(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy)
    requests = load_requests(args.request or args.requests)
    decisions = evaluate_all(policy, requests)

    if args.audit_log:
        for decision in decisions:
            append_entry(args.audit_log, {"type": "decision", **decision.to_dict()})

    report = (
        decisions_to_markdown(policy, decisions)
        if args.format == "markdown"
        else decisions_to_json(policy, decisions)
    )
    _emit(report, args.output)

    fail_on = _parse_fail_on(args.fail_on)
    if any(decision.effect in fail_on for decision in decisions):
        return EXIT_FAIL_ON
    return EXIT_OK


def _cmd_policy_validate(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy)
    by_effect = {effect.value: 0 for effect in Effect}
    for rule in policy.rules:
        by_effect[rule.effect.value] += 1
    if args.format == "json":
        print(json.dumps({
            "valid": True,
            "name": policy.name,
            "version": policy.version,
            "default_effect": policy.default_effect.value,
            "entities": list(policy.entities),
            "rules": len(policy.rules),
            "rules_by_effect": by_effect,
        }, indent=2))
    else:
        print(f"OK: policy {policy.name!r} (version {policy.version}) is valid")
        print(f"  default_effect: {policy.default_effect.value}")
        print(f"  entities: {', '.join(policy.entities) or '(none declared)'}")
        print(
            f"  rules: {len(policy.rules)} "
            f"(allow {by_effect['allow']}, deny {by_effect['deny']}, "
            f"approval {by_effect['approval']})"
        )
    return EXIT_OK


def _cmd_audit_verify(args: argparse.Namespace) -> int:
    result = verify_chain(args.log)
    if args.format == "json":
        print(verification_to_json(result, args.log))
    elif args.format == "markdown":
        print(verification_to_markdown(result, args.log), end="")
    else:
        print(verification_to_text(result, args.log))
    return EXIT_OK if result.ok else EXIT_AUDIT_FAILED


def _cmd_audit_show(args: argparse.Namespace) -> int:
    entries = read_entries(args.log)
    if args.limit > 0:
        entries = entries[-args.limit:]
    print(json.dumps(entries, indent=2, ensure_ascii=False))
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except GuardError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
