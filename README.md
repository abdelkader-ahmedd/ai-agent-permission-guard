# ai-agent-permission-guard

A policy engine for AI agent tool calls: every call an agent wants to
make is decided **before the tool runs** as `allow`, `deny`, or
`approval_required` — with entity isolation between the contexts an
agent serves, and a tamper-evident, hash-chained audit log of every
decision.

Python 3.11+, standard library only, no network calls, no dependencies.

## The problem

An AI agent with tools is not a chatbot. It is a privileged user: it can
read files, send messages, call APIs and spend money — and it can be
steered by untrusted content it reads (prompt injection) as well as by
its own mistakes. "Please don't read the secrets file" in a system
prompt is not an access-control mechanism.

This project applies ordinary security engineering to that user:

- **Least privilege by policy.** A JSON policy states which tools,
  actions and resources are allowed, denied, or need a human's approval,
  optionally bounded by risk level.
- **Entity isolation.** If one agent system serves separate entities
  (personal / a business / different clients), a request acting for one
  entity that names another entity's resource is denied outright —
  before rules run, and no allow rule can override it.
- **Fail closed.** Anything no rule matches gets the policy default;
  the bundled example defaults to `deny`.
- **Explainable decisions.** Every decision lists all matched rules and
  the deciding rule, in JSON or Markdown.
- **Tamper-evident audit.** Decisions can be appended to a SHA-256
  hash-chained JSONL log; editing, deleting or reordering history is
  detected by `audit verify`.

This is a lab/portfolio project built to demonstrate the design. It is
a decision engine, not a sandbox: a real deployment must call it before
every tool execution and honour the result (see
[docs/threat-model.md](docs/threat-model.md) for honest limits).

## How it works

```
agent wants to call a tool
        │
        ▼
┌──────────────────┐   entity isolation (hard deny)
│  request JSON    │ ─────────────────────────────┐
│  entity, agent,  │                              ▼
│  tool, action,   │                        ┌──────────┐
│  resource, risk  │                        │ decision │
└────────┬─────────┘                        │ allow /  │
         ▼                                  │ deny /   │
┌──────────────────┐   deny > approval      │ approval │
│  policy engine   │ ──────────────────────▶│          │
│  JSON policy     │   > allow > default    └────┬─────┘
└──────────────────┘                             ▼
                                    report (JSON / Markdown)
                                    + hash-chained audit log
```

Decision order (deterministic and tested):

1. Cross-entity resource → **deny**, regardless of rules.
2. Undeclared entity → **deny**.
3. All matching rules are collected; most restrictive wins:
   **deny > approval > allow**.
4. No match → policy `default_effect`.

Rules match on tool pattern, action pattern, resource pattern
(`entity:/path` globs), entity scope, and a risk window
(`min_risk`/`max_risk`, where `low < medium < high < critical`).
Full schema: [docs/policy-reference.md](docs/policy-reference.md).

## Quick start

No installation needed — run it from the repo root:

```bash
# Validate the example policy
PYTHONPATH=src python3 -m agent_permission_guard policy validate \
  --policy examples/policy.json

# Evaluate the example requests (JSON report)
PYTHONPATH=src python3 -m agent_permission_guard evaluate \
  --policy examples/policy.json \
  --requests examples/requests.json

# Same, as Markdown, and record every decision in an audit log
PYTHONPATH=src python3 -m agent_permission_guard evaluate \
  --policy examples/policy.json \
  --requests examples/requests.json \
  --format markdown \
  --audit-log audit.jsonl

# Verify the audit log's hash chain
PYTHONPATH=src python3 -m agent_permission_guard audit verify --log audit.jsonl

# Run the tests
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

Optionally `pip install .` provides an `agent-permission-guard` command.

## Example

The bundled policy (`examples/policy.json`) declares two isolated
entities, `personal` and `shop`, denies secret material, requires
approval for anything sent externally or written at high risk, and
allows routine reads of each entity's own documents. Evaluating the
eight bundled requests produces (real output, trimmed):

```text
Total: 8 · Allow: 3 · Deny: 3 · Approval required: 2

| Request | Entity | Tool | Action | Resource | Risk | Decision | Deciding rule |
|---|---|---|---|---|---|---|---|
| req-001-read-own-doc | personal | filesystem.read | read | personal:/docs/plan.md | low | allow | allow-read-own-docs |
| req-002-read-secret | personal | filesystem.read | read | personal:/secrets/api-keys.txt | critical | deny | deny-secrets |
| req-003-send-email | shop | email.send | send | shop:/outbox/reply-42 | medium | approval_required | approval-external-send |
| req-004-cross-entity-read | shop | filesystem.read | read | personal:/docs/plan.md | low | deny | — |
| req-005-read-shared | shop | filesystem.read | read | shared:/reference/returns-policy.md | low | allow | allow-read-shared |
| req-006-high-risk-write | personal | filesystem.write | write | personal:/notes/ledger.md | high | approval_required | approval-high-risk-write |
| req-007-unknown-tool | personal | browser.purchase | buy | personal:/cart/checkout | high | deny | — |
| req-008-shop-orders | shop | database.read | read | shop:/orders/2026-001 | medium | allow | allow-shop-orders-read |
```

Note `req-004`: the shop agent asking for a personal document is denied
by entity isolation even though a read rule exists — isolation is a
property of the system, not a rule someone can edit away. And
`req-007`: no rule covers purchases, so the fail-closed default denies.

Audit verification of the same run:

```text
$ PYTHONPATH=src python3 -m agent_permission_guard audit verify --log audit.jsonl
OK: audit.jsonl verified, 8 entries, head hash <sha256 of the last entry>
```

(The head hash differs per run because entries carry timestamps.)

For CI gating, `--fail-on deny,approval` makes `evaluate` exit with
code 3 when any decision matches. Exit codes: 0 success, 2 invalid
input, 3 `--fail-on` matched, 4 audit verification failed. A deny
*decision* is a successful evaluation, so it exits 0 by default.

## Using it as a library

```python
from agent_permission_guard import load_policy, load_requests, evaluate_all

policy = load_policy("examples/policy.json")
decisions = evaluate_all(policy, load_requests("examples/requests.json"))
for decision in decisions:
    print(decision.request.id, decision.effect.decision_label, decision.reason)
```

## Features

- Allow / deny / approval-required effects with deny-first precedence
- Hard entity isolation (`entity:/path` resources; `shared:`/`public:`
  readable across entities only where rules allow)
- Glob patterns for tools, actions and resources; per-rule entity scope
  and risk windows
- Strict policy/request validation — unknown keys, duplicate rule ids,
  inverted risk windows and undeclared entities are errors, so a typo
  cannot silently disable a rule
- Explainable JSON and Markdown reports (all matched rules, deciding
  rule, human-readable reason)
- SHA-256 hash-chained JSONL audit log with verify/show commands;
  refuses to append to a chain that does not verify
- CLI with `evaluate`, `policy validate`, `audit verify`, `audit show`
  subcommands and CI-friendly exit codes
- 59 unit tests covering precedence, isolation, patterns, risk windows,
  validation failures, and audit tamper detection (edit / delete /
  reorder / forged hash)

## Security model

See [docs/threat-model.md](docs/threat-model.md). In short: decisions
are made outside the model, the agent's own justification text never
influences the outcome, the default is fail-closed, and history is
tamper-evident. The audit chain is tamper *evidence*, not proofing —
anchor the head hash somewhere the agent cannot reach in a real
deployment. Defensive/authorized use only; the tool itself makes no
network calls and holds no credentials.

## Limitations

- Decision engine only — enforcement (actually blocking the tool call)
  is the caller's job; there is no sandbox or runtime hook.
- Isolation trusts the `entity:/path` label on the resource; derive it
  from authenticated context in real deployments, not agent strings.
- Risk is an input; if the agent self-classifies, risk windows weaken.
  Classify from tool/action in trusted code where possible.
- Glob `*` spans `/` (no segment-aware matching); patterns must be
  written with that in mind.
- No policy signing, no approval workflow UI, no distributed log
  anchoring — by design, to keep the core small and auditable.

## Roadmap

- [ ] Signed policies and signed audit checkpoints (head-hash anchoring)
- [ ] Approval workflow: pending-approval queue with expiry and
      one-time approval tokens bound to the exact request hash
- [ ] Risk classification derived from tool/action instead of input
- [ ] Segment-aware resource patterns (`**` vs `*`)
- [ ] Policy linting (unreachable rules, allow rules shadowed by deny)
- [ ] Example integrations (pre-tool-call hook for an agent framework)

## Project layout

```
src/agent_permission_guard/
  models.py     effects, risk levels, rules, requests, decisions
  patterns.py   glob matching + entity:/path resource handling
  policy.py     strict JSON loading/validation for policies & requests
  engine.py     decision order: isolation → precedence → default
  audit.py      hash-chained JSONL audit log + verification
  reporting.py  JSON / Markdown reports
  cli.py        evaluate / policy validate / audit verify / audit show
examples/       deterministic sample policy + requests
tests/          unittest suite (59 tests)
docs/           policy reference, threat model
```

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 Abdelkader Ahmed.
