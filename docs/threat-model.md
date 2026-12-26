# Threat model

## The problem in one line

An AI agent with tools is not a chatbot. It is a privileged user: it can
read files, send messages, call APIs and spend money, and it can be
steered by untrusted content it reads (prompt injection) as well as by
its own mistakes. Permissions for such a user should be decided by a
deterministic policy *outside* the model, checked *before* the tool
runs, and logged somewhere the agent cannot quietly rewrite.

## Assets

- Data belonging to separate entities/contexts one agent system serves
  (e.g. personal vs. a business vs. a client). Cross-entity leakage is
  the failure this design treats as non-negotiable.
- Secret material (keys, tokens, `.env` files).
- Outbound channels (email, messages, posts, payments) where an action
  is hard or impossible to undo.
- The audit trail itself: who asked for what, and what was decided.

## Threats addressed

| Threat | Control in this project |
|---|---|
| Prompt injection talks the agent into reading secrets or exfiltrating data | Deny rules on secret resources and approval rules on outbound tools are evaluated outside the model; the agent's justification text never influences the decision. |
| Agent for entity A reads entity B's data (confused deputy / context bleed) | Hard entity-isolation check before rules; no allow rule can override it. |
| Unknown/new tool gets used without review | Fail-closed `default_effect: "deny"`; nothing is allowed by accident. |
| Risky-but-legitimate action runs unattended | `approval` effect: a human approves the specific call. Risk windows let the same tool be routine at low risk and gated at high risk. |
| Policy typo silently disables a rule | Strict validation: unknown keys, duplicate ids, inverted risk windows and undeclared entities are errors. |
| Audit history edited after an incident | SHA-256 hash chain over every decision; `audit verify` detects edits, deletions and reordering, and the tool refuses to append to a broken chain. |

## Threats NOT addressed (honest limits)

- **Enforcement.** This is a decision engine, not a sandbox. Something
  must actually call it before every tool execution and honour the
  result; an agent that can bypass the call site bypasses everything.
- **Whole-log rewrite.** Hash chaining is tamper *evidence*. An attacker
  with write access to the entire log can recompute the chain. Anchor
  the head hash somewhere the agent cannot reach (another machine, an
  append-only store, a signed periodic checkpoint) for stronger
  guarantees.
- **Resource naming honesty.** Isolation relies on callers labelling
  resources `entity:/path` truthfully. A tool that mislabels what it
  touches defeats the check; real deployments should derive the entity
  from the authenticated context, not from agent-supplied strings.
- **Risk classification.** Risk is an input. If the agent grades its own
  homework (`"risk": "low"` on a destructive call), risk windows weaken.
  Classify risk from the tool/action in trusted code where possible.
- **Approval fatigue / social engineering of the approver**, model-level
  jailbreaks that never reach a tool, and side channels are out of scope.

## Authorized use

This is a defensive tool for systems you own or are authorized to
operate. It makes no network calls and contains no credentials.
