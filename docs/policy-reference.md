# Policy reference

A policy is a single JSON document. Unknown keys are rejected everywhere —
a typo like `"efefct": "deny"` fails validation instead of silently
disabling the rule you thought you wrote.

## Policy fields

| Field | Required | Meaning |
|---|---|---|
| `name` | yes | Policy name, echoed in every report and audit entry. |
| `version` | yes | Schema version. Currently only `1`. |
| `description` | no | Free-text note for humans. |
| `default_effect` | yes | `allow`, `deny` or `approval` when no rule matches. Use `deny` (fail-closed). |
| `entities` | no | Declared entity names. If present, requests for undeclared entities are denied and rules may only reference declared entities. |
| `rules` | yes | List of rules (may be empty, leaving only the default). |

## Rule fields

| Field | Default | Meaning |
|---|---|---|
| `id` | required | Unique rule id, reported as the deciding/matched rule. |
| `effect` | required | `allow`, `deny` or `approval`. |
| `tools` | `["*"]` | Glob patterns for the tool name, e.g. `filesystem.*`. A single string is accepted instead of a list. |
| `actions` | `["*"]` | Glob patterns for the action, e.g. `read`, `send`. |
| `resources` | `["*"]` | Glob patterns for the resource (see below). |
| `entities` | `[]` (any) | Restrict the rule to these entities. |
| `min_risk` / `max_risk` | unbounded | Risk window: `low` < `medium` < `high` < `critical`. |
| `reason` | `""` | Human explanation, copied into the decision and audit log. Write it for the person who will read the denial at 2 a.m. |

A rule matches only when **every** dimension matches.

## Resources and entity isolation

Resources use an `entity:/path` convention: `personal:/docs/plan.md`,
`shop:/orders/2026-001`. Two prefixes are special: `shared:` and
`public:` may be referenced by any entity (rules still decide access).

Before any rule runs, the engine checks isolation: a request acting for
entity A that names entity B's resource is **denied outright**. No allow
rule can override this. A resource with no prefix (e.g. `/tmp/scratch`)
makes no entity claim, so isolation does not apply — but a rule still has
to allow it.

Resource patterns:

- With a prefix (`personal:/docs/*`) they match the full resource string.
- Without a prefix (`/docs/*`) they match the path part of any entity's
  resource, so one rule can cover "each entity's own docs".
- `*` matches any characters **including `/`**; `?` matches one character;
  `**` is accepted and behaves like `*`. Matching is case-sensitive.
  There is no segment-aware distinction — `/docs/*.md` also matches
  `/docs/nested/deep/plan.md`. Write patterns with that in mind.

## Decision order

1. Entity isolation violation → `deny` (hard, before rules).
2. Undeclared entity (when the policy declares entities) → `deny`.
3. Otherwise all matching rules are collected and the most restrictive
   effect wins: **deny > approval > allow**. Within the winning effect,
   the first matching rule in policy order is the deciding rule.
4. No match → `default_effect`.

Every decision reports all matched rules, not just the winner, so a
policy author can see *why* — including an allow that was overridden.

## Request fields

| Field | Required | Meaning |
|---|---|---|
| `id` | no | Request id (auto-assigned `request-N` if absent; duplicates rejected). |
| `entity` | yes | Entity the agent is acting for. |
| `agent` | yes | Agent identity, recorded in reports/audit. |
| `tool` | yes | Tool name, e.g. `email.send`. |
| `action` | yes | Action, e.g. `send`. |
| `resource` | yes | `entity:/path` resource being touched. |
| `risk` | no | `low` (default), `medium`, `high`, `critical`. |
| `justification` | no | The agent's stated reason. Recorded, never trusted as a basis for allowing. |

A requests file may be a JSON list, an object with a `requests` list, or
a single request object.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Evaluation/verification succeeded. (A *deny decision* is a success.) |
| 2 | Invalid input: bad policy/request file, unknown `--fail-on` value, unreadable file. |
| 3 | A decision matched `--fail-on` (CI gate mode). |
| 4 | Audit verification failed. |
