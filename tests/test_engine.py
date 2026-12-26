import unittest

from agent_permission_guard import Effect, evaluate, parse_policy, parse_requests


def make_policy(rules, **overrides):
    doc = {
        "name": "test-policy",
        "version": 1,
        "default_effect": "deny",
        "entities": ["personal", "shop"],
        "rules": rules,
    }
    doc.update(overrides)
    return parse_policy(doc)


def make_request(**overrides):
    doc = {
        "id": "r1",
        "entity": "personal",
        "agent": "agent-a",
        "tool": "filesystem.read",
        "action": "read",
        "resource": "personal:/docs/plan.md",
        "risk": "low",
    }
    doc.update(overrides)
    return parse_requests([doc])[0]


ALLOW_DOCS = {
    "id": "allow-docs", "effect": "allow", "tools": ["filesystem.read"],
    "actions": ["read"], "resources": ["/docs/*"], "reason": "routine read",
}


class TestPrecedence(unittest.TestCase):
    def test_allow_when_only_allow_matches(self):
        decision = evaluate(make_policy([ALLOW_DOCS]), make_request())
        self.assertIs(decision.effect, Effect.ALLOW)
        self.assertEqual(decision.deciding_rule, "allow-docs")

    def test_deny_beats_allow_regardless_of_order(self):
        deny = {"id": "deny-plan", "effect": "deny", "resources": ["*:/docs/plan.md"]}
        for rules in ([ALLOW_DOCS, deny], [deny, ALLOW_DOCS]):
            decision = evaluate(make_policy(rules), make_request())
            self.assertIs(decision.effect, Effect.DENY)
            self.assertEqual(decision.deciding_rule, "deny-plan")
            self.assertEqual(len(decision.matched_rules), 2)

    def test_approval_beats_allow_but_not_deny(self):
        approval = {"id": "approve-reads", "effect": "approval",
                    "tools": ["filesystem.read"]}
        decision = evaluate(make_policy([ALLOW_DOCS, approval]), make_request())
        self.assertIs(decision.effect, Effect.APPROVAL)
        self.assertEqual(decision.to_dict()["decision"], "approval_required")

        deny = {"id": "deny-all", "effect": "deny"}
        decision = evaluate(make_policy([approval, deny]), make_request())
        self.assertIs(decision.effect, Effect.DENY)

    def test_first_rule_of_winning_effect_decides(self):
        rules = [
            {"id": "deny-first", "effect": "deny", "reason": "first"},
            {"id": "deny-second", "effect": "deny", "reason": "second"},
        ]
        decision = evaluate(make_policy(rules), make_request())
        self.assertEqual(decision.deciding_rule, "deny-first")
        self.assertEqual(decision.reason, "first")

    def test_default_effect_applies_when_nothing_matches(self):
        decision = evaluate(make_policy([]), make_request())
        self.assertIs(decision.effect, Effect.DENY)
        self.assertIsNone(decision.deciding_rule)
        self.assertIn("default_effect", decision.reason)

    def test_default_effect_can_be_approval(self):
        policy = make_policy([], default_effect="approval")
        self.assertIs(evaluate(policy, make_request()).effect, Effect.APPROVAL)


class TestEntityIsolation(unittest.TestCase):
    def test_cross_entity_is_hard_deny_even_with_allow_rule(self):
        allow_everything = {"id": "allow-all", "effect": "allow"}
        decision = evaluate(
            make_policy([allow_everything]),
            make_request(entity="shop", resource="personal:/docs/plan.md"),
        )
        self.assertIs(decision.effect, Effect.DENY)
        self.assertIn("entity isolation", decision.reason)
        self.assertEqual(decision.matched_rules, ())

    def test_shared_and_public_resources_are_not_isolation_violations(self):
        allow = {"id": "allow-shared", "effect": "allow",
                 "resources": ["shared:/*", "public:/*"]}
        for resource in ("shared:/reference/x.md", "public:/about.md"):
            decision = evaluate(
                make_policy([allow]), make_request(entity="shop", resource=resource)
            )
            self.assertIs(decision.effect, Effect.ALLOW, resource)

    def test_unknown_entity_denied(self):
        decision = evaluate(
            make_policy([{"id": "allow-all", "effect": "allow"}]),
            make_request(entity="unknown-entity", resource="unknown-entity:/docs/x.md"),
        )
        self.assertIs(decision.effect, Effect.DENY)
        self.assertIn("unknown entity", decision.reason)

    def test_rule_scoped_to_other_entity_does_not_match(self):
        rule = dict(ALLOW_DOCS, entities=["shop"])
        decision = evaluate(make_policy([rule]), make_request(entity="personal"))
        self.assertIs(decision.effect, Effect.DENY)  # falls through to default

    def test_unscoped_resource_has_no_isolation_claim(self):
        rule = {"id": "allow-tmp", "effect": "allow", "resources": ["/tmp/*"]}
        decision = evaluate(
            make_policy([rule]), make_request(resource="/tmp/scratch.txt")
        )
        self.assertIs(decision.effect, Effect.ALLOW)


class TestMatching(unittest.TestCase):
    def test_tool_and_action_globs(self):
        rule = {"id": "allow-fs", "effect": "allow", "tools": ["filesystem.*"],
                "actions": ["read", "list"]}
        policy = make_policy([rule])
        self.assertIs(evaluate(policy, make_request()).effect, Effect.ALLOW)
        self.assertIs(
            evaluate(policy, make_request(tool="shell.exec")).effect, Effect.DENY
        )
        self.assertIs(
            evaluate(policy, make_request(action="write")).effect, Effect.DENY
        )

    def test_resource_pattern_with_and_without_entity_prefix(self):
        prefixed = {"id": "a", "effect": "allow", "resources": ["personal:/docs/*"]}
        unprefixed = {"id": "b", "effect": "allow", "resources": ["/docs/*"]}
        wrong_entity = {"id": "c", "effect": "allow", "resources": ["shop:/docs/*"]}
        self.assertIs(evaluate(make_policy([prefixed]), make_request()).effect,
                      Effect.ALLOW)
        self.assertIs(evaluate(make_policy([unprefixed]), make_request()).effect,
                      Effect.ALLOW)
        self.assertIs(evaluate(make_policy([wrong_entity]), make_request()).effect,
                      Effect.DENY)

    def test_star_spans_path_separators(self):
        rule = {"id": "a", "effect": "allow", "resources": ["/docs/*.md"]}
        decision = evaluate(
            make_policy([rule]),
            make_request(resource="personal:/docs/nested/deep/plan.md"),
        )
        self.assertIs(decision.effect, Effect.ALLOW)

    def test_matching_is_case_sensitive(self):
        rule = {"id": "a", "effect": "allow", "tools": ["Filesystem.Read"]}
        self.assertIs(evaluate(make_policy([rule]), make_request()).effect,
                      Effect.DENY)

    def test_risk_window_max(self):
        rule = dict(ALLOW_DOCS, max_risk="medium")
        policy = make_policy([rule])
        self.assertIs(evaluate(policy, make_request(risk="medium")).effect,
                      Effect.ALLOW)
        self.assertIs(evaluate(policy, make_request(risk="high")).effect,
                      Effect.DENY)

    def test_risk_window_min(self):
        rule = {"id": "approve-high", "effect": "approval", "min_risk": "high"}
        policy = make_policy([ALLOW_DOCS, rule])
        self.assertIs(evaluate(policy, make_request(risk="low")).effect,
                      Effect.ALLOW)
        self.assertIs(evaluate(policy, make_request(risk="critical")).effect,
                      Effect.APPROVAL)


if __name__ == "__main__":
    unittest.main()
