import unittest

from agent_permission_guard import PolicyError, RequestError, parse_policy, parse_requests


def valid_policy(**overrides):
    doc = {
        "name": "p", "version": 1, "default_effect": "deny",
        "entities": ["personal"],
        "rules": [{"id": "r", "effect": "allow"}],
    }
    doc.update(overrides)
    return doc


class TestPolicyValidation(unittest.TestCase):
    def test_minimal_valid_policy(self):
        policy = parse_policy(valid_policy())
        self.assertEqual(policy.rules[0].tools, ("*",))

    def test_unknown_top_level_key_rejected(self):
        with self.assertRaisesRegex(PolicyError, "unknown key"):
            parse_policy(valid_policy(efefct="deny"))

    def test_unknown_rule_key_rejected(self):
        doc = valid_policy(rules=[{"id": "r", "effect": "deny", "efefct": "allow"}])
        with self.assertRaisesRegex(PolicyError, "unknown key"):
            parse_policy(doc)

    def test_bad_effect_rejected(self):
        with self.assertRaisesRegex(PolicyError, "effect must be one of"):
            parse_policy(valid_policy(default_effect="maybe"))
        with self.assertRaisesRegex(PolicyError, "effect must be one of"):
            parse_policy(valid_policy(rules=[{"id": "r", "effect": "permit"}]))

    def test_missing_default_effect_rejected(self):
        doc = valid_policy()
        del doc["default_effect"]
        with self.assertRaisesRegex(PolicyError, "default_effect.*required"):
            parse_policy(doc)

    def test_unsupported_version_rejected(self):
        with self.assertRaisesRegex(PolicyError, "version"):
            parse_policy(valid_policy(version=99))

    def test_duplicate_rule_ids_rejected(self):
        doc = valid_policy(rules=[
            {"id": "same", "effect": "allow"},
            {"id": "same", "effect": "deny"},
        ])
        with self.assertRaisesRegex(PolicyError, "duplicate rule id"):
            parse_policy(doc)

    def test_inverted_risk_window_rejected(self):
        doc = valid_policy(rules=[{
            "id": "r", "effect": "allow", "min_risk": "high", "max_risk": "low",
        }])
        with self.assertRaisesRegex(PolicyError, "min_risk.*above max_risk"):
            parse_policy(doc)

    def test_bad_risk_rejected(self):
        doc = valid_policy(rules=[{"id": "r", "effect": "allow", "max_risk": "severe"}])
        with self.assertRaisesRegex(PolicyError, "risk must be one of"):
            parse_policy(doc)

    def test_empty_pattern_list_rejected(self):
        doc = valid_policy(rules=[{"id": "r", "effect": "allow", "tools": []}])
        with self.assertRaisesRegex(PolicyError, "must not be empty"):
            parse_policy(doc)

    def test_rule_entity_must_be_declared(self):
        doc = valid_policy(rules=[{
            "id": "r", "effect": "allow", "entities": ["undeclared"],
        }])
        with self.assertRaisesRegex(PolicyError, "not declared"):
            parse_policy(doc)

    def test_duplicate_entities_rejected(self):
        with self.assertRaisesRegex(PolicyError, "duplicate entity"):
            parse_policy(valid_policy(entities=["personal", "personal"]))

    def test_single_string_pattern_is_accepted(self):
        policy = parse_policy(valid_policy(rules=[{
            "id": "r", "effect": "allow", "tools": "filesystem.read",
        }]))
        self.assertEqual(policy.rules[0].tools, ("filesystem.read",))


class TestRequestValidation(unittest.TestCase):
    def valid_request(self, **overrides):
        doc = {
            "id": "r1", "entity": "personal", "agent": "a",
            "tool": "filesystem.read", "action": "read",
            "resource": "personal:/docs/x.md", "risk": "low",
        }
        doc.update(overrides)
        return doc

    def test_missing_field_rejected(self):
        doc = self.valid_request()
        del doc["tool"]
        with self.assertRaisesRegex(RequestError, "'tool' is required"):
            parse_requests([doc])

    def test_unknown_key_rejected(self):
        with self.assertRaisesRegex(RequestError, "unknown key"):
            parse_requests([self.valid_request(sudo=True)])

    def test_bad_risk_rejected(self):
        with self.assertRaisesRegex(RequestError, "risk must be one of"):
            parse_requests([self.valid_request(risk="extreme")])

    def test_duplicate_request_ids_rejected(self):
        with self.assertRaisesRegex(RequestError, "duplicate request id"):
            parse_requests([self.valid_request(), self.valid_request()])

    def test_single_object_and_wrapped_forms(self):
        self.assertEqual(len(parse_requests(self.valid_request())), 1)
        self.assertEqual(len(parse_requests({"requests": [self.valid_request()]})), 1)

    def test_risk_defaults_to_low(self):
        doc = self.valid_request()
        del doc["risk"]
        self.assertEqual(parse_requests([doc])[0].risk.value, "low")


if __name__ == "__main__":
    unittest.main()
