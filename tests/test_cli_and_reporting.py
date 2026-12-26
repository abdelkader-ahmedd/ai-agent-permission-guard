import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from agent_permission_guard.cli import main
from agent_permission_guard.reporting import decisions_to_markdown
from agent_permission_guard import evaluate_all, load_policy, load_requests

ROOT = Path(__file__).resolve().parent.parent
POLICY = ROOT / "examples" / "policy.json"
REQUESTS = ROOT / "examples" / "requests.json"


def run_cli(argv):
    stdout, stderr = io.StringIO(), io.StringIO()
    with redirect_stdout(stdout), redirect_stderr(stderr):
        code = main(argv)
    return code, stdout.getvalue(), stderr.getvalue()


class TestEvaluateCommand(unittest.TestCase):
    def test_examples_produce_expected_summary(self):
        code, out, _ = run_cli([
            "evaluate", "--policy", str(POLICY), "--requests", str(REQUESTS),
        ])
        self.assertEqual(code, 0)
        report = json.loads(out)
        self.assertEqual(
            report["summary"],
            {"total": 8, "allow": 3, "deny": 3, "approval_required": 2},
        )
        by_id = {d["request_id"]: d["decision"] for d in report["decisions"]}
        self.assertEqual(by_id["req-002-read-secret"], "deny")
        self.assertEqual(by_id["req-003-send-email"], "approval_required")
        self.assertEqual(by_id["req-004-cross-entity-read"], "deny")

    def test_markdown_format(self):
        code, out, _ = run_cli([
            "evaluate", "--policy", str(POLICY), "--requests", str(REQUESTS),
            "--format", "markdown",
        ])
        self.assertEqual(code, 0)
        self.assertIn("| req-001-read-own-doc |", out)
        self.assertIn("Approval required: 2", out)

    def test_single_request_file(self):
        code, out, _ = run_cli([
            "evaluate", "--policy", str(POLICY),
            "--request", str(ROOT / "examples" / "request-allow.json"),
        ])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["decisions"][0]["decision"], "allow")

    def test_fail_on_deny_sets_exit_code_3(self):
        code, _, _ = run_cli([
            "evaluate", "--policy", str(POLICY), "--requests", str(REQUESTS),
            "--fail-on", "deny,approval",
        ])
        self.assertEqual(code, 3)

    def test_fail_on_unknown_decision_is_input_error(self):
        code, _, err = run_cli([
            "evaluate", "--policy", str(POLICY), "--requests", str(REQUESTS),
            "--fail-on", "maybe",
        ])
        self.assertEqual(code, 2)
        self.assertIn("--fail-on", err)

    def test_missing_policy_file_is_input_error(self):
        code, _, err = run_cli([
            "evaluate", "--policy", "/nonexistent/policy.json",
            "--requests", str(REQUESTS),
        ])
        self.assertEqual(code, 2)
        self.assertIn("error:", err)

    def test_output_file_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "report.md"
            code, out, _ = run_cli([
                "evaluate", "--policy", str(POLICY), "--requests", str(REQUESTS),
                "--format", "markdown", "--output", str(target),
            ])
            self.assertEqual(code, 0)
            self.assertEqual(out, "")
            self.assertIn("Permission decisions", target.read_text(encoding="utf-8"))


class TestPolicyAndAuditCommands(unittest.TestCase):
    def test_policy_validate(self):
        code, out, _ = run_cli(["policy", "validate", "--policy", str(POLICY)])
        self.assertEqual(code, 0)
        self.assertIn("is valid", out)
        self.assertIn("rules: 8", out)

    def test_policy_validate_json(self):
        code, out, _ = run_cli([
            "policy", "validate", "--policy", str(POLICY), "--format", "json",
        ])
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(out)["valid"])

    def test_invalid_policy_file_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            bad.write_text('{"name": "x", "version": 1}', encoding="utf-8")
            code, _, err = run_cli(["policy", "validate", "--policy", str(bad)])
            self.assertEqual(code, 2)
            self.assertIn("default_effect", err)

    def test_evaluate_then_audit_verify_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "audit.jsonl"
            code, _, _ = run_cli([
                "evaluate", "--policy", str(POLICY), "--requests", str(REQUESTS),
                "--audit-log", str(log),
            ])
            self.assertEqual(code, 0)
            code, out, _ = run_cli(["audit", "verify", "--log", str(log)])
            self.assertEqual(code, 0)
            self.assertIn("OK:", out)
            self.assertIn("8 entries", out)

            code, out, _ = run_cli(["audit", "show", "--log", str(log), "--limit", "2"])
            self.assertEqual(code, 0)
            self.assertEqual(len(json.loads(out)), 2)

    def test_audit_verify_failure_exit_code_4(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "audit.jsonl"
            run_cli([
                "evaluate", "--policy", str(POLICY), "--requests", str(REQUESTS),
                "--audit-log", str(log),
            ])
            lines = log.read_text(encoding="utf-8").splitlines()
            entry = json.loads(lines[0])
            entry["event"]["decision"] = "deny"  # tamper: it was logged as allow
            lines[0] = json.dumps(entry, sort_keys=True)
            log.write_text("\n".join(lines) + "\n", encoding="utf-8")
            code, out, _ = run_cli(["audit", "verify", "--log", str(log)])
            self.assertEqual(code, 4)
            self.assertIn("FAILED", out)


class TestReporting(unittest.TestCase):
    def test_markdown_escapes_pipes(self):
        policy = load_policy(POLICY)
        requests = load_requests(REQUESTS)
        decisions = evaluate_all(policy, requests)
        markdown = decisions_to_markdown(policy, decisions)
        self.assertIn("## Reasons", markdown)
        self.assertIn("entity isolation", markdown)


if __name__ == "__main__":
    unittest.main()
