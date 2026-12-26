import json
import tempfile
import unittest
from pathlib import Path

from agent_permission_guard import AuditError, append_entry, read_entries, verify_chain
from agent_permission_guard.audit import GENESIS_HASH


class AuditTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.log = Path(self.tmp.name) / "audit.jsonl"

    def tearDown(self):
        self.tmp.cleanup()

    def append_three(self):
        for i in range(1, 4):
            append_entry(
                self.log,
                {"type": "decision", "request_id": f"r{i}", "decision": "allow"},
                timestamp=f"2026-01-01T00:00:0{i}+00:00",
            )


class TestAppendAndVerify(AuditTestCase):
    def test_chain_links_and_verifies(self):
        self.append_three()
        entries = read_entries(self.log)
        self.assertEqual([e["seq"] for e in entries], [1, 2, 3])
        self.assertEqual(entries[0]["prev_hash"], GENESIS_HASH)
        self.assertEqual(entries[1]["prev_hash"], entries[0]["hash"])
        result = verify_chain(self.log)
        self.assertTrue(result.ok)
        self.assertEqual(result.entries_checked, 3)
        self.assertEqual(result.head_hash, entries[-1]["hash"])

    def test_empty_log_verifies(self):
        self.log.write_text("", encoding="utf-8")
        result = verify_chain(self.log)
        self.assertTrue(result.ok)
        self.assertEqual(result.entries_checked, 0)
        self.assertIsNone(result.head_hash)

    def test_append_creates_parent_directories(self):
        nested = Path(self.tmp.name) / "a" / "b" / "audit.jsonl"
        append_entry(nested, {"type": "decision"}, timestamp="2026-01-01T00:00:00+00:00")
        self.assertTrue(verify_chain(nested).ok)

    def test_missing_log_fails_verification(self):
        result = verify_chain(Path(self.tmp.name) / "nope.jsonl")
        self.assertFalse(result.ok)
        self.assertIn("cannot read", result.errors[0])


class TestTamperDetection(AuditTestCase):
    def rewrite(self, mutate):
        entries = [json.loads(line) for line in self.log.read_text().splitlines()]
        mutate(entries)
        self.log.write_text(
            "\n".join(json.dumps(e, sort_keys=True) for e in entries) + "\n",
            encoding="utf-8",
        )

    def test_modified_event_detected(self):
        self.append_three()
        self.rewrite(lambda es: es[1]["event"].update(decision="deny"))
        result = verify_chain(self.log)
        self.assertFalse(result.ok)
        self.assertTrue(any("hash mismatch" in e for e in result.errors))

    def test_deleted_entry_detected(self):
        self.append_three()
        self.rewrite(lambda es: es.pop(1))
        result = verify_chain(self.log)
        self.assertFalse(result.ok)
        self.assertTrue(any("seq" in e or "prev_hash" in e for e in result.errors))

    def test_reordered_entries_detected(self):
        self.append_three()
        self.rewrite(lambda es: es.reverse())
        self.assertFalse(verify_chain(self.log).ok)

    def test_forged_hash_detected(self):
        self.append_three()
        self.rewrite(lambda es: es[0].update(hash="f" * 64))
        self.assertFalse(verify_chain(self.log).ok)

    def test_malformed_line_detected(self):
        self.append_three()
        with self.log.open("a", encoding="utf-8") as handle:
            handle.write("this is not json\n")
        result = verify_chain(self.log)
        self.assertFalse(result.ok)
        self.assertIn("not valid JSON", result.errors[0])

    def test_refuses_to_append_to_broken_chain(self):
        self.append_three()
        self.rewrite(lambda es: es[0]["event"].update(decision="deny"))
        with self.assertRaisesRegex(AuditError, "refusing to append"):
            append_entry(self.log, {"type": "decision"})


if __name__ == "__main__":
    unittest.main()
