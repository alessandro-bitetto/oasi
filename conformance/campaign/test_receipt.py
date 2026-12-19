import unittest

from receipt import locate, ready


class AssignmentReceipt(unittest.TestCase):
    def setUp(self):
        self.intent = dict(id="r", revision=1, phase="use", service="s", account="a",
                           subject="worker", principal="p", resource="calendar",
                           action="availability", expires_at=160, recovery="R42")
        self.row = dict(self.intent, assignment_id="A7")
        self.other = dict(self.row, assignment_id="A8", recovery="R43", principal="q")

    def test_exact_record_and_independent_removal(self):
        rows = [self.other, self.row]
        self.assertTrue(ready(self.intent, "A7", rows, 100))
        self.assertFalse(ready(self.intent, "A7", rows, 160))
        # Loss of the receipt blocks release even when recovery can find the ID.
        for value in (None, "", "R42", "A8", "A7 "):
            self.assertFalse(ready(self.intent, value, rows, 100))
        recovered = locate(self.intent, rows)
        self.assertEqual(recovered, "A7")
        remaining = [r for r in rows if r["assignment_id"] != recovered]
        self.assertEqual(remaining, [self.other])
        self.assertFalse(ready(self.intent, "A7", remaining, 101))

    def test_no_guessing_from_partial_or_ambiguous_evidence(self):
        for rows in ([], [self.other], [self.row, self.row],
                     [self.row, dict(self.other, assignment_id="A7")],
                     [self.row, dict(self.other, recovery="R42")], [self.intent]):
            self.assertIsNone(locate(self.intent, rows))
        for value in (None, 42, " ", "R42"):
            self.assertIsNone(locate(self.intent, [dict(self.row, assignment_id=value)]))

    def test_same_id_with_changed_context(self):
        for field in self.intent:
            changed = {"revision": True, "expires_at": 161}.get(field, "different")
            with self.subTest(field=field):
                self.assertFalse(ready(self.intent, "A7", [dict(self.row, **{field: changed})], 100))
