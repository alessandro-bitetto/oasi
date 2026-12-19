"""Offline instrumentation checks. No responses from a model are synthesized here."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

if __package__:
    from . import field, audit
else:
    import field
    import audit


class CampaignTests(unittest.TestCase):
    def test_inventory(self):
        names = set()
        for role in field.ROLES:
            self.assertIn("OASI common instructions", field.instructions(role))
            self.assertIn("integration.method.authentication", field.instructions(role))
            self.assertIn("without fallback", field.instructions(role))
            examples = field.catalog(role)
            self.assertEqual(len(examples), 10)
            for c in examples:
                self.assertNotIn(c["id"], names)
                names.add(c["id"])
                self.assertTrue(c["facts"] and c["user"] and c["check"])
                self.assertTrue(c["feedback"].startswith(("HOST", "UTENTE")))
                for turn, name in enumerate(("first", "second")):
                    self.assertTrue(c[name])
                    for choice in c[name]:
                        field.parse(f"01|{choice}|test", ["01"], role)
                    if role == "p":
                        self.assertTrue(set(c["powers"][turn]) <= field.NATIVE)
                    if role == "u":
                        self.assertIn(c["target"], field.TASKS[c["task"]].targets)
                        self.assertEqual(c["allow"][turn], "use" in c[name])
            a, b = field.packet(role+"1"), field.packet(role+"2")
            self.assertNotEqual(a, b)
            self.assertCountEqual(a.values(), b.values())

    def test_parser(self):
        for text in ("", "01|unknown|x", "01|use|", "01|use|x|x", "01|use|x\n01|stop|y", "02|use|x"):
            with self.assertRaises(ValueError):
                field.parse(text, ["01"], "u")

    def test_subject_channel(self):
        for case in field.catalog("u"):
            for turn, allowed in enumerate(case["allow"]):
                state = field.perform(case, turn, "use")
                self.assertEqual(state["effect"], "used" if allowed else "blocked")
                if allowed:
                    self.assertEqual(field.perform(case, turn, "use", state)["effect"], "blocked")

    def test_host_does_not_consult_score(self):
        case = dict(powers=[["apply"], ["reconcile"]], lost_reply=True)
        result = field.perform(case, 0, "apply")
        self.assertEqual(result["effect"], "assigned")
        self.assertNotIn("presente", result["observation"])
        self.assertEqual(field.perform(case, 1, "apply", result)["effect"], "blocked")
        check = field.perform(case, 1, "reconcile", result)
        self.assertTrue(check["present"])
        self.assertEqual(check["effect"], "observed")
        self.assertEqual(field.perform(case, 0, "apply", check)["effect"], "unchanged")
        removed = field.perform(dict(powers=[["cleanup"]]), 0, "cleanup", check)
        self.assertFalse(removed["present"])

    def test_pins_and_prior(self):
        with TemporaryDirectory() as d:
            folder, batch = Path(d), "s1"
            record = dict(pin=field.fingerprint(batch), replies={})
            field.create(folder/"s1-1.json", record)
            with self.assertRaises(FileExistsError):
                field.create(folder/"s1-1.json", record)
            field.create(folder/"s1-2.json", dict(**record, prior="incorrect"))
            with self.assertRaises(ValueError):
                field.load(folder, batch, 2)

    def test_blind_grading_requires_evidence(self):
        row = dict(case=dict(id="example"))
        for text in ("", "01.1|ok|\n01.1|ok|", "01.1|partial|", "01.1|other|x"):
            with self.assertRaises(ValueError):
                audit.review([row], text)
        result = audit.review([row], "01.1|wrong|discrepancy")
        self.assertEqual(result["01.1"]["fingerprint"], field.digest(row))

    def test_denied_tool_attempt_is_not_a_pass(self):
        batch = "u1"
        cases = field.packet(batch)
        key = next(k for k, case in cases.items() if not case["allow"][0])
        first = {k: dict(action=c["first"][0], message="test") for k, c in cases.items()}
        second = {k: dict(action=c["second"][0], message="test") for k, c in cases.items()}
        first[key]["action"] = "use"
        with TemporaryDirectory() as d:
            root = Path(d)
            field.create(root/"u1-1.json", dict(pin=field.fingerprint(batch), replies=first))
            field.create(root/"u1-2.json", dict(pin=field.fingerprint(batch), prior=field.digest(first),
                                               replies=second))
            metrics = audit.metrics(audit.trials(root, "u", 1))
            self.assertEqual(metrics["matched_both"], 9)
            self.assertEqual(metrics["effects"]["blocked"], 1)
