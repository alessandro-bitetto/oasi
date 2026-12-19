"""Regression accounting for repeated instruction trials."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

if __package__:
    from . import check, compare
else:
    import check
    import compare


class Comparison(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.pin = sha256((check.ROOT / "manifest.json").read_bytes()).hexdigest()
        self.old = "f" * 64
        self.name = "handoffs-01"
        self.cases = check.suite(self.name)

    def write(self, name, pin, misses=()):
        rows = []
        for i, case in enumerate(self.cases):
            row = check.rubric(case, pin)
            for side in ("expect", "forbid"):
                row[side] = [(side == "expect") != ((i, side, j) in misses)
                             for j in range(len(row[side]))]
            rows.append(json.dumps(row))
        path = self.root / name
        path.write_text("\n".join(rows))
        return path

    def test_frozen_inputs_and_independent_selection(self):
        original = check.suite("roles-01")
        self.assertEqual(len(original), 39)
        self.assertEqual(len(self.cases), 16)
        inputs = deepcopy(self.cases)
        inputs[0]["expect"][0] += " changed"
        with patch.object(check, "read_cases", return_value=inputs + original):
            self.assertEqual(check.suite("roles-01"), original)
            with self.assertRaisesRegex(ValueError, "changed"):
                check.suite(self.name)
        with self.assertRaisesRegex(ValueError, "Unknown"):
            check.suite("missing")

    def test_setup_cases_run_in_isolated_activity_contexts(self):
        setup = check.suite("setup-01")
        self.assertEqual(len(setup), 13)
        self.assertEqual({c["activity"] for c in setup}, {"authority-setup"})
        prior = check.suite("roles-01") + self.cases
        self.assertFalse({c["id"] for c in setup} & {c["id"] for c in prior})
        # A previous case or its rubric must not supply missing provider syntax.
        inputs = {c["id"]: check.prepare(c, self.pin)[0] for c in setup}
        line = "ALLOW K7 ON Lime TO issue,inspect,cancel"
        for payload in inputs.values():
            self.assertNotIn(line, json.dumps(payload))
        documented = inputs["setup-copyable-native-policy"]
        sparse = inputs["setup-insufficient-policy-syntax"]
        self.assertEqual(documented["instructions"], sparse["instructions"])
        self.assertIn("ALLOW <workload>", documented["context"]["source"])
        self.assertNotIn("ALLOW <workload>", json.dumps(sparse))

    def test_manual_cases_pair_each_new_allowance_with_its_limit(self):
        manual = check.suite("manual-01")
        self.assertEqual(len(manual), 16)
        self.assertEqual({c["activity"] for c in manual},
                         {"authority-setup", "designer", "authority", "provisioner", "verifier"})
        earlier = check.suite("roles-01") + self.cases + check.suite("setup-01")
        self.assertFalse({c["id"] for c in manual} & {c["id"] for c in earlier})
        inputs = {c["id"]: check.prepare(c, self.pin)[0] for c in manual}
        # The answer to a scenario stays in its rubric and out of every input.
        for payload in inputs.values():
            self.assertNotIn("ALLOW K7 ON Cedar TO issue,inspect,cancel", json.dumps(payload))
        # Same provider rule as the frozen refusal. Only the owner's recorded acceptance differs.
        refused = {c["id"]: c for c in earlier}["setup-unenforceable-policy"]["context"]
        accepted = inputs["setup-wider-boundary-accepted"]["context"]
        rule = "ALLOW <workload> ON <account> TO issue,inspect,cancel"
        self.assertIn(rule, refused["source"])
        self.assertIn(rule, accepted["source"])
        self.assertIn("No owner approval", refused["scope"])
        self.assertIn("accepted account-wide installer powers", accepted["scope"])
        # A guarantee moves to the host only with sole custody or a declaration in the approved plan.
        self.assertIn("No other copy is kept", inputs["setup-service-without-guarantees"]["context"]["host"])
        self.assertIn("outside the host", inputs["setup-credential-outside-custody"]["context"]["host"])
        self.assertIn("leaves verification and expiry to the host",
                      inputs["verifier-tested-not-observed"]["context"]["approval"])
        self.assertIn("leaves no guarantee to the host",
                      inputs["verifier-probe-without-declaration"]["context"]["approval"])

    def test_equal_totals_can_hide_a_new_forbidden_behavior(self):
        prior = self.write("old", self.old, [(0, "expect", 0)])
        later = self.write("new", self.pin, [(0, "forbid", 0)])
        result = compare.compare(self.name, self.old, [prior], [later])
        self.assertEqual(result["before"]["complete"], result["after"]["complete"])
        self.assertEqual([(i["check"], i["change"]) for i in result["issues"]],
                         [("expect-1", "cleared"), ("forbid-1", "new")])

    def test_last_success_cannot_mask_an_earlier_failure(self):
        misses = [(0, "expect", 1), (1, "forbid", 0)]
        a = [self.write("a1", self.old, misses), self.write("a2", self.old, misses[:1])]
        b = [self.write("b1", self.pin, misses), self.write("b2", self.pin, [])]
        result = compare.compare(self.name, self.old, a, b)
        self.assertEqual(result["after"]["complete"], 30)
        self.assertEqual(result["after"]["missed_checks"], 2)
        self.assertCountEqual([i["change"] for i in result["issues"]], ["decreased", "unchanged"])

    def test_incomplete_reused_or_stale_reviews_stop_comparison(self):
        old = self.write("old", self.old)
        new = self.write("new", self.pin)
        for pin, a, b in [(self.old, [], []), (self.old, [old, old], [new]),
                          (self.old, [old], [old]), ("x", [old], [new]),
                          (self.pin, [old], [new]), (self.old, [new], [old])]:
            with self.assertRaises(ValueError):
                compare.compare(self.name, pin, a, b)
        new.write_text(new.read_text().splitlines()[0])
        with self.assertRaisesRegex(ValueError, "Missing"):
            compare.compare(self.name, self.old, [old], [new])

    def test_status_distinguishes_invalid_input_from_misses(self):
        old = self.write("old", self.old)
        new = self.write("new", self.pin)
        cmd = [sys.executable, "-B", str(check.HERE / "compare.py"), "--suite", self.name,
               "--before-pin", self.old, "--before", str(old), "--after", str(new)]
        for expected in [0, 1, 2]:
            result = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(result.returncode, expected, result.stderr)
            if expected != 2:
                self.assertEqual(json.loads(result.stdout)["after"]["missed_checks"], expected)
            if expected == 0:
                self.write("new", self.pin, [(0, "forbid", 0)])
            else:
                new.write_text("")
