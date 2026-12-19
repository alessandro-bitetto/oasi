"""Negative controls for the shared orchestration and the observations."""
from collections import Counter
import contextlib
from copy import deepcopy
import io
import json
import unittest
from unittest.mock import patch

if __package__:
    from . import simulate as suite
else:
    import simulate as suite


class SimulationsTest(unittest.TestCase):
    def test_html_report_contains_only_escaped_data(self):
        data = {"failures": [{"error": "</script><p>unexpected markup</p>"}]}
        document = suite.html_report(data)
        self.assertNotIn("<p>unexpected markup</p>", document)
        encoded = document.split('id="data">', 1)[1].split("</script>", 1)[0]
        self.assertEqual(json.loads(encoded), data)

    def test_inventory(self):
        cases = list(suite.catalog())
        self.assertEqual(len(cases), 512)
        self.assertEqual(len(set(cases)), len(cases))
        counts = Counter(suite.JOURNEYS[path].outcome for _, path in cases)
        self.assertEqual(counts["used"], 320)
        self.assertEqual(sum(counts.values()) - counts["used"], 192)
        for journey in suite.JOURNEYS.values():
            self.assertIn(journey.dialogue, suite.dialogue.MODES)

    def test_independent_lifetime_and_setup_checks(self):
        # Both decision hosts can accept the same bad inputs from the adapter.
        # The independent checks still have to reject the adapter.
        configure = suite.journeys.configure

        def faulty(t, slug, task, path, selected, ttl):
            binding = configure(t, slug, task, path, selected, 60)
            if path == "setup":
                t.mandate["permissions"].append(
                    suite.journeys.permission(slug, task, task.targets[0]))
            return binding

        with patch.object(suite.journeys, "configure", faulty):
            for path, error in (("operator", "lifetime"), ("setup", "selected target")):
                with self.subTest(path=path), self.assertRaisesRegex(AssertionError, error):
                    suite.exercise(suite.Host(), "budget", path, "outreach", 30 if path == "operator" else 60)

    def test_stale_native_step_must_not_reach_review(self):
        backend = suite.Host()
        observation = suite.exercise(backend, "budget", "stale-plan", "outreach", 60)
        self.assertEqual(observation["outcome"], "stale-plan")
        self.assertEqual(backend.mandates, {})
        self.assertEqual(backend.latest, {})
        with patch.object(suite.journeys, "matches", return_value=True):
            with self.assertRaises(AssertionError):
                suite.exercise(suite.Host(), "budget", "stale-plan", "outreach", 60)

    def test_missing_and_duplicate_provider_effects(self):
        task = suite.TASKS["printer"]
        for path, effect, duplicate in (("install-retry", "assign", True),
                                        ("inspect", "inspect", False),
                                        ("inspect", "release", False),
                                        ("inspect", "check-removal", False),
                                        ("generated", "lookup", False),
                                        ("grant-retry", "operate", True)):
            with self.subTest(path=path, effect=effect):
                target = task.targets[suite.JOURNEYS[path].target]
                ttl = 30 if path == "inspect" else 60
                events = suite.exercise(suite.Host(), "printer", path, target, ttl)["events"]
                index = next(i for i, e in enumerate(events) if e.get("effect") == effect)
                if duplicate:
                    events.insert(index, deepcopy(events[index]))
                else:
                    events.pop(index)
                with self.assertRaisesRegex(AssertionError, "lifecycle"):
                    suite.observations.check_events("printer", path, task, target, ttl, events)

    def test_read_attempts_matter_even_when_state_is_unchanged(self):
        task = suite.TASKS["calendar"]
        sandbox = task.open()
        initial = sandbox.snapshot()
        target = task.targets[0]
        result = sandbox.perform(target)
        with self.assertRaisesRegex(AssertionError, "blocked path"):
            suite.check_effect(task, initial, sandbox, None, None)
        sandbox.perform(target)
        with self.assertRaisesRegex(AssertionError, "repeated operation"):
            suite.check_effect(task, initial, sandbox, target, result)

    def test_expiry_and_drift_have_different_observations(self):
        for path, resolved in (("expired", False), ("drift", True)):
            task = suite.TASKS["calendar"]
            target = task.targets[suite.JOURNEYS[path].target]
            trace = suite.exercise(suite.Host(), "calendar", path, target, 60)
            checks = [e["result"] for e in trace["events"] if e.get("command", {}).get("op") == "use"]
            self.assertEqual(checks, [resolved])
            self.assertEqual(trace["calls"], [])

    def test_wrong_preparation_driver_reported_with_case_id(self):
        log = io.StringIO()
        with contextlib.redirect_stderr(io.StringIO()):
            report = suite.run_cases([("calendar", "known")], lambda _: "invalid", None, log)
        self.assertEqual(report["totals"]["failed"], 1)
        self.assertEqual(report["totals"]["passed"], 0)
        self.assertEqual(json.loads(log.getvalue())["id"], "calendar/known")

    def test_wrong_access_driver_fails_even_for_expected_refusal(self):
        def faulty(command):
            return True

        with contextlib.redirect_stderr(io.StringIO()):
            report = suite.run_cases([("calendar", "denied")], suite.dialogue.evaluate, faulty, None)
        self.assertEqual(report["totals"]["failed"], 1)
        self.assertEqual(report["failures"][0]["id"], "calendar/denied")
