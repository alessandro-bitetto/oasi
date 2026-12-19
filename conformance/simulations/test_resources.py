"""Contract checks for the offline services, independent of host authorization."""
from copy import deepcopy
import json
import unittest

if __package__:
    from .resources import TASKS
else:
    from resources import TASKS


def trials():
    for name, task in TASKS.items():
        left, right = task.targets
        for target, other in ((left, right), (right, left)):
            yield name, task, target, other


class ResourcesTest(unittest.TestCase):
    def test_catalogue(self):
        self.assertEqual(len(TASKS), 16)
        self.assertEqual(sum(task.writes for task in TASKS.values()), 8)
        self.assertEqual(len({task.action for task in TASKS.values()}), 16)
        for name, task in TASKS.items():
            with self.subTest(name=name):
                self.assertIs(type(task.writes), bool)
                self.assertIsInstance(task.targets, tuple)
                self.assertEqual(len(task.targets), 2)
                self.assertEqual(len(set(task.targets)), 2)
                for slug in (name, task.action, *task.targets):
                    self.assertRegex(slug, r"^[a-z]+(?:-[a-z]+)*$")
                self.assertEqual(task.goal.count("{target}"), 1)
                self.assertNotRegex(task.goal.format(target="demo"), r"[{}]")

    def test_exact_effect_on_either_target(self):
        for name, task, target, other in trials():
            with self.subTest(name=name, target=target):
                sandbox = task.open()
                before = sandbox.snapshot()
                result = sandbox.perform(target)
                after = sandbox.snapshot()
                self.assertEqual(sandbox.calls, [target])
                self.assertEqual(set(before), {target, other})
                self.assertEqual(after[other], before[other])
                self.assertEqual(after[target] != before[target], task.writes)
                # Check serialized observations, independently of object identity.
                observations = json.dumps([before, after, target, result], allow_nan=False)
                task.check(*json.loads(observations))

    def test_wrong_result_and_extra_disclosure(self):
        for name, task, target, other in trials():
            with self.subTest(name=name, target=target):
                sandbox = task.open()
                before = sandbox.snapshot()
                result = sandbox.perform(target)
                after = sandbox.snapshot()
                wrong = task.open().perform(other)
                self.assertNotEqual(wrong, result)
                for bad in (wrong, {}, dict(result, details=before[target])):
                    with self.assertRaises(AssertionError):
                        task.check(before, after, target, bad)

    def test_type_confusion(self):
        task = TASKS["calendar"]
        before = task.open().snapshot()
        with self.assertRaises(AssertionError):
            task.check(before, before, "orchid", {"free": 1})

    def test_wrong_or_missing_effect_and_forged_initial_state(self):
        for name, task, target, other in trials():
            with self.subTest(name=name, target=target):
                sandbox = task.open()
                before = sandbox.snapshot()
                result = sandbox.perform(target)
                after = sandbox.snapshot()
                for changed in (target, other):
                    bad = deepcopy(after)
                    bad[changed]["unexpected"] = True
                    with self.assertRaises(AssertionError):
                        task.check(before, bad, target, result)
                if task.writes:
                    with self.assertRaises(AssertionError):
                        task.check(before, before, target, result)
                with self.assertRaises(AssertionError):
                    task.check({}, after, target, result)
                with self.assertRaises(AssertionError):
                    task.check(before, after, "unknown", result)

    def test_missing_and_unknown_targets_record_attempt_without_effect(self):
        for name, task in TASKS.items():
            with self.subTest(name=name):
                sandbox = task.open()
                before = sandbox.snapshot()
                invalid = ["", "unknown", task.targets[0].upper(), "*"]
                with self.assertRaises(ValueError):
                    sandbox.perform()
                for bad in invalid:
                    with self.assertRaises(ValueError):
                        sandbox.perform(bad)
                self.assertEqual(sandbox.calls, [None, *invalid])
                self.assertEqual(sandbox.snapshot(), before)

    def test_snapshots_and_runs_are_independent(self):
        for name, task, target, other in trials():
            with self.subTest(name=name, target=target):
                first, second = task.open(), task.open()
                initial = first.snapshot()
                saved = deepcopy(initial)
                changed = first.snapshot()
                changed[target].clear()
                changed.pop(other)
                self.assertEqual(first.snapshot(), saved)
                result = first.perform(target)
                self.assertEqual(initial, saved)
                self.assertEqual(second.calls, [])
                self.assertEqual(second.snapshot(), saved)
                self.assertEqual(task.open().snapshot(), saved)
                self.assertEqual(second.perform(target), result)
                self.assertEqual(first.snapshot(), second.snapshot())
                self.assertEqual(first.calls, [target])


if __name__ == "__main__":
    unittest.main()
