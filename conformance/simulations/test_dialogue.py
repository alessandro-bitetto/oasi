"""Offline tests for synthetic draft-01 dialogues and the target handoff."""
from copy import deepcopy
import json
import unittest

if __package__:
    from . import dialogue
else:
    import dialogue


TARGETS = ("blue", "red")
RESULTS = {
    "known": "blue", "first": "blue", "second": "red", "correction": "red",
    "follow-up": "red", "replay": "blue", "change": "red", "stale-answer": "red",
    "setup": "red",
}
STOPPED = {
    "decline": "declined", "cancel": "cancelled", "withdrawn": "cancelled",
    "expiry": "invalid", "unsupported": "invalid", "retry-closed": "invalid",
}


def build(mode):
    return dialogue.build(mode, TARGETS, "private-" + mode)


class Dialogue(unittest.TestCase):
    def test_every_delivery_and_only_prepared_handoffs(self):
        self.assertCountEqual(dialogue.MODES, [*RESULTS, *STOPPED])
        for mode in dialogue.MODES:
            accepted = []
            for n, (expected, frames) in enumerate(build(mode)):
                with self.subTest(mode=mode, checkpoint=n):
                    self.assertEqual(frames[:-1], accepted)
                    self.assertEqual(dialogue.evaluate(json.loads(json.dumps(frames))), expected)
                    if n:
                        self.assertEqual(frames[-1]["id"], "private-" + mode)
                    if expected != "invalid":
                        accepted = frames
                    if expected != "prepared":
                        with self.assertRaises(ValueError):
                            dialogue.selection(mode, frames, TARGETS)
            self.assertEqual(expected, STOPPED.get(mode, "prepared"))
            if mode in RESULTS:
                self.assertEqual(dialogue.selection(mode, frames, TARGETS), RESULTS[mode])

    def test_known_needs_no_input_and_setup_only_needs_a_target(self):
        _, known = build("known")[-1]
        self.assertEqual([f["kind"] for f in known], ["participant", "prepare", "prepared"])
        self.assertEqual(known[1]["features"], [])
        _, setup = build("setup")[-1]
        self.assertEqual(setup[0]["activity"], "authority-setup")
        questions = [f for f in setup if f["kind"] == "input_required"]
        self.assertEqual([q["field"] for q in questions], ["target"])
        self.assertEqual(questions[0]["choices"], list(TARGETS))
        with self.assertRaises(ValueError):
            dialogue.selection("second", setup, TARGETS)

    def test_unlisted_and_stale_answers_leave_the_same_question_pending(self):
        for mode in ("correction", "stale-answer"):
            waiting, rejected, corrected, _ = build(mode)[-4:]
            self.assertEqual([waiting[0], rejected[0], corrected[0]], ["waiting", "invalid", "open"])
            question = waiting[1][-1]
            wrong = rejected[1][-1]
            if mode == "correction":
                self.assertNotIn(wrong["value"], question["choices"])
            else:
                self.assertEqual(wrong, waiting[1][-2])
                self.assertIn(wrong["value"], question["choices"])
                self.assertEqual((wrong["step"], question["step"]), (1, 2))
            self.assertEqual(corrected[1], [*waiting[1], dict(wrong, step=question["step"], value="red")])

    def test_clarification_and_follow_up_are_distinct(self):
        _, changed = build("change")[-1]
        responses = [f for f in changed if f["kind"] == "input_response"]
        self.assertEqual([(r["step"], r["field"], r["value"]) for r in responses],
                         [(1, "target", "blue"), (2, "target", "red")])
        _, follow_up = build("follow-up")[-1]
        questions = [f for f in follow_up if f["kind"] == "input_required"]
        self.assertEqual([q["field"] for q in questions], ["window", "target"])
        self.assertEqual(questions[0]["reason"], "Which access window should the draft propose?")
        self.assertEqual(questions[0]["choices"], ["30 seconds", "60 seconds"])
        self.assertEqual(follow_up[3]["value"], "30 seconds")

    def test_replays_and_snapshots_have_no_shared_mutable_data(self):
        checkpoints = build("replay")
        original = deepcopy(checkpoints)
        _, frames = checkpoints[-1]
        self.assertEqual(frames[2], frames[3])
        self.assertEqual(frames[4], frames[5])
        frames[0]["features"].clear()
        frames[2]["choices"].clear()
        frames[4]["value"] = "changed"
        self.assertEqual(checkpoints[:-1], original[:-1])
        for index in (1, 3, 5):
            self.assertEqual(frames[index], original[-1][1][index])
        self.assertEqual(build("replay"), original)

    def test_early_and_late_stops(self):
        self.assertEqual(build("expiry")[0][1][0]["expires_at"], 100)
        self.assertEqual([state for state, _ in build("unsupported")], ["advertised", "invalid"])
        cancelled, late = build("retry-closed")[-2:]
        self.assertEqual(cancelled[0], "cancelled")
        self.assertEqual(late[1][-1]["kind"], "prepared")
        self.assertEqual(build("withdrawn")[-1][1][-1]["step"], 2)

    def test_handoff_uses_actual_answer_and_checks_local_alternatives(self):
        targets = ("desk-2", "desk-1")
        _, frames = dialogue.build("first", targets, "private-draft")[-1]
        frames[-2]["value"] = "desk-1"
        self.assertEqual(dialogue.selection("first", frames, targets), "desk-1")
        for mode, pair in [("first", TARGETS), ("known", targets), ("decline", targets)]:
            with self.assertRaises(ValueError):
                dialogue.selection(mode, frames, pair)
        frames[2]["field"] = frames[3]["field"] = "unrelated"
        self.assertEqual(dialogue.evaluate(frames), "prepared")
        with self.assertRaises(ValueError):
            dialogue.selection("first", frames, targets)

    def test_prepared_label_cannot_repair_invalid_transcript(self):
        _, frames = build("first")[-1]
        for index, patch in [(0, dict(expires_at=100)), (1, dict(features=[])),
                             (2, dict(step=True)), (3, dict(value="Red")),
                             (4, dict(id="other")), (4, dict(revision=1.0))]:
            with self.subTest(index=index, patch=patch):
                changed = deepcopy(frames)
                changed[index].update(patch)
                with self.assertRaises(ValueError):
                    dialogue.selection("first", changed, TARGETS)

    def test_wire_completion_cannot_skip_a_local_prerequisite(self):
        for mode, step in [("follow-up", 2), ("change", 4), ("stale-answer", 4)]:
            _, frames = build(mode)[-1]
            shortened = frames[:step] + frames[step + 2:]
            if mode == "follow-up":
                shortened[2]["step"] = shortened[3]["step"] = 1
            self.assertEqual(dialogue.evaluate(shortened), "prepared")
            with self.assertRaises(ValueError):
                dialogue.selection(mode, shortened, TARGETS)

    def test_invalid_scenario_parameters(self):
        for targets in [(), ("red",), ("red", "red"), ("a", "B"), ("x", " "), "ab", (1, 2)]:
            with self.assertRaises(ValueError):
                dialogue.build("first", targets, "private")
        with self.assertRaises(ValueError):
            build("unrecognized")
        with self.assertRaises(ValueError):
            dialogue.build("first", TARGETS, "  ")


if __name__ == "__main__":
    unittest.main()
