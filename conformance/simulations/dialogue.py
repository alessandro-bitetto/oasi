"""Synthetic draft-01 preparation checkpoints. A choice has no access effect."""
from copy import deepcopy
from functools import lru_cache
from pathlib import Path
import re
import runpy


READY = ("known", "first", "second", "correction", "follow-up", "replay",
         "change", "stale-answer", "setup")
MODES = READY + ("decline", "cancel", "expiry", "unsupported", "withdrawn", "retry-closed")
NOW = 100
INPUT = "urn:oasi:input:v1"
WINDOWS = ("30 seconds", "60 seconds")


def _check(mode, targets):
    if mode not in MODES:
        raise ValueError(f"Unknown dialogue mode {mode!r}")
    if (not isinstance(targets, (tuple, list)) or len(targets) != 2 or targets[0] == targets[1]
            or any(not isinstance(t, str) or not re.fullmatch("[a-z0-9]+(-[a-z0-9]+)*", t)
                   for t in targets)):
        raise ValueError("Expected two distinct lowercase target slugs")


def _endpoint(mode):
    activity = "authority-setup" if mode == "setup" else "designer"
    return dict(version="draft-01", participant=f"urn:example:participant:{activity}",
                activity=activity, profile="urn:oasi:provisioning-plan:v1")


def build(mode, targets, draft_id):
    """Return (expected state, full transcript) after each attempted delivery."""
    _check(mode, targets)
    if not isinstance(draft_id, str) or not draft_id.strip():
        raise ValueError("Expected a nonblank draft ID")
    binding = dict(id=draft_id, revision=1)
    accepted = []
    checkpoints = []

    def deliver(state, frame):
        # Isolate checkpoints and repeated frames, including their nested lists.
        checkpoints.append((state, [deepcopy(f) for f in (*accepted, frame)]))
        if state != "invalid":
            accepted.append(frame)

    endpoint = _endpoint(mode)
    features = [] if mode == "known" else [INPUT]
    if mode == "unsupported":
        # Advertising an unfamiliar feature is legal. Selecting it must fail.
        features.append("urn:example:unsupported")
    ad = dict(kind="participant", **endpoint, features=features,
              expires_at=NOW if mode == "expiry" else NOW + 100)
    deliver("invalid" if mode == "expiry" else "advertised", ad)
    if mode == "expiry":
        return checkpoints
    deliver("invalid" if mode == "unsupported" else "open",
            dict(kind="prepare", **endpoint, **binding, features=features))
    if mode == "unsupported":
        return checkpoints

    def question(step, field, reason, choices):
        ref = dict(version="draft-01", **binding, step=step, field=field)
        ask = dict(kind="input_required", **ref, reason=reason, choices=list(choices))
        deliver("waiting", ask)
        if mode == "replay":
            deliver("waiting", ask)
        return dict(kind="input_response", **ref)

    finish = dict(version="draft-01", kind="prepared", **binding)
    if mode == "known":
        deliver("prepared", finish)
        return checkpoints

    if mode == "follow-up":
        window = question(1, "window", "Which access window should the draft propose?", WINDOWS)
        deliver("open", dict(window, action="answer", value=WINDOWS[0]))
    reason = ("Which target should the Authority cover?" if mode == "setup"
              else "Which target should the draft cover?")
    response = question(2 if mode == "follow-up" else 1, "target", reason, targets)
    if mode in ("decline", "cancel", "retry-closed"):
        if mode == "decline":
            deliver("declined", dict(response, action="decline"))
        else:
            deliver("cancelled", dict(response, action="cancel"))
        if mode == "retry-closed":
            deliver("invalid", finish)
        return checkpoints

    if mode == "correction":
        deliver("invalid", dict(response, action="answer", value="outside the list"))
    if mode in ("change", "stale-answer", "withdrawn"):
        # Both questions belong to one agreed choice. The first is provisional.
        initial = dict(response, action="answer", value=targets[0])
        deliver("open", initial)
        response = question(2, "target", "The labels overlap. Which target is intended?", targets)
        if mode == "withdrawn":
            deliver("cancelled", dict(response, action="cancel"))
            return checkpoints
        if mode == "stale-answer":
            deliver("invalid", initial)
    choice = targets[0] if mode in ("first", "replay") else targets[1]
    answer = dict(response, action="answer", value=choice)
    deliver("open", answer)
    if mode == "replay":
        deliver("open", answer)
    deliver("prepared", finish)
    return checkpoints


@lru_cache(maxsize=1)
def _evaluator():
    module = runpy.run_path(str(Path(__file__).resolve().parents[1] / "preparation/interop.py"))
    return module["evaluate"], module["validator"]()


def evaluate(frames):
    """Reduce a fresh transcript with the independent Python host at time 100."""
    reduce_frames, wire = _evaluator()
    return reduce_frames(frames, wire, NOW)


def selection(mode, frames, targets):
    """Read the actual final choice from a completed synthetic preparation."""
    _check(mode, targets)
    if mode not in READY or not isinstance(frames, list) or evaluate(frames) != "prepared":
        raise ValueError("No completed preparation")
    if any(frames[0][key] != value for key, value in _endpoint(mode).items()):
        raise ValueError("Unexpected participant, activity or profile")
    # Immediate retries repeat a step. Require each distinct question before
    # handing off, even if an early prepared would be legal on the wire.
    questions = {f["step"]: f for f in frames if f["kind"] == "input_required"}
    fields = {"known": [], "follow-up": ["window", "target"],
              "change": ["target", "target"], "stale-answer": ["target", "target"]}
    if [q["field"] for q in questions.values()] != fields.get(mode, ["target"]):
        raise ValueError("Missing or unexpected question")
    if mode == "known":
        return targets[0]  # The host bound this target before preparation.
    for q in questions.values():
        choices = targets if q["field"] == "target" else WINDOWS
        if q["choices"] != list(choices):
            raise ValueError("Unexpected choices")
    # The evaluator requires a matching listed answer before allowing prepared.
    return next(f["value"] for f in reversed(frames) if f["kind"] == "input_response")
