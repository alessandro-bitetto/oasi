"""Compare draft-01 preparation transcripts against independent Python and Rust hosts."""

import argparse
from collections import Counter
import json
from pathlib import Path
import subprocess
from urllib.parse import urlsplit

from jsonschema import Draft202012Validator


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
INPUT = "urn:oasi:input:v1"
MAX_INT = 2**53 - 1
NOW = 100


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def validator():
    schema = read(ROOT / "schemas/oasi.schema.json")
    Draft202012Validator.check_schema(schema)
    formats = Draft202012Validator.FORMAT_CHECKER
    if "uri" not in formats.checkers:
        raise SystemExit('Install "jsonschema[format]" to enable URI checking.')
    return Draft202012Validator(schema, format_checker=formats)


def identifier(value):
    # URI format alone accepts opaque HTTP identifiers and out-of-range ports.
    if value.partition(":")[0].lower() not in ("http", "https", "ftp", "ws", "wss"):
        return True
    try:
        parts = urlsplit(value)
        return bool(parts.hostname) and (parts.port is None or parts.port <= 65535)
    except ValueError:
        return False


def evaluate(messages, wire, now=NOW):
    """Reduce one fresh, fixed-clock transcript. Preparation never invokes a provider."""
    state = "invalid"
    previous = None
    offer = request = question = None
    step = 0
    for message in messages:
        if not wire.is_valid(message):
            return "invalid"
        # JSON Schema considers 1.0 an integer. The wire requires integer tokens.
        if any(type(message[k]) is not int for k in ("expires_at", "revision", "step") if k in message):
            return "invalid"
        if message["kind"] in ("participant", "prepare"):
            if not all(map(identifier, (message["participant"], message["profile"], *message["features"]))):
                return "invalid"
        if message == previous:
            continue
        previous = message
        kind = message["kind"]
        if offer is None:
            if kind != "participant" or message["expires_at"] <= now:
                return "invalid"
            offer = message
            state = "advertised"
        elif request is None:
            if kind != "prepare" or any(message[k] != offer[k] for k in ("participant", "activity", "profile")):
                return "invalid"
            if not set(message["features"]) <= set(offer["features"]) & {INPUT}:
                return "invalid"
            request = message
            state = "open"
        elif any(message.get(k) != request[k] for k in ("id", "revision")):
            return "invalid"
        elif state == "open" and kind == "prepared":
            state = "prepared"
        elif state == "open" and kind == "input_required":
            if INPUT not in request["features"] or message["step"] != step + 1:
                return "invalid"
            question = message
            step += 1
            state = "waiting"
        elif state == "waiting" and kind == "input_response":
            if message["step"] != step or message["field"] != question["field"]:
                return "invalid"
            action = message["action"]
            if action == "answer":
                if message["value"] not in question["choices"]:
                    return "invalid"
                state = "open"
            else:
                state = {"decline": "declined", "cancel": "cancelled"}[action]
        else:
            return "invalid"
    return state


def malformed(prefix, message):
    """Exercise each wire shape at the point where it would otherwise be accepted."""
    label = message["kind"] + ("-" + message["action"] if "action" in message else "")
    for key in message:
        missing = {k: v for k, v in message.items() if k != key}
        yield f"{label}-missing-{key}", [*prefix, missing], "invalid"
    invalid = {
        "version": ["draft-99", "unknown"],
        "kind": ["request", "granted"],
        "participant": ["relative", "urn:bad name", "https:example.org", "https:///bad", 3],
        "profile": ["relative", "urn:bad name", "https://example.org:90000", None],
        "activity": ["installer", None],
        "features": [None, INPUT, [INPUT, INPUT], ["relative"], [False]],
        "choices": [[], ["one", "one"], ["\u00a0", "two"], ["\u001e"], ["one", 2], "one"],
        "action": ["approve", None],
        "value": ["", None, 1],
    }
    for key in ("expires_at", "revision", "step"):
        invalid[key] = [0, -1, 1.5, float(message.get(key, 1)), True, MAX_INT + 1, "1"]
    for key in ("id", "field", "reason"):
        invalid[key] = ["", " \t\n", "\u001c", None, 1]
    for key in message:
        for value in invalid[key]:
            yield f"{label}-{key}-{value!r}", [*prefix, {**message, key: value}], "invalid"
    # Access codecs may omit empty extensions or critical arrays on serialization.
    # Preparation shapes never allow these fields, even when empty.
    for key, value in (("grant", {}), ("extensions", {}), ("critical", [])):
        yield f"{label}-extra-{key}", [*prefix, {**message, key: value}], "invalid"


def cases():
    fixture = [read(HERE / f"valid/{kind}.json")
               for kind in ("participant", "prepare", "input_required", "input_response", "prepared")]
    yield "fixture-exchange", fixture, "prepared"
    for action, state in (("decline", "declined"), ("cancel", "cancelled")):
        yield f"fixture-{action}", [*fixture[:3], read(HERE / f"valid/{action}.json")], state

    # Also construct a complete exchange independently of the schema examples.
    binding = dict(version="draft-01", id="draft-7", revision=7)
    endpoint = dict(participant="urn:example:peer:7", activity="designer",
                    profile="urn:example:profile:7", features=[INPUT])
    offer = dict(version="draft-01", kind="participant", expires_at=NOW + 1, **endpoint)
    start = dict(kind="prepare", **binding, **endpoint)
    ask = dict(kind="input_required", **binding, step=1, field="region",
               reason="Choose a location", choices=["east", "west"])
    response = dict(kind="input_response", **binding, step=1, field="region")
    answer = dict(response, action="answer", value="west")
    decline = dict(response, action="decline")
    cancel = dict(response, action="cancel")
    finish = dict(kind="prepared", **binding)
    ask2 = dict(ask, step=2, field="zone", choices=["red", "blue"])
    answer2 = dict(answer, step=2, field="zone", value="red")
    opened = [offer, start]
    waiting = [*opened, ask]
    answered = [*waiting, answer]
    complete = [*answered, finish]
    # A valid access message cannot complete preparation, even with a matching binding.
    for name in ("request", "approved", "granted"):
        event = {**read(HERE.parent / f"{name}.json"), **binding}
        yield f"access-{name}", [*opened, event], "invalid"
        yield f"prepared-then-{name}", [*complete, event], "invalid"
    yield "empty", [], "invalid"
    for index, state in enumerate(("advertised", "open", "waiting", "open", "prepared")):
        prefix = complete[:index]
        current = complete[index]
        yield f"prefix-{index}", [*prefix, current], state
        yield f"repeat-{index}", [*prefix, current, current], state
        yield from malformed(prefix, current)
    yield "all-repeated", [m for m in complete for _ in range(3)], "prepared"
    yield "reordered-keys", [*waiting, dict(reversed(list(ask.items()))), answer, finish], "prepared"
    for reply, terminal in ((decline, "declined"), (cancel, "cancelled")):
        yield terminal, [*waiting, reply], terminal
        yield f"repeat-{terminal}", [*waiting, reply, reply], terminal
        yield f"{terminal}-with-value", [*waiting, dict(reply, value="west")], "invalid"
        yield f"{terminal}-with-null", [*waiting, dict(reply, value=None)], "invalid"
    yield from malformed(waiting, decline)
    yield from malformed([*answered, ask2], dict(cancel, step=2, field="zone"))
    for last, path in (("prepared", complete), ("declined", [*waiting, decline]),
                       ("cancelled", [*waiting, cancel])):
        for extra in (offer, start, ask2, answer, decline, cancel, finish):
            if extra != path[-1]:
                yield f"after-{last}-{extra.get('action', extra['kind'])}", [*path, extra], "invalid"

    for activity in ("authority-setup", "designer", "authority", "provisioner", "verifier", "subject"):
        yield activity, [dict(offer, activity=activity), dict(start, activity=activity), finish], "prepared"
    unknown = "urn:example:unknown"
    extended = dict(offer, features=[unknown, INPUT])
    simple = dict(start, features=[])
    bare = dict(offer, features=[])
    yield "ignore-unknown", [extended, start, ask, answer, finish], "prepared"
    yield "unsupported", [extended, dict(start, features=[unknown])], "invalid"
    yield "partly-unsupported", [extended, dict(start, features=[INPUT, unknown])], "invalid"
    yield "unadvertised", [bare, start], "invalid"
    yield "no-features", [bare, simple, finish], "prepared"
    hints = [f"urn:oasi:{feature}:v1" for feature in (
        "approval:manual", "approval:delegated", "provisioning:manual",
        "provisioning:delegated", "verification:effective", "revocation:early", "expiry:native",
    )]
    advertised = dict(offer, features=hints + [INPUT])
    yield "only-select-input", [advertised, start, ask, answer, finish], "prepared"
    for hint in hints:
        yield f"hint-selection-{hint}", [advertised, dict(start, features=[hint])], "invalid"
    yield "unknown-only", [dict(offer, features=[unknown]), simple, finish], "prepared"
    yield "unselected", [offer, simple, ask], "invalid"
    yield "expired", [dict(offer, expires_at=NOW - 1)], "invalid"
    yield "expiry-equality", [dict(offer, expires_at=NOW)], "invalid"
    yield "maximum-expiry", [dict(offer, expires_at=MAX_INT)], "advertised"
    yield "https-feature", [dict(offer, features=["https://example.org:443/feature"]), simple, finish], "prepared"
    yield "bad-port-in-feature", [dict(offer, features=["https://example.org:66001/"])], "invalid"
    yield "maximum-revision", [offer, *(dict(m, revision=MAX_INT) for m in complete[1:])], "prepared"
    for key, other in (("activity", "authority"), ("participant", unknown), ("profile", unknown)):
        yield f"other-{key}", [offer, {**start, key: other}], "invalid"
    for path, event in ((opened, ask), (waiting, answer), (waiting, decline),
                        (waiting, cancel), (answered, finish)):
        for key, other in (("id", "draft-8"), ("revision", 6), ("revision", 8)):
            name = event.get("action", event["kind"])
            yield f"{name}-other-{key}-{other}", [*path, {**event, key: other}], "invalid"

    yield "two-rounds", [*answered, ask2, answer2, finish], "prepared"
    yield "second-wait", [*answered, ask2], "waiting"
    yield "second-answer", [*answered, ask2, answer2], "open"
    yield "second-decline", [*answered, ask2, dict(decline, step=2, field="zone")], "declined"
    yield "same-field", [*answered, dict(ask, step=2), dict(answer, step=2), finish], "prepared"
    yield "question-replay", [*answered, ask2, ask2, answer2, finish], "prepared"
    yield "old-response", [*answered, ask2, answer], "invalid"
    yield "old-choice", [*answered, ask2, dict(answer2, value="west")], "invalid"
    yield "skip-first", [*opened, ask2], "invalid"
    yield "skip-next", [*answered, dict(ask2, step=3)], "invalid"
    yield "duplicate-step", [*answered, ask], "invalid"
    yield "overlap", [*waiting, ask2], "invalid"
    yield "premature-finish", [*waiting, finish], "invalid"
    yield "late-offer-replay", [*opened, offer], "invalid"
    yield "late-prepare-replay", [*answered, start], "invalid"
    yield "changed-offer", [offer, extended], "invalid"
    yield "changed-prepare", [*opened, simple], "invalid"
    yield "changed-reason", [*waiting, dict(ask, reason="Other")], "invalid"
    yield "changed-choices", [*waiting, dict(ask, choices=["west", "east"])], "invalid"
    yield "changed-answer", [*answered, dict(answer, value="east")], "invalid"
    yield "wrong-choice", [*waiting, dict(answer, value="West")], "invalid"
    yield "wrong-type-replay", [*waiting, dict(ask, step=True)], "invalid"
    yield "wrong-version-replay", [*complete, dict(finish, version="draft-99")], "invalid"
    yield "invalid-then-valid", [*waiting, dict(answer, value="north"), answer, finish], "invalid"
    for reply in (answer, decline, cancel):
        yield f"unsolicited-{reply['action']}", [*opened, reply], "invalid"
        yield f"step-{reply['action']}", [*waiting, dict(reply, step=2)], "invalid"
        yield f"field-{reply['action']}", [*waiting, dict(reply, field="Region")], "invalid"
    for index, event in enumerate((None, [], {}, 1, start, ask, answer, finish)):
        yield f"bad-first-{index}", [event], "invalid"
    for event in (ask, answer, finish):
        yield f"missing-prepare-{event['kind']}", [offer, event], "invalid"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--driver", type=Path, default=ROOT / "target/debug/examples/preparation")
    args = parser.parse_args()
    wire = validator()
    trials = list(cases())
    for name, messages, expected in trials:
        actual = evaluate(messages, wire)
        if actual != expected:
            raise SystemExit(f"{name}: expected {expected}, Python returned {actual}")
    inputs = "".join(json.dumps(messages) + "\n" for _, messages, _ in trials)
    result = subprocess.run([args.driver.resolve()], input=inputs, stdout=subprocess.PIPE,
                            text=True, encoding="utf-8", check=True, timeout=30)
    rows = result.stdout.splitlines()
    if len(rows) != len(trials):
        raise SystemExit(f"Expected {len(trials)} driver replies, received {len(rows)}")
    for (name, _, expected), row in zip(trials, rows):
        if json.loads(row) != expected:
            raise SystemExit(f"{name}: expected {expected}, driver returned {row}")
    counts = Counter(expected for _, _, expected in trials)
    print(f"Draft-01 preparation: {len(trials)} transcripts matched in Python and Rust.")
    print(", ".join(f"{count} {state}" for state, count in sorted(counts.items())))


if __name__ == "__main__":
    main()
