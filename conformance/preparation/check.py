"""Check draft-01 schemas and portable message fixtures offline."""

import json
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry

HERE = Path(__file__).resolve().parent
SCHEMAS = HERE.parents[1] / "schemas"
NEW_KINDS = ("participant", "prepare", "input_required", "input_response", "prepared")
ACTIVITIES = ("authority-setup", "designer", "authority", "provisioner", "verifier", "subject")
MAX_SAFE = 9007199254740991


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Duplicate JSON member")
    return obj


def invalid_number(value):
    raise ValueError(f"Invalid JSON number {value}")


def decode(text):
    return json.loads(text, object_pairs_hook=unique, parse_constant=invalid_number)


def check_decoder():
    # These errors disappear if a reader normalizes the source before validating.
    for text in ('{"id":"a","id":"b"}', r'{"items":[{"x":1,"\u0078":1}]}', '{"step":NaN}'):
        try:
            decode(text)
        except ValueError:
            continue
        raise SystemExit(f"Accepted ambiguous or malformed JSON {text}")


def read(path):
    try:
        return decode(path.read_text(encoding="utf-8"))
    except ValueError as error:
        raise SystemExit(f"{path} — {error}") from None


def fixtures(directory):
    samples = {p.stem: read(p) for p in sorted(directory.glob("*.json"))}
    if not samples:
        raise SystemExit(f"No fixtures in {directory}")
    return samples


def validator(schema, registry):
    Draft202012Validator.check_schema(schema)
    formats = Draft202012Validator.FORMAT_CHECKER
    if "uri" not in formats.checkers:
        raise SystemExit('Install "jsonschema[format]" to enable URI checking.')
    return Draft202012Validator(schema, registry=registry, format_checker=formats)


def reject(checker, message, label):
    if checker.is_valid(message):
        raise SystemExit(f"Unexpected acceptance of {label}")


def check_transcript(valid):
    """Check correlation in the sample at time 100, independently of message shape."""
    participant, prepare, question, answer, prepared = (valid[k] for k in NEW_KINDS)
    if any(valid[k]["kind"] != k for k in NEW_KINDS):
        raise SystemExit("Mislabeled preparation fixture")
    if (participant["expires_at"] <= 100 or participant["activity"] != "authority-setup"
            or participant["profile"] != "urn:oasi:provisioning-plan:v1"
            or prepare["features"] != ["urn:oasi:input:v1"]
            or not set(prepare["features"]).issubset(participant["features"])
            or any(prepare[k] != participant[k] for k in ("participant", "activity", "profile"))):
        raise SystemExit("Expected a live participant matching the preparation")
    for action, reply in (("answer", answer), ("decline", valid["decline"]), ("cancel", valid["cancel"])):
        if (reply["kind"] != "input_response" or reply["action"] != action
                or reply["step"] != question["step"] or reply["field"] != question["field"]):
            raise SystemExit(f"Mismatched {action} fixture")
    if question["step"] != 1 or answer["value"] not in question["choices"]:
        raise SystemExit("Expected an answer to the first choice")
    for message in (question, answer, valid["decline"], valid["cancel"], prepared):
        if any(message[key] != prepare[key] for key in ("id", "revision")):
            raise SystemExit("Mismatched preparation ID or revision")


def check_fields(checker, valid):
    bad_text = ("", " \t", 1)
    bad_number = (0, -1, MAX_SAFE + 1, 1.5, True, "1")
    bad_uri = ("relative", "urn:example:bad name", "https://example.org/%zz", 1)
    bad_fields = {
        "version": ("draft-99", "unknown"),
        "kind": ("other",),
        "id": bad_text, "field": bad_text, "reason": bad_text, "value": bad_text,
        "revision": bad_number, "step": bad_number, "expires_at": bad_number,
        "participant": bad_uri, "profile": bad_uri,
        "activity": ("owner", "Authority", "authority_setup"),
        "features": ("urn:a", ["urn:a", "urn:a"], *([uri] for uri in bad_uri)),
        "choices": ("a", [], ["a", "a"], *([text] for text in bad_text)),
        "action": ("approve", "deny", "Answer"),
    }
    for name in (*NEW_KINDS, "decline", "cancel"):
        sample = valid[name]
        # All fields present in these fixtures are required for their specific action.
        for key in sample:
            without = {k: v for k, v in sample.items() if k != key}
            reject(checker, without, f"{name} without {key}")
            for value in (None, *bad_fields[key]):
                reject(checker, {**sample, key: value}, f"{name}.{key} = {value!r}")
            if key in ("revision", "step", "expires_at"):
                for bound in (1, MAX_SAFE):
                    checker.validate({**sample, key: bound})
        for key, value in (("extensions", {}), ("critical", []), ("extra", True)):
            reject(checker, {**sample, key: value}, f"{name} with {key}")
    for name in ("decline", "cancel"):
        for value in (None, "", "project-a"):
            reject(checker, dict(valid[name], value=value), f"{name} with value")
    for name in ("participant", "prepare"):
        for activity in ACTIVITIES:
            checker.validate(dict(valid[name], activity=activity))
        # Unsupported selections fail during the exchange, outside JSON Schema.
        for features in ([], ["urn:example:future"], ["urn:example:future", "urn:oasi:input:v1"]):
            checker.validate(dict(valid[name], features=features))
        checker.validate(dict(valid[name], profile="urn:example:future"))
    checker.validate(dict(valid["input_required"], choices=["one"]))
    checker.validate(dict(valid["input_response"], value="unlisted"))


def main():
    check_decoder()
    checker = validator(read(SCHEMAS / "oasi.schema.json"), Registry())
    valid = fixtures(HERE / "valid")
    invalid = fixtures(HERE / "invalid")
    for name, message in valid.items():
        checker.validate(message)
        reject(checker, dict(message, version="draft-99"), f"unexpected version for {name}")
    for name, message in invalid.items():
        reject(checker, message, f"invalid preparation fixture {name}")
    check_transcript(valid)
    check_fields(checker, valid)
    print(f"Preparation schema verified. Accepted {len(valid)}, rejected {len(invalid)}.")


if __name__ == "__main__":
    main()
