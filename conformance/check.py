"""Check the draft-01 schema and positive and negative JSON fixtures offline."""

import json
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parent


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def check_subject(validator, message, *, required=False):
    """A subject is always an absolute URI when present. Non-plan requests may omit it."""
    without = {k: v for k, v in message.items() if k != "subject"}
    if validator.is_valid(without) == required:
        raise SystemExit(f"Incorrect subject requirement for {message['id']}")
    validator.validate(dict(message, subject="urn:example:island:1"))
    for invalid in (None, "", "island/1", "urn:example:bad name", 1):
        if validator.is_valid(dict(message, subject=invalid)):
            raise SystemExit(f"Accepted invalid subject for {message['id']}")


def check_decision_fields(validator):
    """Test both presence and absence for every status-dependent field."""
    decisions = {
        status: read(ROOT / f"{status}.json")
        for status in (
            "pending", "offered", "denied",
            "approved", "provisioning", "verified", "granted", "failed",
        )
    }
    fields = {
        "provisioner": (decisions["approved"]["provisioner"],
                        {"approved", "provisioning", "verified", "granted", "failed"}),
        "grant": (decisions["granted"]["grant"], {"granted"}),
        "offer": (decisions["offered"]["offer"], {"offered"}),
    }
    for status, decision in decisions.items():
        if decision["status"] != status:
            raise SystemExit(f"Wrong status in {status}.json")
        check_subject(validator, decision)
        for key, (sample, allowed) in fields.items():
            invalid = dict(decision)
            if status in allowed:
                invalid.pop(key)
            else:
                invalid[key] = sample
            if validator.is_valid(invalid):
                raise SystemExit(f"Schema failed to enforce {key} for {status}")
        without_reason = dict(decision)
        without_reason.pop("reason", None)
        if validator.is_valid(without_reason) != (status != "failed"):
            raise SystemExit(f"Incorrect reason requirement for {status}")
        if validator.is_valid(dict(decision, reason="  ")):
            raise SystemExit(f"Accepted a blank reason for {status}")


def check_provisioning_plans(validator):
    """Apply the same structural checks to requests and advertised methods."""
    build = read(ROOT / "plan-build.json")
    use = read(ROOT / "plan-use.json")
    if build["subject"] != use["subject"]:
        raise SystemExit("Plan fixtures should use the same island subject")
    for request, phase in ((build, "build"), (use, "use")):
        check_subject(validator, request, required=True)
        integration = request["integration"]
        method = integration["method"]
        if request["phase"] != phase or method["profile"] != "urn:oasi:provisioning-plan:v1":
            raise SystemExit(f"Wrong profile or phase in plan-{phase}.json")
        for invalid in (
            dict(request, phase="use" if phase == "build" else "build"),
            dict(request, integration=dict(integration, capability="other")),
        ):
            if validator.is_valid(invalid):
                raise SystemExit(f"Accepted wrong phase or capability for {phase} plan")

    def check(method, valid=False, request=build):
        proposal = dict(request, integration=dict(request["integration"], method=method))
        service = dict(version="draft-01", kind="service", service=request["service"],
                       capabilities=[dict(id="access", description="Plan", methods=[method])])
        for message in (proposal, service):
            if validator.is_valid(message) != valid:
                raise SystemExit(f"Unexpected {message['kind']} validation for {method}")

    method = build["integration"]["method"]
    params = method["parameters"]
    plan = params["plan"]
    step = plan["inspect"]
    check(method, True)
    check(use["integration"]["method"], True, use)
    # Exercise the closed authentication vocabulary on both access phases,
    # including the identical method when advertised by a service.
    for request in (build, use):
        source = request["integration"]["method"]
        base = {k: v for k, v in source.items() if k != "authentication"}
        check(base, request=request)
        for name in ("http.bearer", "http.basic", "ssh.public_key", "tls.client_certificate"):
            check(dict(base, authentication=dict(method=name)), True, request)
            check(dict(base, authentication=dict(method=name, header="X-API-Key")), request=request)
        for header in ("X-Auth-Token", "X-API-Key", "Api-Key"):
            check(dict(base, authentication=dict(method="http.api_key", header=header)), True, request)
        for bad in (None, {}, "http.bearer", [source["authentication"]], dict(method="custom"),
                    dict(method="http.api_key"), dict(method="http.api_key", header="Host"),
                    dict(method="http.basic", password="forbidden"), dict(method="ssh.public_key", key=None)):
            check(dict(base, authentication=bad), request=request)
    check(dict(method, parameters=dict(params, plan=dict(plan, inspect=dict(
        step, parameters={"inputs": [{"authentication": {"method": "http.basic"}}]})))))
    for profile in ("urn:oasi:trial:once:v1", "urn:oasi:trial:recurring:v1", "urn:oasi:example:local-scalar:v1"):
        local = dict(profile=profile, parameters={}, requires=[])
        check(local, True)
        check(dict(local, authentication=dict(method="http.bearer")))
        token = dict(local, parameters={"auth": "token"})
        check(token)
        check(dict(token, authentication=dict(method="ssh.public_key")))
        check(dict(token, authentication=dict(method="http.bearer")), profile == "urn:oasi:trial:once:v1")
        check(dict(local, parameters={"auth": "public"}), profile == "urn:oasi:trial:once:v1")
        check(dict(local, parameters={"auth": "other"}))
    check(dict(method, requires=[]))
    check(dict(method, parameters=dict(params, ttl_seconds=9007199254740991)), True)
    check(dict(method, profile="urn:example:other", parameters={}, requires=[]), True)
    for key in params:
        check(dict(method, parameters={k: v for k, v in params.items() if k != key}))
    for key, values in (("ttl_seconds", [0, -1, 1.5, True, 9007199254740992]),
                        ("account", [" ", 1]), ("principal", ["", None]), ("extra", [1])):
        for value in values:
            check(dict(method, parameters={**params, key: value}))

    def check_plan(candidate, valid=False, request=build):
        source = request["integration"]["method"]
        check(dict(source, parameters=dict(source["parameters"], plan=candidate)), valid, request)

    check_plan(dict(plan, extra=[]))
    check_plan(dict(plan, inspect=[step]))
    for invalid in (dict(step, operation=" "), dict(step, reference=""),
                    dict(step, parameters=[]), dict(step, extra=True)):
        check_plan(dict(plan, inspect=invalid))
    check_plan(dict(plan, apply=[step, dict(step, parameters={"a": [1, 2]})]), True)

    # Both phases require review and readable guidance, even with delegated roles.
    for request in (build, use):
        original = request["integration"]["method"]["parameters"]["plan"]
        for action, items in original.items():
            item = items if action == "inspect" else items[0]
            if action != "inspect":
                check_plan({k: v for k, v in original.items() if k != action}, request=request)
                for value in (None, [], item, [item, {}], [dict(item, extra=True)]):
                    check_plan({**original, action: value}, request=request)
            for key in ("operation", "reference", "manual"):
                missing = {k: v for k, v in item.items() if k != key}
                value = missing if action == "inspect" else [item, missing]
                check_plan({**original, action: value}, request=request)

        # A step with no inputs accepts either omission or an empty object.
        review = original["review"][0]
        no_inputs = {k: v for k, v in review.items() if k != "parameters"}
        check_plan(dict(original, review=[no_inputs, dict(no_inputs, parameters={})]), True, request)
        for invalid in (None, [], "none", 0):
            check_plan(dict(original, review=[dict(review, parameters=invalid)]), request=request)

    # A step may carry one reviewable command. The shared vectors fix its shape.
    # Naming each placeholder in the instruction is a semantic check in the parser.
    vectors = read(ROOT / "vectors" / "command-lines.json")
    for request in (build, use):
        original = request["integration"]["method"]["parameters"]["plan"]
        review = original["review"][0]
        for line in (*vectors["accept"], "a" * 2048):
            check_plan(dict(original, review=[dict(review, command=line)]), True, request)
        for line in (*vectors["reject"], "a" * 2049, None, 1, ["exctl"], {"run": "exctl"}):
            check_plan(dict(original, review=[dict(review, command=line)]), request=request)

    # Enforcement states all three guarantees and places at least one with the host.
    hosted = read(ROOT / "plan-host-enforced.json")
    declared = hosted["integration"]["method"]["parameters"]["enforcement"]
    if set(declared.values()) != {"host"}:
        raise SystemExit("The host-enforced fixture should place every guarantee with the host")
    for request in (build, use):
        source = request["integration"]["method"]

        def check_enforcement(value, valid=False):
            check(dict(source, parameters=dict(source["parameters"], enforcement=value)), valid, request)

        for expiry in ("service", "host"):
            for verification in ("service", "host"):
                for removal in ("service", "host"):
                    value = dict(expiry=expiry, verification=verification, removal=removal)
                    check_enforcement(value, "host" in value.values())
        for invalid in (None, [], "host", {}, dict(expiry="host"),
                        dict(declared, scope="host"), dict(declared, removal="owner"),
                        dict(declared, removal=None), dict(declared, expiry="Host")):
            check_enforcement(invalid)

    manual = step["manual"]
    invalid_manual = [None, [], "instructions", dict(manual, extra="value")]
    for key in manual:
        invalid_manual.append({k: v for k, v in manual.items() if k != key})
        invalid_manual.extend({**manual, key: value} for value in ("", " \t", 1))
    for invalid in invalid_manual:
        for action in ("review", "apply", "verify", "revoke"):
            check_plan({**plan, action: [dict(plan[action][0], manual=invalid)]})
        check_plan(dict(plan, inspect=dict(step, manual=invalid)))


def check_fixtures(validator, directory):
    valid = sorted(directory.glob("*.json"))
    invalid = sorted((directory / "invalid").glob("*.json"))
    if not valid or not invalid:
        raise SystemExit(f"Missing conformance fixtures in {directory}.")
    for path in valid:
        validator.validate(read(path))
    for path in invalid:
        if validator.is_valid(read(path)):
            raise SystemExit(f"Schema accepted invalid fixture {path.name}")
    return len(valid), len(invalid)


def check_trust(messages, records):
    """Keep admission and mandate data out of agent-controlled messages."""
    for kind in ("authority", "mandate", "admission"):
        sample = read(ROOT / "trust" / f"{kind}.json")
        if sample["kind"] != kind or messages.is_valid(sample):
            raise SystemExit(f"Expected a separate {kind} record")
        for field in sample:
            if records.is_valid({k: v for k, v in sample.items() if k != field}):
                raise SystemExit(f"Accepted {kind} without {field}")
        for field, invalid in {
            "extensions": [{}],
            "authority": ["relative/path"],
            "account": [" ", " a", "a\nb", "a\u202eb"],
            "approval": ["automatic"],
            "provisioning": [None],
            "expires_at": [0, -1, 0.5, True, 9007199254740992],
        }.items():
            for value in invalid:
                if records.is_valid({**sample, field: value}):
                    raise SystemExit(f"Accepted invalid {field} in {kind}")
    mandate = read(ROOT / "trust" / "mandate.json")
    for invalid in (mandate["permissions"] * 2, [{"resource": "relative", "action": "read"}]):
        if records.is_valid(dict(mandate, permissions=invalid)):
            raise SystemExit("Accepted invalid permissions in mandate")
    for approval in ("manual", "delegated"):
        for provisioning in ("manual", "delegated"):
            records.validate(dict(mandate, phase="build", approval=approval, provisioning=provisioning))

    # The owner may list the guarantees a delegate can accept from the host in place of the service.
    listed = read(ROOT / "trust" / "mandate-host-enforced.json")
    if listed["host_enforced"] != ["expiry", "verification", "removal"] or messages.is_valid(listed):
        raise SystemExit("Expected a separate mandate listing all three guarantees")
    for accepted in (["expiry"], ["removal", "expiry"]):
        records.validate(dict(mandate, host_enforced=accepted))
    for invalid in (None, [], "expiry", ["scope"], ["expiry", "expiry"], [1], {"expiry": True}):
        if records.is_valid(dict(mandate, host_enforced=invalid)):
            raise SystemExit("Accepted invalid host_enforced in mandate")
    for kind in ("authority", "admission"):
        if records.is_valid(dict(read(ROOT / "trust" / f"{kind}.json"), host_enforced=["expiry"])):
            raise SystemExit(f"Accepted host_enforced in {kind}")

    key = "urn:oasi:authorities:v1"
    service = read(ROOT / "service-discovery.json")
    hint = service["extensions"][key][0]
    records.validate(hint)
    if hint["service"] != service["service"]:
        raise SystemExit("Discovery fixture must name the advertising service")
    for value in (None, [], hint, [hint, hint], [dict(hint, account=" ")], [mandate]):
        if messages.is_valid(dict(service, extensions={key: value})):
            raise SystemExit("Accepted an invalid Authority advertisement")
    if messages.is_valid(dict(service, critical=[key])):
        raise SystemExit("Discovery hints must remain optional")


def main():
    schema = read(ROOT.parent / "schemas" / "oasi.schema.json")
    Draft202012Validator.check_schema(schema)
    formats = Draft202012Validator.FORMAT_CHECKER
    if "uri" not in formats.checkers:
        raise SystemExit('Install "jsonschema[format]" to enable URI checking.')
    validator = Draft202012Validator(schema, format_checker=formats)
    valid, invalid = check_fixtures(validator, ROOT)
    check_subject(validator, read(ROOT / "request.json"))
    if validator.is_valid(dict(read(ROOT / "service.json"), subject="urn:example:island:1")):
        raise SystemExit("Accepted subject in a service advertisement")
    check_decision_fields(validator)
    check_provisioning_plans(validator)
    print(f"Draft-01 schema verified. Accepted {valid}, rejected {invalid}.")

    # Resolve shared data types locally even if the repository isn't published.
    trust = read(ROOT.parent / "schemas" / "trust.schema.json")
    Draft202012Validator.check_schema(trust)
    registry = Registry().with_resource(schema["$id"], Resource.from_contents(schema))
    records = Draft202012Validator(trust, format_checker=formats, registry=registry)
    valid, invalid = check_fixtures(records, ROOT / "trust")
    check_trust(validator, records)
    print(f"Trust schema verified. Accepted {valid}, rejected {invalid}.")


if __name__ == "__main__":
    main()
