"""Independent expectations for the synthetic journeys, outside the two drivers."""
from collections import Counter


def timeline(events):
    for event in events:
        if "effect" in event:
            yield event["effect"]
        elif "local" in event:
            yield event["local"]
        else:
            command, response = event["command"], event["result"]
            if isinstance(response, dict):
                yield response["status"]
            else:
                assert type(response) is bool
                yield ("" if response else "!") + command.get("outcome", command["op"])


def expected_steps(path):
    # These are observations of our test harness, not prescribed protocol RPCs.
    stops = {
        "cancel": "", "decline": "", "stale-plan": "blocked-before-review",
        "denied": "register admit denied !approved !use",
        "unadmitted": "register !approved !use",
    }
    if path in stops:
        return stops[path].split()
    before = {
        "setup": "!approved register !approved !use admit",
        "pending": "register admit pending !use pending !use",
        "revised": "register admit pending !approved !provisioning",
        "inspect": ("register admit approved provisioning resolve assign observe verified granted "
                    "!use use inspect remove check-removal release revoke !use !use register admit"),
    }.get(path, "register admit")
    installation = {
        "early": "approved !use provisioning resolve assign !use observe",
        "generated": "approved provisioning resolve create lookup provisioning lookup provisioning resolve assign observe",
        "install-retry": "approved provisioning resolve assign provisioning resolve reuse-assignment observe",
    }.get(path, "approved provisioning resolve assign observe")
    use = {
        "early": "verified !use granted use operate",
        "shorter": "verified !granted granted use operate",
        "grant-retry": "verified granted granted use operate",
        "expired": "verified granted !use",
        "drift": "verified granted use",
    }.get(path, "verified granted use operate")
    if path in ("handle", "actor", "release"):
        use = "verified granted !use use operate"
    if path in ("admission-revoked", "owner-revoked"):
        use = "verified granted revoke !use"
    if path in ("recipient", "excess", "overlong"):
        use = "failed !granted !use"
    cleanup = "remove delete check-removal" if path == "generated" else "remove check-removal"
    return f"{before} {installation} {use} {cleanup}".split()


def check_events(slug, path, task, selected, ttl, events):
    steps = list(timeline(events))
    assert steps == expected_steps(path), ("Unexpected lifecycle", steps)
    if selected is None:
        return
    service = f"urn:example:service:{slug}"
    resource = f"urn:example:{slug}:{selected}"
    expected = [dict(resource=resource, action=task.action)]
    if path == "stale-plan":
        method = events[0]["proposal"]["integration"]["method"]
        assert method["requires"] == expected
        native = method["parameters"]["plan"]["apply"][-1]["parameters"]
        assert native["resource"] == f"urn:example:{slug}:{task.targets[0]}" != resource
        return

    deadlines = {}
    observed = {}
    by_revision = Counter()
    for event in events:
        if "effect" in event:
            effect = event["effect"]
            key = event["request"], event["revision"]
            assert key in deadlines, ("Effect without approval", effect)
            if effect == "assign":
                by_revision[key] += 1
                assert by_revision[key] == 1, "Duplicate assignment"
                assert event["expires_at"] <= deadlines[key], "Assignment exceeds approved lifetime"
            if effect == "observe":
                observed[key] = event["expires_at"]
            if effect == "inspect":
                assert event["resource"] == resource and event["field"] == "label"
            if effect == "operate":
                assert event["resource"] == resource and event["action"] == task.action
            continue
        command, response = event["command"], event["result"]
        if command["op"] == "register":
            mandate = command["record"]
            assert mandate["service"] == service
            if path in ("setup", "unadmitted"):
                assert mandate["permissions"] == expected, "Setup exceeds the selected target"
            continue
        if "request" not in command:
            continue
        request = command["request"]
        key = request["id"], request["revision"]
        assert request["version"] == "draft-01" and request["service"] == service
        method = request["integration"]["method"]
        limit = method["parameters"]["ttl_seconds"]
        if request["phase"] == "build":
            assert path == "inspect" and limit == 1
            assert method["requires"] == [dict(resource=resource, action="read-label")]
        else:
            assert request["phase"] == "use" and method["requires"] == expected
            assert request["goal"] == task.goal.format(target=selected)
            assert limit <= ttl, "Requested lifetime exceeds the user's choice"
        if not isinstance(response, dict):
            continue
        assert (response["id"], response["revision"]) == key
        assert response["subject"] == request["subject"]
        if response["status"] == "approved":
            deadlines.setdefault(key, command["now"] + limit)
        if response["status"] == "granted":
            grant = response["grant"]
            assert grant["permissions"] == method["requires"]
            assert command["now"] < grant["expires_at"] <= min(deadlines[key], observed[key])
