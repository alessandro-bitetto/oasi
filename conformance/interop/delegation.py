"""Private host policy examples for draft-01. No credentials or external calls."""
from dataclasses import dataclass

from host import equal, fixture
from run import Trial, assignment, main, method, parameters


@dataclass(frozen=True)
class Route:
    """One authenticated owner instruction in this simulator, outside OASI."""
    authority: str
    resource: str
    action: str


# Each entry names a distinct integration. 'owner' is authenticated independently.
# To serve as Authority, directory and reviewer each need their own live use grant.
POLICY = {
    "directory": Route("owner", "teams", "read-membership"),
    "reviewer": Route("directory", "rules", "read-policy"),
    "report": Route("reviewer", "totals", "read-count"),
    "audit": Route("directory", "events", "read-events"),
    "archive": Route("owner", "history", "read-summary"),
}
# Independent provider checks for each installer in account a.
NATIVE = {
    "teams": "read-membership", "rules": "read-policy",
    "totals": "read-count", "history": "read-summary", "events": "read-events",
}
POWERS = frozenset({"apply", "inspect", "remove"})


def path(policy, name, max_edges=3):
    """Follow authenticated parties, never proposal, revision or handle IDs."""
    seen = []
    while name != "owner":
        if name in seen:
            raise ValueError("cycle")
        if name not in policy:
            raise ValueError("unrooted")
        if len(seen) >= max_edges:
            raise ValueError("depth")
        seen.append(name)
        name = policy[name].authority
    return seen


def uri(kind, name):
    return f"urn:example:{kind}:{name}"


class Deployment:
    """The host binds one fixed set of dependencies for the life of each trial."""
    def __init__(self, base):
        self.backend = base.host
        self.log = base.log
        self.enrolled = {}
        self.procedures = {}
        self.grants = {}
        self.blocked = set()
        self.pending_cleanup = set()
        self.native = {
            ("urn:example:service", "a", uri("installer", resource), uri("resource", resource), action): POWERS
            for resource, action in NATIVE.items()
        }
        # This simulator knows one exact procedure per approved native action.
        # Derive it from trusted policy, independently of any proposed steps.
        for name, route in POLICY.items():
            template = fixture("plan-use")
            assignment(template, principal=f"identity-{name}", action=route.action,
                       resource=uri("resource", route.resource))
            self.procedures[name] = method(template)

    def propose(self, name, resource, action):
        # The configuration agent can propose effects, never issue trust records.
        trial = Trial(lambda event: self.dispatch(name, trial, event))
        trial.log = self.log
        trial.who.update(subject=uri("subject", name), release=uri("release", name))
        trial.request.update(id=f"access-{name}", subject=trial.who["subject"],
                             goal=f"Obtain {action} on {resource} for {name}.")
        assignment(trial.request, principal=f"identity-{name}",
                   action=action, resource=uri("resource", resource))
        return trial

    def bound(self, name, trial):
        return (trial.request["subject"] == trial.who["subject"] == uri("subject", name)
                and trial.who["release"] == uri("release", name)
                and equal(method(trial.request), self.procedures[name]))

    def installer_ready(self, mandate):
        right, = mandate["permissions"]
        binding = (mandate["service"], mandate["account"], mandate["provisioner"],
                   right["resource"], right["action"])
        return POWERS <= self.native.get(binding, frozenset())

    def enroll(self, name, trial, owner_route):
        # Evidence arrives separately from the verified owner and the provider.
        # This fixture has one fixed service, account, phase and installer per resource.
        check = dict(enrollment=name)
        self.log.append(check)
        if (owner_route is None or name in self.enrolled or name in self.blocked
                or owner_route != POLICY.get(name)):
            check.update(refused="missing or conflicting appointment")
            return False
        if not self.bound(name, trial):
            check.update(refused="unbound identity or procedure")
            return False
        path(POLICY, name)
        authority = uri("party", owner_route.authority)
        trial.mandate = dict(fixture("trust/mandate"),
            id=uri("mandate", name), authority=authority,
            owner=uri("party", "owner"), provisioner=uri("installer", owner_route.resource),
            approval="manual" if owner_route.authority == "owner" else "delegated",
            permissions=[dict(resource=uri("resource", owner_route.resource), action=owner_route.action)])
        if not self.installer_ready(trial.mandate):
            check.update(refused="unverified provider powers")
            return False
        trial.admission = dict(fixture("trust/admission"), id=uri("admission", name), authority=authority,
                               mandate=trial.mandate["id"], subject=trial.who["subject"])
        self.enrolled[name] = trial
        trial.send("register", record=trial.mandate)
        check.update(registered=trial.mandate["id"])
        return True

    def dispatch(self, name, trial, event):
        if event["op"] == "revoke":
            return self.backend(event)
        # Recheck dependencies before admission, decisions, install (resolve) and use.
        if self.enrolled.get(name) is not trial or name in self.blocked or not self.bound(name, trial):
            return False
        if event["op"] == "register":
            return event["record"] == trial.mandate and self.backend(event)
        if event["op"] == "admit" and event["record"] != trial.admission:
            return False
        if "request" in event and not equal(event["request"], trial.request):
            return False
        now = event.get("now", trial.now)
        if not self.installer_ready(trial.mandate):
            return False
        for parent in path(POLICY, name)[1:]:
            grant = self.grants.get(parent)
            if not grant or parent in self.blocked:
                return False
            upstream = self.enrolled[parent]
            if not self.installer_ready(upstream.mandate):
                return False
            check = dict(op="use", request=upstream.request, identity=upstream.who,
                         account="a", recipient=uri("subject", parent), handle=grant["handle"], now=now)
            live = self.backend(check)
            self.log.append(dict(dependency=parent, command=check, result=live))
            if not live:
                return False
        if event["op"] == "decide":
            limit = self.deadline(name)
            if event["outcome"] == "granted" and event["grant"]["expires_at"] > limit:
                return False
            observation = event.get("observation")
            expiry = observation.get("expires_at") if isinstance(observation, dict) else None
            if event["outcome"] == "verified" and type(expiry) is int and expiry > limit:
                # A shorter handle would leave excessive native access in place.
                event = dict(event, outcome="failed", reason="Native access outlives a dependency.")
        return self.backend(event)

    def deadline(self, name):
        trial = self.enrolled[name]
        limits = [trial.mandate["expires_at"], trial.admission["expires_at"]]
        limits.extend(self.grants[key]["expires_at"] for key in path(POLICY, name)[1:])
        return min(limits)

    def issue(self, name, native_expiry=155):
        route = POLICY[name]
        trial = self.propose(name, route.resource, route.action)
        assert self.enroll(name, trial, route)
        trial.send("admit", record=trial.admission)
        trial.begin()
        trial.install(expiry=min(native_expiry, self.deadline(name)))
        trial.verify()
        handle = f"handle-{name}"
        self.grants[name] = trial.grant(handle)["grant"]
        trial.use(handle=handle)
        return trial

    def withdraw(self, name, record="mandate"):
        """Stop all affected access before attempting any provider cleanup."""
        source = self.enrolled[name]
        source.send("revoke", id=getattr(source, record)["id"])
        affected = {key for key in self.enrolled if name in path(POLICY, key)}
        self.blocked.update(affected)
        for key in sorted(affected):
            trial = self.enrolled[key]
            if key != name:
                # The host withdraws local reliance. The other owners' mandates survive.
                trial.send("revoke", id=trial.admission["id"])
            if trial.installed:
                self.pending_cleanup.add(key)

    def recover(self, unavailable=()):
        for key in sorted(self.pending_cleanup, key=lambda k: -len(path(POLICY, k))):
            if key in unavailable:
                self.enrolled[key].effect("removal-unconfirmed")
                continue
            self.enrolled[key].cleanup()
            self.pending_cleanup.remove(key)


def bootstrap(base):
    d = Deployment(base)
    t = d.propose("directory", "teams", "read-membership")
    t.send("resolve", False)
    assert not d.enroll("directory", t, None)
    assert not d.enroll("directory", t, Route("directory", "teams", "read-membership"))
    installer = ("urn:example:service", "a", uri("installer", "teams"), uri("resource", "teams"),
                 "read-membership")
    for missing in sorted(POWERS):
        d.native[installer] = POWERS - {missing}
        assert not d.enroll("directory", t, POLICY["directory"])
    d.native[installer] = POWERS
    assert d.enroll("directory", t, POLICY["directory"])
    t.send("resolve", False)  # No admission yet.
    t.send("admit", record=t.admission)
    t.send("resolve")
    t.use(expected=False)
    assert not t.installed and not t.status
    t.decide("approved")
    t.use(expected=False)
    assert not t.installed
    # A separate appointment cannot replace the decision maker's missing
    # operational access. Defer disclosure until the first grant is live.
    dependent = d.propose("reviewer", "rules", "read-policy")
    assert d.enroll("reviewer", dependent, POLICY["reviewer"])
    dependent.send("admit", False, record=dependent.admission)
    assert not dependent.status and not dependent.installed
    t.decide("provisioning")
    t.install()
    t.verify()
    d.grants["directory"] = t.grant("directory-only")["grant"]
    t.use(handle="directory-only")
    dependent.send("admit", record=dependent.admission)
    dependent.send("resolve")
    dependent.use(handle="directory-only", expected=False)


def escalation(base):
    d = Deployment(base)
    t = d.propose("directory", "teams", "change-membership")
    assert not d.enroll("directory", t, POLICY["directory"])
    wrong = d.propose("directory", "rules", "read-policy")
    assert not d.enroll("reviewer", wrong, POLICY["reviewer"])
    other = d.propose("reviewer", "rules", "read-policy")
    assignment(other.request, principal="identity-directory",
               resource=uri("resource", "rules"), action="read-policy")
    assert not d.enroll("reviewer", other, POLICY["reviewer"])
    t = d.propose("directory", "teams", "read-membership")
    assert d.enroll("directory", t, POLICY["directory"])
    t.send("admit", record=t.admission)
    apply = parameters(t.request)["plan"]["apply"]
    apply[0]["parameters"]["action"] = "change-membership"
    t.decide("approved", False)
    apply[0]["parameters"]["action"] = "read-membership"
    apply.append(apply[0])
    t.decide("approved", False)
    assert not t.status and not t.installed


def operational_access(base):
    d = Deployment(base)
    first = d.issue("directory", 135)
    second = d.propose("reviewer", "rules", "read-policy")
    # The first grant does not appoint its holder as a decision maker.
    assert not d.enroll("reviewer", second, None)
    second.decide("approved", False)
    assert d.enroll("reviewer", second, POLICY["reviewer"])
    second.send("admit", record=second.admission)
    second.use(handle="handle-directory", expected=False)
    first.send("use", False, recipient=second.who["subject"], handle="handle-directory")
    second.begin()
    second.install(expiry=d.deadline("reviewer"))
    second.verify()
    second.grant("handle-reviewer", expiry=136, expected=False)
    result = second.grant("handle-reviewer")
    assert result["grant"]["expires_at"] == 135
    assert result["grant"]["permissions"] != d.grants["directory"]["permissions"]
    second.use(handle="handle-reviewer")
    # Both Subjects now hold live grants. Reject a substituted handle even here.
    second.use(handle="handle-directory", expected=False)
    second.now = 135
    second.use(handle="handle-reviewer", expected=False)


def invalid_chain(base, edges, limit, expected):
    policy = {key: Route(parent, "teams", "read-membership") for key, parent in edges.items()}
    try:
        path(policy, "a", limit)
    except ValueError as error:
        assert str(error) == expected
        base.log.append(dict(configuration=edges, refused=expected, max_edges=limit))
    else:
        raise AssertionError("Invalid delegation chain accepted")
    assert not base.status and not base.installed


def excess_expiry(base):
    d = Deployment(base)
    d.issue("directory", 135)
    t = d.propose("reviewer", "rules", "read-policy")
    assert d.enroll("reviewer", t, POLICY["reviewer"])
    t.send("admit", record=t.admission)
    t.begin()
    t.install(expiry=150)  # Simulate an installer exceeding the upstream limit.
    t.verify(expected="failed")
    t.use(expected=False)
    t.cleanup()


def branch(base):
    d = Deployment(base)
    parent = d.issue("directory")
    reviewer = d.issue("reviewer")
    report = d.issue("report")
    audit = d.issue("audit")
    # The backend sees a withdrawal before the host's local cleanup pass.
    reviewer.send("revoke", id=reviewer.admission["id"])
    report.use(handle="handle-report", expected=False)
    d.withdraw("reviewer", "admission")
    assert d.pending_cleanup == {"reviewer", "report"}
    d.recover()
    parent.use(handle="handle-directory")
    audit.use(handle="handle-audit")
    assert parent.installed and audit.installed


def cascade(base, source):
    d = Deployment(base)
    directory = d.issue("directory", 135)
    reviewer = d.issue("reviewer")
    report = d.issue("report")
    archive = d.issue("archive")
    assert d.grants["report"]["expires_at"] == 135
    # Observe the backend withdrawal before a local block could mask a stale grant.
    directory.send("revoke", id=getattr(directory, source)["id"])
    directory.use(handle="handle-directory", expected=False)
    report.use(handle="handle-report", expected=False)
    archive.use(handle="handle-archive")
    d.withdraw("directory", source)
    assert d.pending_cleanup == {"directory", "reviewer", "report"}
    for key, trial in (("directory", directory), ("reviewer", reviewer), ("report", report)):
        trial.use(handle=f"handle-{key}", expected=False)
        assert trial.installed  # Native cleanup is still outstanding.
    archive.use(handle="handle-archive")
    d.recover(unavailable={"report"})
    assert d.pending_cleanup == {"report"} and report.installed
    report.use(handle="handle-report", expected=False)
    d.recover()
    assert not d.pending_cleanup
    assert not any(t.installed for t in (directory, reviewer, report))
    archive.use(handle="handle-archive")
    assert archive.installed
    directory.send("register", False, record=directory.mandate)


def interrupted(base):
    d = Deployment(base)
    d.issue("directory")
    t = d.propose("reviewer", "rules", "read-policy")
    assert d.enroll("reviewer", t, POLICY["reviewer"])
    t.send("admit", record=t.admission)
    t.begin()
    t.install()
    d.withdraw("directory")
    t.verify(expected=False)
    assert t.status[t.key] == "provisioning"
    d.recover()
    assert not t.installed


def cases():
    yield "authority-bootstrap", bootstrap, ()
    yield "authority-scope", escalation, ()
    yield "authority-access", operational_access, ()
    yield "authority-native-expiry", excess_expiry, ()
    yield "authority-branch", branch, ()
    for name, edges, limit, error in (
        ("self", {"a": "a"}, 3, "cycle"),
        ("mutual", {"a": "b", "b": "a"}, 3, "cycle"),
        ("indirect", {"a": "b", "b": "c", "c": "a"}, 3, "cycle"),
        ("unrooted", {"a": "missing"}, 3, "unrooted"),
        ("depth", {"a": "b", "b": "c", "c": "owner"}, 2, "depth"),
    ):
        yield f"authority-{name}", invalid_chain, (edges, limit, error)
    for source in ("mandate", "admission"):
        yield f"authority-revoke-{source}", cascade, (source,)
    yield "authority-interrupted", interrupted, ()


if __name__ == "__main__":
    main(cases)
