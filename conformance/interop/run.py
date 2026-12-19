"""Run the same synthetic provisioning cases against two isolated hosts."""
import argparse
from copy import deepcopy
from itertools import product
import json
from pathlib import Path
import subprocess

from host import Host, MESSAGES, ROOT, equal, fixture


def method(request):
    return request["integration"]["method"]


def parameters(request):
    return method(request)["parameters"]


def assignment(request, *, action="right", resource="urn:example:resource", principal="p"):
    """Adapt the example provider's assignment and operator instructions together."""
    params = parameters(request)
    params["principal"] = principal
    plan = params["plan"]
    step = plan["apply"][0]
    step["parameters"].update(action=action, resource=resource, principal=principal)
    plan["verify"][0]["parameters"]["principal"] = principal
    method(request)["requires"] = [dict(resource=resource, action=action)]
    for name in ("review", "apply", "verify", "revoke"):
        manual = plan[name][0]["manual"]
        for field, text in manual.items():
            manual[field] = (text.replace("urn:example:resource", resource)
                             .replace(" right ", f" {action} ")
                             .replace(" p ", f" {principal} ").replace(" p.", f" {principal}."))


def creation_plan(request):
    """The provider assigns the opaque identity ID. Only a public reference is retained."""
    plan = parameters(request)["plan"]
    plan["review"][0]["manual"].update(
        instruction="Check that p is unused and creation and removal are authorized in account a.",
        expected="The name is free and the operator can create, verify and remove p and its rights.")
    plan["apply"].insert(0, dict(operation="Create principal and key",
        reference="urn:example:reference#create", parameters=dict(name="p"),
        manual=dict(where="Account a > Principals > New",
                    instruction="Create p with one key bound to this Subject. Record principal_id and key_id.",
                    expected="One new p with no rights. Stop on a name or Subject mismatch.")))
    plan["apply"][1]["parameters"]["principal_id"] = "principal_id returned by Create principal and key"
    plan["apply"][1]["manual"]["instruction"] += " Check p against the returned principal_id first."
    plan["revoke"].append(dict(operation="Remove principal and key",
        reference="urn:example:reference#remove",
        parameters=dict(principal_id="principal_id returned by Create principal and key",
                        key_id="key_id returned by Create principal and key"),
        manual=dict(where="Account a > Principals",
                    instruction="Remove only the recorded key and newly created principal.",
                    expected="Both IDs are absent. Report unconfirmed removal.")))


class Trial:
    """One host, one provider simulator and a clock in Unix seconds."""
    def __init__(self, host, phase="use"):
        self.host = host
        self.messages = MESSAGES
        self.request = fixture(f"plan-{phase}")
        self.mandate = dict(fixture("trust/mandate"), phase=phase)
        self.admission = fixture("trust/admission")
        self.who = {k: self.admission[k] for k in ("issuer", "namespace", "actor", "subject")}
        self.who["release"] = "urn:example:release:1"
        self.now = 100
        self.log = []
        self.changes = {}
        self.installed = {}
        self.started = set()
        self.status = {}

    def send(self, op, expected=True, **fields):
        if op in ("resolve", "decide", "use"):
            fields.update(request=self.request, identity=self.who, account="a", now=self.now)
        command = deepcopy(dict(op=op, **fields))
        result = self.host(command)
        self.log.append(dict(command=command, result=result))
        if isinstance(result, dict):
            self.messages.validate(result)
            self.status[self.key] = result["status"]
        actual = result["status"] if isinstance(result, dict) else result
        assert actual == expected, (op, fields.get("outcome"), expected, result)
        return result

    @property
    def key(self):
        return self.request["id"], self.request["revision"]

    def decide(self, outcome, expected=None, **fields):
        return self.send("decide", outcome if expected is None else expected, outcome=outcome, **fields)

    def enroll(self):
        self.send("register", record=self.mandate)
        self.send("admit", record=self.admission)

    def replace(self, **changes):
        self.mandate = dict(self.mandate, id=self.mandate["id"] + "-new", **changes)
        self.admission = dict(self.admission, id=self.admission["id"] + "-new",
                              authority=self.mandate["authority"], mandate=self.mandate["id"])
        self.enroll()

    def effect(self, event, **details):
        self.log.append(dict(effect=event, at=self.now, request=self.request["id"],
                             revision=self.request["revision"], **deepcopy(details)))

    def begin(self):
        self.decide("approved")
        self.decide("provisioning")

    def create(self):
        # Simulate the provider commit independently of the caller receiving a reply.
        self.send("resolve")
        assert self.status[self.key] == "provisioning" and self.key not in self.changes
        row = dict(name="p", principal_id="identity-7", key_id="key-6",
                   service=self.request["service"], account="a", request=self.request["id"],
                   revision=self.request["revision"], subject=self.who["subject"], phase=self.request["phase"])
        self.changes[self.key] = row
        self.effect("create", record=row)

    def reconcile(self, rows, expected="provisioning"):
        # Both decision hosts receive all lookup results before installation.
        self.effect("lookup", rows=rows)
        return self.decide("provisioning", expected, creations=rows)

    def install(self, expiry=150):
        self.send("resolve")
        assert self.status[self.key] == "provisioning"
        if self.key in self.started:
            self.effect("reuse-assignment")
            return
        self.started.add(self.key)
        assert not self.installed
        # The provider reads the approved native assignment, not method.requires.
        inputs = parameters(self.request)["plan"]["apply"][-1]["parameters"]
        recipient = self.changes[self.key]["principal_id"] if "principal_id" in inputs else inputs["principal"]
        self.installed = dict(recipient=recipient, expires_at=expiry,
                              permissions=[{k: inputs[k] for k in ("resource", "action")}])
        self.effect("assign", **self.installed)

    def verify(self, expected="verified", *, observation=None):
        observed = self.installed if observation is None else observation
        self.effect("observe", **observed)
        return self.decide("verified", expected, observation=observed)

    def grant(self, handle="one", expiry=None, expected="granted"):
        grant = dict(handle=handle, permissions=self.installed["permissions"],
                     expires_at=self.installed["expires_at"] if expiry is None else expiry)
        return self.decide("granted", expected, grant=grant)

    def use(self, role="subject", handle="one", expected=True):
        self.send("use", expected, handle=handle, recipient=self.who[role])

    def finish(self, handle="one"):
        self.install()
        self.verify()
        self.grant(handle)
        self.use(handle=handle)

    def suspend(self):
        # The service will not remove this access itself. The host destroys the
        # only copy of the credential and asks the service's operator to delete it.
        recipient = self.installed["recipient"]
        self.effect("destroy-credential", recipient=recipient)
        self.effect("request-removal", recipient=recipient, confirmed=False)

    def cleanup(self):
        if self.installed:
            self.effect("remove", recipient=self.installed["recipient"])
            self.installed.clear()
        change = self.changes.pop(self.key, None)
        if change:
            self.effect("delete", record=change)
        assert not self.installed and not self.changes
        self.effect("check-removal")


def modes(t, approval, provisioning):
    m = t.mandate
    m.update(approval=approval, provisioning=provisioning)
    if approval == "manual":
        m["authority"] = t.admission["authority"] = m["owner"]
    if provisioning == "manual":
        m["provisioner"] = m["owner"]
    t.decide("approved", False)
    t.send("register", record=m)
    t.decide("approved", False)
    t.send("admit", False, record=dict(t.admission, actor=t.who["subject"]))
    t.send("admit", record=t.admission)
    t.begin()
    t.finish()
    t.now = 150
    t.use(expected=False)


def presentation(t):
    t.enroll()
    selected = method(t.request).pop("authentication")
    t.decide("approved", False)
    method(t.request)["authentication"] = {"method": "unsupported"}
    t.decide("approved", False)
    method(t.request)["authentication"] = selected
    first = t.decide("approved")
    t.now = 120
    # A local label was edited. The immutable request is unchanged.
    assert first == t.decide("approved")
    t.decide("verified", False, observation=dict(recipient="p", permissions=[], expires_at=145))
    t.decide("provisioning")
    t.install(expiry=145)
    t.decide("provisioning")
    t.install()
    original = t.request
    t.request = deepcopy(original)
    parameters(t.request)["plan"]["apply"][0]["manual"]["instruction"] += " Change the recipient."
    t.send("resolve", False)
    t.request = original
    t.verify()
    t.grant(expiry=151, expected=False)
    t.grant(expiry=161, expected=False)
    assert t.grant() == t.grant()
    method(t.request)["authentication"] = {"method": "http.basic"}
    t.use(expected=False)
    method(t.request)["authentication"] = selected
    t.use()
    t.now = 145
    t.use(expected=False)
    assert sum(row.get("effect") == "assign" for row in t.log) == 1


def feedback(t):
    revised = deepcopy(t.request)
    revised["revision"] += 1
    assignment(revised, action="read-label")
    rights = method(revised)["requires"]
    t.mandate["permissions"].extend(rights)
    t.enroll()
    guide = parameters(t.request)["plan"]["apply"][0]
    manual = guide.pop("manual")
    t.send("resolve", False)
    guide["manual"] = manual
    t.decide("pending", reason="Confirm the purpose.")
    t.decide("pending", reason="Waiting for the reviewer.")
    offer = t.decide("offered", reason="Only the label can be read.", permissions=rights)
    assert offer == t.decide("approved", "offered")
    t.request = revised
    t.decide("provisioning", False)
    t.begin()
    t.finish()


def refusal(t):
    t.enroll()
    t.decide("denied", reason="Owner refused this access.")
    t.send("revoke", id=t.mandate["id"])
    t.replace(approval="manual", provisioning="manual",
              authority=t.mandate["owner"], provisioner=t.mandate["owner"])
    t.request["id"] = "retry"
    t.decide("approved", False)
    assert not t.installed


def replacement(t):
    t.enroll()
    t.begin()
    t.install()
    for field in ("actor", "subject", "release"):
        original = t.who[field]
        t.who[field] += "-other"
        if field != "release":
            t.send("admit", record={**t.admission, "id": t.admission["id"] + field, field: t.who[field]})
        t.request["subject"] = t.who["subject"]
        t.send("resolve", False)
        t.request["revision"] += 1
        t.send("resolve", False)
        t.request["revision"] -= 1
        t.who[field] = original
        t.request["subject"] = t.who["subject"]
    t.send("revoke", id=t.mandate["id"])
    t.verify(expected=False)
    t.cleanup()
    t.replace(provisioner="urn:example:other-installer")
    t.send("resolve", False)
    t.request["revision"] += 1
    t.decide("provisioning", False)
    t.begin()
    t.finish()
    t.send("revoke", id=t.mandate["id"])
    t.use(expected=False)
    t.cleanup()


def check_failure(t, result, *, grant_expiry=145):
    assert result["status"] == "failed" and result["reason"] and "grant" not in result
    candidate = dict(handle="one", permissions=method(t.request)["requires"], expires_at=grant_expiry)
    t.decide("granted", False, grant=candidate)
    t.use(expected=False)
    t.cleanup()


WRONG_CREATION = {
    "mismatch": {"name": "other"}, "request": {"request": "plan-other"},
    "revision": {"revision": 2}, "service": {"service": "urn:example:other"},
    "account": {"account": "b"}, "subject": {"subject": "urn:example:other"},
    "phase": {"phase": "build"}, "blank-id": {"principal_id": " "},
}


def generated(t, mode):
    creation_plan(t.request)
    t.enroll()
    t.begin()
    t.create()
    if mode == "interrupted":
        # The installer lost the creation reply. The host retained the
        # original approval and the provider can look up the exact change.
        t.effect("installer-stopped")
        t.now = 120
        t.decide("provisioning")
    row = t.changes[t.key]
    if mode in WRONG_CREATION:
        rows = [dict(row, **WRONG_CREATION[mode])]
    elif mode == "absent":
        rows = []
    elif mode == "ambiguous":
        rows = [row, dict(row, principal_id="identity-8")]
    elif mode == "rebound":
        t.reconcile([row])
        rows = [dict(row, principal_id="identity-8")]
    else:
        rows = [row]
    if mode not in ("matching", "interrupted"):
        check_failure(t, t.reconcile(rows, expected="failed"))
        assert not t.started
        return
    first = t.reconcile(rows)
    assert first == t.reconcile(rows)
    assert sum(entry.get("effect") == "create" for entry in t.log) == 1
    t.install(expiry=160)
    t.verify()
    if mode == "interrupted":
        t.grant(expiry=161, expected=False)
    t.grant()
    t.use()
    t.now = 160
    t.use(expected=False)
    t.cleanup()


def verification(t, cause):
    if cause.startswith("generated-"):
        creation_plan(t.request)
    t.enroll()
    t.begin()
    if cause.startswith("generated-"):
        t.create()
        if cause != "generated-unbound":
            t.reconcile([t.changes[t.key]])
    t.install(expiry={"expiry": None, "excess": 161}.get(cause, 150))
    observed = deepcopy(t.installed)
    if cause == "inherited":
        observed["permissions"].append(dict(resource="urn:example:resource", action="admin"))
    elif cause == "missing":
        t.effect("observation-unavailable")
        check_failure(t, t.decide("verified", "failed"))
        return
    elif cause == "unknown-field":
        observed["additional_recipient"] = "other"
    elif cause == "missing-recipient":
        del observed["recipient"]
    elif cause == "wrong-recipient":
        observed["recipient"] = t.who["subject"]
    elif cause == "generated-name":
        observed["recipient"] = parameters(t.request)["principal"]
    elif cause == "generated-other":
        observed["recipient"] = "identity-8"
    check_failure(t, t.verify(expected="failed", observation=observed))


def trust_expiry(t, source):
    # The plan runs to 160, but the live trust relationship ends at 130.
    record = {"mandate": t.mandate, "admission": t.admission}[source]
    record["expires_at"] = 130
    t.enroll()
    t.begin()
    t.install(expiry=150)
    result = t.verify(expected="failed")
    assert result["reason"] == "Provider expiry exceeds approval."
    check_failure(t, result, grant_expiry=120)


def inspection(t):
    t.enroll()
    t.begin()
    t.install(expiry=101)
    t.verify()
    t.grant("temporary")
    t.use("subject", "temporary", False)
    t.use("actor", "temporary")
    step = parameters(t.request)["plan"]["inspect"]
    t.effect("inspect", **step["parameters"])
    t.cleanup()
    t.effect("release", field="label", recipient=t.who["actor"])
    t.send("revoke", id=t.admission["id"])
    t.use("actor", "temporary", False)
    prior = t.request["id"]
    t.request = fixture("plan-use")
    assignment(t.request, principal="runtime")
    t.request["integration"]["evidence"].append(prior)
    t.replace(phase="use")
    t.use("subject", "temporary", False)
    t.begin()
    t.finish("runtime")
    t.use("actor", "runtime", False)


def anonymous(t):
    # Anonymous at the destination. The only assignment is at a local
    # egress service that can enforce access to exactly one registered route.
    t.request["service"] = t.mandate["service"] = "urn:example:egress"
    assignment(t.request, resource="urn:example:route:public-label", action="GET")
    t.mandate["permissions"] = method(t.request)["requires"]
    t.enroll()
    local = t.request
    t.log.append(dict(destination="https://public.example/label", remote_identity=None))
    t.request = deepcopy(local)
    parameters(t.request).pop("principal")
    t.send("resolve", False)
    t.request = deepcopy(local)
    method(t.request)["requires"] = []
    t.send("resolve", False)
    t.request = local
    t.begin()
    t.finish()
    assert t.installed["permissions"] == [dict(resource="urn:example:route:public-label", action="GET")]
    t.request = deepcopy(local)
    assignment(t.request, resource="urn:example:route:another", action="GET")
    t.use(expected=False)


HOSTED = dict(expiry="host", verification="host", removal="host")
REFUSED = {
    "probe-failed": (HOSTED, dict(tested=False), "A verification probe did not pass."),
    "probe-untyped": (HOSTED, dict(tested="passed"), "Incomplete or unknown provider observation."),
    "probe-unreported": (HOSTED, {}, "Incomplete or unknown provider observation."),
    "probe-and-rights": (HOSTED, dict(tested=True, permissions=[]), "Incomplete or unknown provider observation."),
    "excess-observed": (HOSTED, dict(permissions=[dict(resource="urn:example:resource", action="admin")]),
                        "Effective permissions differ from the approved scope."),
    # Each guarantee is placed separately. A probe says nothing about expiry.
    "service-expiry": (dict(HOSTED, expiry="service"), dict(tested=True), "No enforceable provider expiry."),
    "service-view": (dict(HOSTED, verification="service"), dict(tested=True),
                     "Incomplete or unknown provider observation."),
    # A plan without the declaration keeps the strict rule.
    "undeclared": (None, dict(tested=True), "Incomplete or unknown provider observation."),
}


def place(t, placed, accepted=None):
    if placed:
        parameters(t.request)["enforcement"] = dict(placed)
        # The owner lets the delegated Authority accept what this plan leaves to the host.
        listed = [name for name, party in placed.items() if party == "host"] if accepted is None else accepted
        if listed:
            t.mandate["host_enforced"] = listed
    t.enroll()
    t.begin()


def hosted(t, evidence):
    """The service issues one credential that never ends and shows no effective access."""
    place(t, HOSTED)
    t.install(expiry=None)
    probe = dict(recipient=t.installed["recipient"], expires_at=None)
    probe.update(tested=True) if evidence == "tested" else probe.update(permissions=t.installed["permissions"])
    first = t.verify(observation=probe)
    assert first == t.verify(observation=probe)
    # Nothing at the service ends this access, so the host ends use at the approved deadline.
    t.grant(expiry=161, expected=False)
    t.grant(expiry=160)
    t.use()
    t.now = 160
    t.use(expected=False)
    t.suspend()
    assert t.installed["expires_at"] is None


def outlasting(t, provider_expiry, limit):
    """The service shows effective access but its shortest credential may outlast the approval."""
    place(t, dict(HOSTED, verification="service"))
    t.install(expiry=provider_expiry)
    t.verify()
    t.grant(expiry=limit + 1, expected=False)
    t.grant(expiry=limit)
    t.use()
    t.now = limit
    t.use(expected=False)
    t.suspend()


def acceptance(t, approval, listed):
    """Only the owner can let a delegate accept a weaker guarantee for a service and account."""
    if approval == "manual":
        t.mandate.update(approval="manual", authority=t.mandate["owner"])
        t.admission["authority"] = t.mandate["owner"]
    if approval == "manual" or set(listed) == set(HOSTED):
        # An operator who decides this request directly sees the declaration.
        place(t, HOSTED, listed)
        t.install(expiry=None)
        t.verify(observation=dict(recipient=t.installed["recipient"], tested=True, expires_at=None))
        t.grant(expiry=160)
        t.use()
        t.suspend()
        return
    parameters(t.request)["enforcement"] = dict(HOSTED)
    if listed:
        t.mandate["host_enforced"] = listed
    t.enroll()
    # No mandate covers the request, so there is no review and not even a refusal.
    t.send("resolve", False)
    for outcome in ("pending", "approved", "denied"):
        t.decide(outcome, False, reason="No decision is possible.")
    assert not t.installed and not t.status


def unverified(t, cause):
    placed, evidence, reason = REFUSED[cause]
    place(t, placed)
    # Where a guarantee is left to the host, the service's credential never ends.
    t.install(expiry=None if placed else 150)
    probe = dict(recipient=t.installed["recipient"], expires_at=t.installed["expires_at"], **evidence)
    result = t.verify(expected="failed", observation=probe)
    assert result["reason"] == reason and "grant" not in result
    candidate = dict(handle="one", permissions=method(t.request)["requires"], expires_at=145)
    t.decide("granted", False, grant=candidate)
    t.use(expected=False)
    t.suspend() if placed and placed["removal"] == "host" else t.cleanup()


def cases():
    for approval, provisioning in product(("manual", "delegated"), repeat=2):
        yield f"01-{approval}-{provisioning}", modes, (approval, provisioning)
    yield "02-display", presentation, ()
    yield "03-feedback", feedback, ()
    yield "04-denial", refusal, ()
    yield "05-replacement", replacement, ()
    for mode in ("matching", *WRONG_CREATION, "absent", "ambiguous", "rebound"):
        yield f"06-{mode}", generated, (mode,)
    for cause in ("inherited", "expiry", "excess", "missing", "unknown-field", "missing-recipient",
                  "wrong-recipient", "generated-name", "generated-other", "generated-unbound"):
        yield f"07-{cause}", verification, (cause,)
    for source in ("mandate", "admission"):
        yield f"07-{source}-expiry", trust_expiry, (source,)
    yield "08-interrupted", generated, ("interrupted",)
    yield "09-inspection", inspection, ()
    yield "10-anonymous", anonymous, ()
    for evidence in ("tested", "observed"):
        yield f"11-{evidence}", hosted, (evidence,)
    yield "11-outlasting", outlasting, (500, 160)
    yield "11-ends-first", outlasting, (130, 130)
    for cause in REFUSED:
        yield f"11-{cause}", unverified, (cause,)
    yield "11-unaccepted", acceptance, ("delegated", [])
    yield "11-partly-accepted", acceptance, ("delegated", ["expiry", "verification"])
    yield "11-any-order", acceptance, ("delegated", ["removal", "expiry", "verification"])
    yield "11-direct-owner", acceptance, ("manual", [])


def exercise(host, scenario, args):
    trial = Trial(host, "build" if scenario == inspection else "use")
    scenario(trial, *args)
    return trial.log


def main(scenarios=cases):
    if not __debug__:
        raise SystemExit("Run without -O so conformance assertions are enabled.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trace", type=Path, help="Save full synthetic inputs and observations as JSON")
    parser.add_argument("--driver", type=Path, default=ROOT.parent / "target/debug/examples/interop")
    args = parser.parse_args()
    traces = {}
    driver = [args.driver]
    with subprocess.Popen(driver, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          text=True, encoding="utf-8") as process:
        def rust(command):
            print(json.dumps(command), file=process.stdin, flush=True)
            return json.loads(process.stdout.readline())

        for name, scenario, inputs in scenarios():
            print(f"{name:28}", end=" ", flush=True)
            assert rust(dict(op="reset")) is True
            records = exercise(rust, scenario, inputs)
            independent = exercise(Host(), scenario, inputs)
            assert equal(records, independent), f"{name}: hosts disagree"
            traces[name] = records
            decisions = [row["result"]["status"] for row in records if isinstance(row.get("result"), dict)]
            effects = [row["effect"] for row in records if "effect" in row]
            print(" ".join(decisions), "|", " ".join(effects) or "no effects")
        process.stdin.close()
        if process.wait(timeout=5):
            raise SystemExit("Rust driver failed")
    if args.trace:
        args.trace.write_text(json.dumps(traces, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"{len(traces)} traces matched across Rust and Python")


if __name__ == "__main__":
    main()
