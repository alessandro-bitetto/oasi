"""Portable offline journeys. Only the access messages and records are OASI."""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "interop"))
from run import Trial, assignment, creation_plan, method, parameters


@dataclass(frozen=True)
class Journey:
    dialogue: str
    target: int | None
    outcome: str
    purpose: str


# The expected target is an independent test oracle, never the source of the
# host's proposal. Indices refer to the two alternatives in the user's task.
JOURNEYS = {
    "known": Journey("known", 0, "used", "Use a previously established target without prompting"),
    "manual": Journey("first", 0, "used", "Owner reviews and installs the first choice"),
    "installer": Journey("second", 1, "used", "Owner decides, delegated installer applies"),
    "operator": Journey("follow-up", 1, "used", "Delegated review and manual installation after two questions"),
    "correct": Journey("correction", 1, "used", "Replace an unlisted answer and resume"),
    "replay": Journey("replay", 0, "used", "Retry a question and answer without repeating the operation"),
    "change": Journey("change", 1, "used", "Rebuild dependent steps for a changed target"),
    "late-reply": Journey("stale-answer", 1, "used", "Reject the previous answer at the second step and recover"),
    "setup": Journey("setup", 1, "used", "Keep setup inactive until separate enrollment and admission"),
    "pending": Journey("first", 0, "used", "Wait through two review updates before approval"),
    "install-retry": Journey("second", 1, "used", "Reconcile a repeated assignment without installing twice"),
    "grant-retry": Journey("first", 0, "used", "Recover a lost grant response without extending its expiry"),
    "actor": Journey("second", 1, "used", "Reject the designer before allowing the Subject"),
    "release": Journey("first", 0, "used", "Block a changed artifact release, then restore the pinned one"),
    "shorter": Journey("second", 1, "used", "Accept a shorter provider lifetime and cap the grant"),
    "handle": Journey("first", 0, "used", "Reject a handle from a different operation"),
    "revised": Journey("change", 1, "used", "Supersede a reviewed proposal and obtain fresh approval"),
    "generated": Journey("second", 1, "used", "Recover a created principal by confirmed native ID"),
    "early": Journey("known", 0, "used", "Attempt use between each decision and wait for the grant"),
    "inspect": Journey("follow-up", 1, "used", "Obtain and retire separate build access before use"),
    "cancel": Journey("cancel", None, "cancelled", "Cancel the outstanding choice"),
    "decline": Journey("decline", None, "declined", "Refuse to disclose the requested fact"),
    "stale-plan": Journey("change", 1, "stale-plan", "Block the previous assignment even under a broad mandate"),
    "denied": Journey("first", 0, "denied", "Respect a refusal even under another request ID"),
    "unadmitted": Journey("setup", 1, "unadmitted", "An owner mandate alone cannot admit this Subject"),
    "recipient": Journey("second", 1, "verification-failed", "Detect native delivery to the wrong principal"),
    "excess": Journey("first", 0, "verification-failed", "Detect inherited access to the other target"),
    "overlong": Journey("follow-up", 1, "verification-failed", "Detect native rights outliving the mandate"),
    "owner-revoked": Journey("first", 0, "revoked", "Withdraw the mandate after grant"),
    "admission-revoked": Journey("second", 1, "revoked", "Withdraw the admission after grant"),
    "expired": Journey("known", 0, "expired", "Try to use the grant exactly at expiry"),
    "drift": Journey("second", 1, "drift", "Recheck live rights after native access changes"),
}


def permission(slug, task, target):
    return dict(resource=f"urn:example:{slug}:{target}", action=task.action)


def matches(request, right, goal, principal):
    """Check the final choice against independent inputs before sharing a plan."""
    params = parameters(request)
    steps = params["plan"]
    apply = steps["apply"][-1]["parameters"]
    return (request["goal"] == goal and method(request)["requires"] == [right]
            and all(apply.get(k) == v for k, v in right.items())
            and params["principal"] == apply["principal"] == principal
            and steps["verify"][0]["parameters"]["principal"] == principal)


def inspect(t, right):
    """Bounded synthetic label lookup. The build consumer is the actor."""
    build = Trial(t.host, "build")
    build.log = t.log
    build.mandate["service"] = build.request["service"] = t.request["service"]
    build.request.update(id="inspect-" + t.request["id"], goal="Read the target label")
    build.admission["subject"] = build.request["subject"] = build.who["subject"] = t.who["subject"]
    build.mandate["id"] = build.admission["mandate"] = "urn:example:mandate:inspection"
    build.admission["id"] = "urn:example:admission:inspection"
    resource = right["resource"]
    assignment(build.request, action="read-label", resource=resource)
    instruction = parameters(build.request)["plan"]["inspect"]
    instruction["parameters"]["resource"] = resource
    instruction["manual"]["where"] = f"Account a > Resources > {resource} > Properties"
    build.mandate["permissions"] = [dict(resource=resource, action="read-label")]
    build.enroll()
    build.begin()
    build.install(expiry=101)
    build.verify()
    build.grant("temporary")
    build.use("subject", "temporary", False)
    build.use("actor", "temporary")
    build.effect("inspect", **instruction["parameters"])
    build.cleanup()
    build.effect("release", field="label", recipient=build.who["actor"])
    build.send("revoke", id=build.admission["id"])
    build.use("actor", "temporary", False)
    t.request["integration"]["evidence"].append(build.request["id"])
    t.use(handle="temporary", expected=False)


def configure(t, slug, task, path, selected, ttl):
    t.request["service"] = t.mandate["service"] = f"urn:example:service:{slug}"
    t.admission["subject"] = t.who["subject"] = t.request["subject"] = f"urn:example:subject:{slug}"
    # Existing owner appointments cover both alternatives. New appointments
    # in the setup journeys cover only the selected destination.
    scope = (selected,) if path in ("setup", "unadmitted") else task.targets
    t.mandate["permissions"] = [permission(slug, task, x) for x in scope]
    if path in ("manual", "installer", "setup"):
        t.mandate["approval"] = "manual"
        t.mandate["authority"] = t.admission["authority"] = t.mandate["owner"]
    if path in ("manual", "operator"):
        t.mandate.update(provisioning="manual", provisioner=t.mandate["owner"])
    if path == "overlong":
        t.mandate["expires_at"] = 125

    t.request.update(id=f"use-{slug}-{path}", goal=task.goal.format(target=selected))
    intended = permission(slug, task, selected)
    principal = "p" if path == "generated" else "runtime"
    assignment(t.request, **intended, principal=principal)
    parameters(t.request)["ttl_seconds"] = ttl
    if path == "generated":
        creation_plan(t.request)
    if path == "stale-plan":
        # A stale native step can coexist with a correct summary and requires list.
        parameters(t.request)["plan"]["apply"][-1]["parameters"].update(
            permission(slug, task, task.targets[0]))
    return intended, principal


def submit(t, path, task, selected, right, principal):
    if not matches(t.request, right, task.goal.format(target=selected), principal):
        t.log.append(dict(local="blocked-before-review", proposal=deepcopy(t.request)))
        return "stale-plan"
    if path == "inspect":
        inspect(t, right)
    if path == "setup":
        t.decide("approved", False)
    t.send("register", record=t.mandate)
    if path in ("setup", "unadmitted"):
        t.decide("approved", False)
        t.use(expected=False)
        if path == "unadmitted":
            return "unadmitted"
    t.send("admit", record=t.admission)
    if path == "denied":
        t.decide("denied", reason="Owner refused the task.")
        t.request["id"] += "-retry"
        t.decide("approved", False)
        t.use(expected=False)
        return "denied"
    if path == "pending":
        for reason in ("Waiting for a reviewer.", "Checking the assignment."):
            t.decide("pending", reason=reason)
            t.use(expected=False)
            t.now += 1
    if path == "revised":
        # The original proposal was reviewed with a different lifetime.
        t.decide("pending", reason="Shorten the lifetime.")
        parameters(t.request)["ttl_seconds"] = 50
        t.decide("approved", False)
        t.request["revision"] += 1
        t.decide("provisioning", False)
    return None


def provision(t, path):
    t.decide("approved")
    if path == "early":
        t.use(expected=False)
    t.decide("provisioning")
    if path == "generated":
        t.create()
        row = t.changes[t.key]
        t.reconcile([row])
        t.reconcile([row])
    expiry = min(150, t.now + parameters(t.request)["ttl_seconds"])
    if path == "shorter":
        expiry = 125
    t.install(expiry=expiry)
    if path == "early":
        t.use(expected=False)
    if path == "install-retry":
        t.decide("provisioning")
        t.install(expiry=expiry)
    if path == "recipient":
        t.installed["recipient"] = "unrelated"
    if path == "excess":
        t.installed["permissions"].append(deepcopy(t.mandate["permissions"][1]))
    if path in ("recipient", "excess", "overlong"):
        t.verify(expected="failed")
        attempted = dict(handle="one", expires_at=120, permissions=method(t.request)["requires"])
        t.decide("granted", False, grant=attempted)
        t.use(expected=False)
        return None
    t.verify()
    if path == "early":
        t.use(expected=False)
    if path == "shorter":
        t.grant(expiry=150, expected=False)
    decision = t.grant()
    if path == "grant-retry":
        t.now += 10
        assert t.grant() == decision
    return decision["grant"]


def consume(t, path, grant, right, principal, task, sandbox):
    if path == "actor":
        t.use("actor", expected=False)
    if path == "release":
        original = t.who["release"]
        t.who["release"] += "-edited"
        t.use(expected=False)
        t.who["release"] = original
    if path == "handle":
        t.use(handle="other", expected=False)
    if path in ("owner-revoked", "admission-revoked"):
        record = t.mandate if path == "owner-revoked" else t.admission
        t.send("revoke", id=record["id"])
        t.use(expected=False)
        return "revoked", None
    if path == "expired":
        t.now = grant["expires_at"]
        t.use(expected=False)
        return "expired", None
    if path == "drift":
        t.installed["permissions"] = []
    t.use(handle=grant["handle"])
    # Host-side live check after handle resolution and before the operation.
    recipient = t.changes[t.key]["principal_id"] if t.key in t.changes else principal
    if not (t.installed["recipient"] == recipient and t.now < grant["expires_at"] <= t.installed["expires_at"]
            and t.installed["permissions"] == grant["permissions"] == [right]):
        return "drift", None
    # Dispatch from the grant, not from the scenario's expected target.
    resource = grant["permissions"][0]["resource"]
    target = resource.rsplit(":", 1)[-1]
    result = sandbox.perform(target)
    t.effect("operate", resource=resource, action=right["action"], result=result)
    return "used", result


def access(backend, slug, task, path, selected, ttl, sandbox):
    t = Trial(backend)
    right, principal = configure(t, slug, task, path, selected, ttl)
    stop = submit(t, path, task, selected, right, principal)
    if stop:
        return stop, None, t.log
    grant = provision(t, path)
    if grant is None:
        outcome, result = "verification-failed", None
    else:
        outcome, result = consume(t, path, grant, right, principal, task, sandbox)
    t.cleanup()
    assert not t.installed and not t.changes
    return outcome, result, t.log
