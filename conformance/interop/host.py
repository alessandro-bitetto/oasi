"""Independent, in-memory decision host for the synthetic v1 exercises only.

The caller supplies authenticated records, identities, observations and time.
This deliberately supports just the finite inputs in run.py. The command
dictionaries belong to the test harness and are never protocol messages.
"""
import json
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource


ROOT = Path(__file__).resolve().parents[1]


def fixture(name):
    return json.loads((ROOT / f"{name}.json").read_text(encoding="utf-8"))


def equal(left, right):
    # Keep booleans, integers and floating-point values distinct at any depth.
    return json.dumps(left, sort_keys=True) == json.dumps(right, sort_keys=True)


schema = fixture("../schemas/oasi.schema")
formats = Draft202012Validator.FORMAT_CHECKER
MESSAGES = Draft202012Validator(schema, format_checker=formats)
RECORDS = Draft202012Validator(
    fixture("../schemas/trust.schema"), format_checker=formats,
    registry=Registry().with_resource(schema["$id"], Resource.from_contents(schema)),
)

# A plan without a declaration leaves every guarantee with the service.
SERVICE = dict(expiry="service", verification="service", removal="service")
INITIAL = {"pending", "denied", "offered", "approved"}
NEXT = {None: INITIAL, "pending": INITIAL, "approved": {"provisioning", "failed"},
        "provisioning": {"verified", "failed"}, "verified": {"granted", "failed"}}


def accepts(mandate, method):
    """A delegate may approve a guarantee left to the host only if the owner listed it."""
    placed = method["parameters"].get("enforcement", SERVICE)
    listed = mandate.get("host_enforced", ())
    return mandate["approval"] == "manual" or all(
        party == "service" or name in listed for name, party in placed.items())


def native_recipient(request, rows):
    """Resolve the recipient for the two procedures supported by this test provider."""
    params = request["integration"]["method"]["parameters"]
    plan, name = params["plan"], params["principal"]
    steps = plan["apply"]
    assignment = steps[-1].get("parameters", {})
    if (assignment.get("principal") != name
            or plan["verify"][0].get("parameters", {}).get("principal") != name):
        return None
    if len(steps) == 1 and "principal_id" not in assignment and rows is None:
        return name
    if (len(steps) != 2 or steps[0]["operation"] != "Create principal and key"
            or steps[0].get("parameters", {}).get("name") != name
            or assignment.get("principal_id") != "principal_id returned by Create principal and key"
            or not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict)):
        return None
    row = rows[0]
    principal_id, key_id = row.get("principal_id"), row.get("key_id")
    if not all(isinstance(value, str) and value.strip() for value in (principal_id, key_id)):
        return None
    binding = {k: request[k] for k in ("revision", "service", "subject", "phase")}
    binding.update(request=request["id"], account=params["account"], name=name,
                   principal_id=principal_id, key_id=key_id)
    if equal(row, binding):
        return principal_id


class Host:
    def __init__(self):
        self.messages = MESSAGES
        self.mandates = {}
        self.admissions = {}
        self.revoked = set()
        self.latest = {}
        self.denied = set()
        self.handles = set()

    def enroll(self, op, record):
        key = record["id"]
        kind = "mandate" if op == "register" else "admission"
        if (record["kind"] != kind or not RECORDS.is_valid(record)
                or key in self.mandates or key in self.admissions):
            return False
        if op == "register":
            self.mandates[key] = record
        else:
            m = self.mandates.get(record["mandate"])
            if (not m or m["id"] in self.revoked or m["authority"] != record["authority"]
                    or record["actor"] == record["subject"]):
                return False
            self.admissions[key] = record
        return True

    def routes(self, r, who, account, now):
        method = r["integration"]["method"]
        if (who["subject"] != r["subject"] or who["actor"] == who["subject"]
                or not who["release"] or method["parameters"]["account"] != account):
            return
        for a in self.admissions.values():
            m = self.mandates[a["mandate"]]
            if any(x["id"] in self.revoked or x["expires_at"] <= now for x in (a, m)):
                continue
            if (all(a[k] == who[k] for k in ("issuer", "namespace", "actor", "subject"))
                    and (m["account"], m["service"], m["phase"]) == (account, r["service"], r["phase"])
                    and all(any(equal(p, ceiling) for ceiling in m["permissions"]) for p in method["requires"])
                    and accepts(m, method)):
                yield a, m

    @staticmethod
    def expiry(stated, placed, limit):
        """When the approved plan leaves expiry to the host, the host ends use at the deadline."""
        late = stated is None or type(stated) is int and stated > limit
        return limit if placed["expiry"] == "host" and late else stated

    def __call__(self, event):
        op = event["op"]
        if op in ("register", "admit"):
            return self.enroll(op, event["record"])
        if op == "revoke":
            key = event["id"]
            if key not in self.mandates and key not in self.admissions:
                return False
            self.revoked.add(key)
            return True

        r, who, now = event["request"], event["identity"], event["now"]
        if not self.messages.is_valid(r) or r["kind"] != "request":
            return False
        routes = list(self.routes(r, who, event["account"], now))
        if len(routes) != 1:
            return False
        admission, mandate = routes[0]
        method = r["integration"]["method"]
        scope = {(r["subject"], r["service"], event["account"], r["phase"], p["resource"], p["action"])
                 for p in method["requires"]}
        previous = self.latest.get(r["id"])
        if previous:
            old = previous["request"]
            if previous["identity"] != who or r["revision"] < old["revision"]:
                return False
            if r["revision"] > old["revision"]:
                previous = None
            elif (not equal(r, old) or admission["id"] != previous["admission"]
                  or now >= previous["deadline"]):
                return False
        last = previous and previous.get("decision")
        status = last and last["status"]
        if scope & self.denied and status != "denied":
            return False
        if op == "resolve":
            return True
        if op == "use":
            consumer = who["actor" if r["phase"] == "build" else "subject"]
            return (status == "granted" and consumer == event["recipient"]
                    and last["grant"]["handle"] == event["handle"])
        if op != "decide":
            raise ValueError(op)
        outcome = event["outcome"]
        if outcome == "granted" and (not previous or
                event["grant"]["expires_at"] > previous.get("provider_expiry", 0)):
            return False
        if status not in NEXT:
            return last
        if not previous:
            previous = dict(request=r, identity=who, admission=admission["id"],
                            deadline=min(admission["expires_at"], mandate["expires_at"]))
            self.latest[r["id"]] = previous

        reason = event.get("reason")
        if outcome == "provisioning" and "creations" in event:
            rows = event["creations"]
            if (rows is None or native_recipient(r, rows) is None
                    or not equal(previous.get("creations", rows), rows)):
                outcome, reason = "failed", "Identity does not match the proposal."
        elif outcome == "verified":
            observation = event.get("observation")
            recipient = native_recipient(r, previous.get("creations"))
            placed = method["parameters"].get("enforcement", SERVICE)
            # Where the service shows no effective access, the host reports its own probes.
            evidence = ("permissions", "tested") if placed["verification"] == "host" else ("permissions",)
            limit = previous["deadline"]
            if (not isinstance(observation, dict)
                    or not any(observation.keys() == {"recipient", kind, "expires_at"} for kind in evidence)
                    or type(observation.get("tested", True)) is not bool):
                outcome, reason = "failed", "Incomplete or unknown provider observation."
            elif recipient is None or observation["recipient"] != recipient:
                outcome, reason = "failed", "Native recipient differs from the approved principal."
            elif type(expiry := self.expiry(observation["expires_at"], placed, limit)) is not int or expiry <= now:
                outcome, reason = "failed", "No enforceable provider expiry."
            elif expiry > limit:
                outcome, reason = "failed", "Provider expiry exceeds approval."
            elif status not in ("provisioning", "verified"):
                return False
            elif not observation.get("tested", True):
                outcome, reason = "failed", "A verification probe did not pass."
            elif "permissions" in observation and not equal(observation["permissions"], method["requires"]):
                outcome, reason = "failed", "Effective permissions differ from the approved scope."
            else:
                previous["provider_expiry"] = min(previous.get("provider_expiry", expiry), expiry)
        decision = {key: r[key] for key in ("version", "id", "revision", "service", "subject")}
        decision.update(kind="decision", authority=mandate["authority"], status=outcome)
        if outcome not in ("pending", "denied", "offered"):
            decision["provisioner"] = mandate["provisioner"]
        if reason:
            decision["reason"] = reason
        if outcome == "offered":
            decision["offer"] = event["permissions"]
        if outcome == "granted":
            grant = event["grant"]
            if (grant["handle"] in self.handles or not equal(grant["permissions"], method["requires"])
                    or not now < grant["expires_at"] <= previous["deadline"]):
                return False
            decision["grant"] = grant
        if (outcome == "provisioning" and "creations" in event
                and status in ("approved", "provisioning")):
            previous["creations"] = event["creations"]
        if equal(decision, last):
            return last
        if outcome not in NEXT[status] or not self.messages.is_valid(decision):
            return False
        if outcome == "approved":
            end = now + method["parameters"]["ttl_seconds"]
            previous["deadline"] = min(previous["deadline"], end)
        elif outcome == "denied":
            self.denied.update(scope)
        elif outcome == "granted":
            self.handles.add(grant["handle"])
            previous["deadline"] = grant["expires_at"]
        previous["decision"] = decision
        return decision
