"""Answers a careless client would accept and oasi_client.py refuses.

A fake Authority (an in-process transport, no network) answers the real client calls
(OasiClient.request/status/revoke/list/propose) with hand-built messages. Each case says what was
wrong and which check refused it. Positive controls show that a correct answer passes. The fake
also serves well-known documents (s3.3) and metadata, so discovery and metadata rules are tried
the same way.

Usage: python deviations.py
"""
from __future__ import annotations

import copy
import datetime
import json
import ssl
import sys
import time
from typing import Any, Callable, Optional

import oasi_client as oc

AUTH = "https://authority.example"
SERVICE = "https://notes.example"
WELL_KNOWN = SERVICE + "/.well-known/oasi"
ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
results: list[bool] = []


def report(ok: bool, name: str, outcome: str) -> None:
    results.append(ok)
    print(f"{'PASS' if ok else 'FAIL'}  {name}: {outcome}")


class FakeAuthority:
    """Serves metadata, a description and well-known documents, and answers POSTs with
    `handler(client_payload, compact) -> (status, content_type, body)`."""

    def __init__(self) -> None:
        self.key = oc.generate_key()
        self.kid = oc.thumbprint(oc.public_jwk(self.key))
        self.listed: list[oc.PrivateKey] = [self.key]
        self.meta_override: Optional[Callable[[dict], dict]] = None
        self.metadata_reads = 0
        self.posts = 0
        self.gets: list[str] = []
        self.documents: dict[str, tuple[int, str, bytes]] = {}  # other GETs, by URL
        self.handler: Callable[[dict, str], tuple[int, str, bytes]] = lambda p, c: (500, "application/json", b"{}")
        self.description = {"oasi": "0.0.1-draft", "type": "service", "service": SERVICE, "name": "Notes",
                            "permissions": [{"id": "notes.read", "description": "Read one notebook.",
                                             "parameters": {"notebook": {"description": "id", "pattern": "[a-z0-9-]{1,40}"}}}],
                            "limits": {"max_ttl": 86400}, "credential": {"type": "http", "origins": [SERVICE]}}

    def metadata(self) -> Any:
        keys = [dict(oc.public_jwk(k), use="sig", kid=oc.thumbprint(oc.public_jwk(k))) for k in self.listed]
        doc = {"oasi": "0.0.1-draft", "type": "authority", "authority": AUTH, "name": "Fake", "keys": keys,
               "services": [{"service": SERVICE, "name": "Notes", "description": AUTH + "/services/notes"}]}
        return self.meta_override(doc) if self.meta_override else doc

    def __call__(self, method: str, url: str, headers: Any, body: Optional[bytes], timeout: float,
                 **kw: Any) -> oc.HttpResponse:
        if method == "GET":
            self.gets.append(url)
        if method == "GET" and url == AUTH:
            self.metadata_reads += 1
            doc = self.metadata()  # bytes: served as written (to serve a repeated member)
            return oc.HttpResponse(200, {"content-type": "application/json"}, doc if isinstance(doc, bytes) else json.dumps(doc).encode())
        if method == "GET" and url == AUTH + "/services/notes":
            return oc.HttpResponse(200, {"content-type": "application/json"}, json.dumps(self.description).encode())
        if method == "GET" and url in self.documents:
            status, ctype, out = self.documents[url]
            hdrs = {"content-type": ctype} | ({"location": "https://elsewhere.example/"} if 300 <= status < 400 else {})
            return oc.HttpResponse(status, hdrs, out)
        if method == "POST" and url == AUTH:
            self.posts += 1
            compact = body.decode()
            status, ctype, out = self.handler(oc.verify_client_message(compact).payload, compact)
            hdrs = {"content-type": ctype} | ({"location": AUTH + "/elsewhere"} if 300 <= status < 400 else {})
            return oc.HttpResponse(status, hdrs, out)
        return oc.HttpResponse(404, {"content-type": "application/json"}, b'{"error":"not_found","message":"no"}')

    def header(self) -> dict:
        return {"alg": "ES256", "typ": "oasi+jws", "kid": self.kid}

    def sign(self, payload: dict, key: Optional[oc.PrivateKey] = None, header: Optional[dict] = None) -> str:
        k = key or self.key
        return oc.sign_message(payload, k, header or {"alg": "ES256", "typ": "oasi+jws", "kid": oc.thumbprint(oc.public_jwk(k))})

    def sign_bytes(self, payload: bytes) -> str:
        return oc.sign_raw(oc.json_bytes(self.header()), payload, self.key)


fake = FakeAuthority()
client = oc.OasiClient(AUTH, oc.generate_key(), transport=fake)
subject = oc.generate_key()
PERMS = [{"id": "notes.read", "parameters": {"notebook": "ops"}}]
CREDENTIAL = {"type": "http", "origins": [SERVICE], "headers": {"authorization": "Bearer fake"}}
kept: dict[str, Any] = {}


def decision(reply_to: str, request_compact: str, st: str = "granted", /, **over: Any) -> dict:
    """A correct decision for the request, then `over` applied (None deletes a member)."""
    req = oc.verify_client_message(request_compact).payload
    t = int(time.time())
    d: dict[str, Any] = {"oasi": "0.0.1-draft", "type": "decision", "id": oc.new_id(), "time": t, "authority": AUTH,
                         "reply_to": reply_to, "request": req["id"], "request_hash": oc.message_hash(request_compact),
                         "status": st}
    if st == "pending":
        d["approval"] = {"code": "402917"}
    if st in ("granted", "revoked", "expired"):
        d["grant"] = {"permissions": copy.deepcopy(req["permissions"]), "expires": t + req["ttl"],
                      "evidence": {"observation": "service", "expiry": "service"}}
        if st == "granted":
            d["grant"]["credential"] = oc.seal(CREDENTIAL, req["subject"]["key"])
        else:
            d["grant"]["evidence"]["removed"] = "service"
    for k, v in over.items():
        if v is None:
            d.pop(k, None)
        else:
            d[k] = v
    return d


def raw_numbers(d: dict, numbers: dict[str, str]) -> bytes:
    """JSON bytes of `d` where each placeholder text value is replaced by a number written as given."""
    out = oc.json_bytes(d)
    for marker, written in numbers.items():
        out = out.replace(json.dumps(marker).encode(), written.encode())
    return out


def jose(compact: str) -> tuple[int, str, bytes]:
    return 200, "application/jose", compact.encode()


def outcome_of(exc: BaseException) -> tuple[str, str]:
    if isinstance(exc, oc.Refused):
        return exc.reason, f"Refused {exc.reason}: {exc.detail}"
    if isinstance(exc, oc.ErrorAnswer):
        code = exc.code or "no_code"
        return code, f"ErrorAnswer {code} (HTTP {exc.http_status}): {exc.message}"
    return type(exc).__name__, f"{type(exc).__name__}: {exc}"


def run(name: str, expect_reason: Optional[str], answer: Callable[[dict, str], tuple[int, str, bytes]],
        call: str = "request", expect_exc: type = oc.Refused, with_client: Optional[oc.OasiClient] = None) -> None:
    """Install `answer` on the fake Authority, make a real client call, and check the outcome."""
    fake.handler = answer
    c = with_client or client
    try:
        if call == "request":
            req, d = c.request(SERVICE, "dev-agent", subject, PERMS, "deviation test", 600)
            kept["req"] = req
            outcome = f"accepted: {d.status}"
            if d.status == "granted":
                d.open_credential(subject)
            kept["decision"] = d
        elif call == "status":
            d = c.status(kept["req"])
            kept["decision"] = d
            outcome = f"accepted: {d.status}" + (f", removed={d.evidence.get('removed')}" if d.final else "")
        elif call == "list":
            outcome = f"accepted: {len(c.list().requests)} entries"
        else:
            raise ValueError(call)
        ok = expect_reason is None
    except oc.OasiError as exc:
        reason, outcome = outcome_of(exc)
        ok = expect_reason is not None and isinstance(exc, expect_exc) and reason == expect_reason
    report(ok, name, outcome)


def local(name: str, expect_reason: str, fn: Callable[[], Any], exc_type: type = oc.Refused) -> None:
    """A check that needs no Authority exchange (sealed credentials, metadata, holder, validation)."""
    try:
        fn()
        outcome, ok = "accepted", False
    except exc_type as exc:
        reason = getattr(exc, "reason", type(exc).__name__)
        outcome, ok = f"{type(exc).__name__} {reason}: {getattr(exc, 'detail', '') or exc}", reason == expect_reason
    except Exception as exc:  # noqa: BLE001
        outcome, ok = f"unexpected {type(exc).__name__}: {exc}", False
    report(ok, name, outcome)


def control(name: str, fn: Callable[[], str]) -> None:
    """A positive control: fn returns what was seen, or raises."""
    try:
        report(True, name, fn())
    except Exception as exc:  # noqa: BLE001
        report(False, name, f"{type(exc).__name__}: {exc}")


def signed(**over: Any) -> Callable[[dict, str], tuple[int, str, bytes]]:
    """Answer the client message with a decision signed by the listed key, with `over` applied."""
    status = over.pop("_status", "granted")

    def answer(p: dict, c: str) -> tuple[int, str, bytes]:
        req = kept["req"].compact if p["type"] != "request" else c
        return jose(fake.sign(decision(p["id"], req, status, **over)))
    return answer


def answer_with(build: Callable[[dict, str], str]) -> Callable[[dict, str], tuple[int, str, bytes]]:
    return lambda p, c: jose(build(p, c))


def grant_with(st: str = "granted", **g: Any) -> Callable[[dict, str], tuple[int, str, bytes]]:
    """A decision whose grant members are replaced (None deletes); evidence members via evidence_*."""
    def answer(p: dict, c: str) -> tuple[int, str, bytes]:
        req = kept["req"].compact if p["type"] != "request" else c
        d = decision(p["id"], req, st)
        d.setdefault("grant", {"permissions": copy.deepcopy(PERMS), "expires": d["time"] + 600,
                               "evidence": {"observation": "service", "expiry": "service"}})
        for k, v in g.items():
            target, key = (d["grant"]["evidence"], k[9:]) if k.startswith("evidence_") else (d["grant"], k)
            if v is None:
                target.pop(key, None)
            else:
                target[key] = v
        return jose(fake.sign(d))
    return answer


def make_ca() -> str:
    """A self-signed certificate authority, as PEM, for the `ca` member (s6)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import NameOID
    k = oc.generate_key()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "OASI test private CA")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True).sign(k, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def main() -> int:
    # ---------------- positive controls
    run("control: a correct granted decision is accepted", None, answer_with(lambda p, c: fake.sign(decision(p["id"], c))))
    run("control: a correct status answer is accepted", None,
        answer_with(lambda p, c: fake.sign(decision(p["id"], kept["req"].compact))), call="status")

    # ---------------- keys (s2.1 rules 2 and 5, s3.2)
    stranger = oc.generate_key()
    before = fake.metadata_reads
    run("decision signed by a key the metadata does not list", "unknown_key",
        answer_with(lambda p, c: fake.sign(decision(p["id"], c), key=stranger)))
    report(fake.metadata_reads - before == 1, "metadata read again once for that answer",
           f"{fake.metadata_reads - before} read(s)")
    rotated = oc.generate_key()

    def rotate(p: dict, c: str) -> tuple[int, str, bytes]:
        fake.listed = [rotated]  # the Authority lists its new key before it signs with it
        return jose(fake.sign(decision(p["id"], c), key=rotated))
    run("control: key rotation, new kid found by reading the metadata again", None, rotate)
    fake.listed = [fake.key]
    client.metadata(refresh=True)
    run("decision that carries its own jwk (and no kid)", "key_carried",
        answer_with(lambda p, c: oc.sign_message(decision(p["id"], c), stranger)))
    run("decision with both kid and jwk", "key_carried",
        answer_with(lambda p, c: fake.sign(decision(p["id"], c), header=dict(fake.header(), jwk=oc.public_jwk(fake.key)))))
    run("alg none", "alg", answer_with(lambda p, c: fake.sign(decision(p["id"], c), header=dict(fake.header(), alg="none"))))
    run("alg ES384 in the header", "alg", answer_with(lambda p, c: fake.sign(decision(p["id"], c), header=dict(fake.header(), alg="ES384"))))
    run("typ JWT", "typ", answer_with(lambda p, c: fake.sign(decision(p["id"], c), header=dict(fake.header(), typ="JWT"))))
    run("crit in the header", "crit", answer_with(lambda p, c: fake.sign(decision(p["id"], c), header=dict(fake.header(), crit=["exp"]))))

    def der_signature(p: dict, c: str) -> tuple[int, str, bytes]:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        h = oc.b64u_encode(oc.json_bytes(fake.header()))
        b = oc.b64u_encode(oc.json_bytes(decision(p["id"], c)))
        der = fake.key.sign(f"{h}.{b}".encode(), ec.ECDSA(hashes.SHA256()))
        return jose(f"{h}.{b}.{oc.b64u_encode(der)}")
    run("signature in DER instead of R||S", "signature", der_signature)

    def padded(part: int) -> Callable[[dict, str], tuple[int, str, bytes]]:
        def answer(p: dict, c: str) -> tuple[int, str, bytes]:
            parts = fake.sign(decision(p["id"], c)).split(".")
            parts[part] += "=" * (-len(parts[part]) % 4 or 2)
            return jose(".".join(parts))
        return answer
    run("payload part with base64 padding (s2.1 rule 7)", "encoding", padded(1))
    run("signature part with base64 padding (s2.1 rule 7)", "encoding", padded(2))

    def spare_signature(p: dict, c: str) -> tuple[int, str, bytes]:
        h, b, sg = fake.sign(decision(p["id"], c)).split(".")
        return jose(f"{h}.{b}.{sg[:-1] + ALPHABET[ALPHABET.index(sg[-1]) | 1]}")
    run("signature whose base64url has a non-zero spare bit (same bytes)", "encoding", spare_signature)

    def spare_payload(p: dict, c: str) -> tuple[int, str, bytes]:
        for n in range(3):  # a payload length whose base64url text has spare bits
            b = oc.b64u_encode(oc.json_bytes(decision(p["id"], c, reason="x" * (n + 1))))
            if len(b) % 4:
                break
        h = oc.b64u_encode(oc.json_bytes(fake.header()))
        b = b[:-1] + ALPHABET[ALPHABET.index(b[-1]) | 1]
        return jose(f"{h}.{b}.{oc.b64u_encode(oc._es256_sign(fake.key, f'{h}.{b}'.encode()))}")
    run("payload with a non-zero spare bit under a signature valid for that text", "encoding", spare_payload)
    run("signature part in standard base64 (+ and /)", "encoding",
        lambda p, c: jose(".".join(fake.sign(decision(p["id"], c)).split(".")[:2]
                                   + [oc.b64u_encode(bytes([0xfb]) * 64).replace("-", "+").replace("_", "/")])))

    # ---------------- payload: UTF-8, repeated members, whole numbers (s2.1 rules 6, 8)
    run("validly signed payload that is not UTF-8", "utf8",
        lambda p, c: jose(fake.sign_bytes(oc.json_bytes(decision(p["id"], c, reason="caf\u00e9")).replace("caf\u00e9".encode(), b"caf\xe9"))))
    run("decision with two status members (denied, then granted)", "json_duplicate",
        lambda p, c: jose(fake.sign_bytes(oc.json_bytes(decision(p["id"], c, "denied"))[:-1] + b',"status":"granted"}')))

    def nested_duplicate(p: dict, c: str) -> tuple[int, str, bytes]:
        d = decision(p["id"], c)
        d["grant"]["permissions"] = [{"id": "notes.read", "parameters": {"notebook": "__N__"}}]
        return jose(fake.sign_bytes(raw_numbers(d, {"__N__": '"ops","notebook":"finance"'})))
    run("repeated member deep inside: grant.permissions[0].parameters has notebook twice", "json_duplicate", nested_duplicate)

    def evidence_duplicate(p: dict, c: str) -> tuple[int, str, bytes]:
        d = decision(p["id"], c)
        d["grant"]["evidence"] = {"observation": "__O__", "expiry": "service"}
        return jose(fake.sign_bytes(raw_numbers(d, {"__O__": '"none","observation":"service"'})))
    run("repeated member in grant.evidence (observation none, then service)", "json_duplicate", evidence_duplicate)

    def numbers(**written: str) -> Callable[[dict, str], tuple[int, str, bytes]]:
        def answer(p: dict, c: str) -> tuple[int, str, bytes]:
            d = decision(p["id"], c)
            t, subs = d["time"], {}
            for member, text in written.items():
                marker = f"__{member}__"
                (d["grant"] if member in ("expires",) else d)[member] = marker
                subs[marker] = text.replace("T", str(t)).replace("E", str(t + 600))
            return jose(fake.sign_bytes(raw_numbers(d, subs)))
        return answer
    run("control: decision time written T.0 is a whole number (s2.1 rule 8)", None, numbers(time="T.0"))
    run("control: grant.expires written with an exponent (Ee0) is a whole number", None, numbers(expires="Ee0"))
    run("decision time T.5 is not a whole number", "time", numbers(time="T.5"))
    run("decision time as text", "time", signed(time=str(int(time.time()))))
    run("grant.expires E.25 is not a whole number", "expires", numbers(expires="E.25"))

    # ---------------- binding to the question (s2.3, s4.2 checks 2-5)
    run("decision for another request (request id differs)", "request", signed(request="AAAAAAAAAAAAAAAAAAAAAA"))
    run("decision with the hash of another request", "request_hash", signed(request_hash=oc.b64u_encode(b"\0" * 32)))
    old: dict[str, str] = {}

    def replay(p: dict, c: str) -> tuple[int, str, bytes]:
        if "d" not in old:
            old["d"] = fake.sign(decision(p["id"], kept["req"].compact))
        return jose(old["d"])  # the earlier answer, replayed for a new question
    run("control: status answered", None, replay, call="status")
    run("earlier decision replayed as the answer to a new status (reply_to)", "reply_to", replay, call="status")
    run("decision naming another Authority URL (trailing slash)", "authority", signed(authority=AUTH + "/"))
    run("decision with oasi unsupported-version", "version", signed(oasi="unsupported-version"))
    run("decision without oasi", "version", signed(oasi=None))
    run("a listing where a decision is expected", "type", signed(type="listing"))
    run("decision id too short", "id", signed(id="short"))

    # ---------------- status, approval, grant (s4.2 checks 6-10)
    run("unknown status 'approved'", "status", signed(_status="granted", status="approved"))
    run("pending with a five digit code", "approval_code", signed(_status="pending", approval={"code": "40291"}))
    run("pending with full-width digits", "approval_code", signed(_status="pending", approval={"code": "\uff14\uff10\uff12\uff19\uff11\uff17"}))
    run("pending with the code as a number", "approval_code", signed(_status="pending", approval={"code": 402917}))
    run("pending without approval", "approval_code", signed(_status="pending", approval=None))
    run("granted with a broader parameter (notebook '*')", "permissions",
        grant_with(permissions=[{"id": "notes.read", "parameters": {"notebook": "*"}}]))
    run("granted with an extra permission", "permissions",
        grant_with(permissions=PERMS + [{"id": "notes.write", "parameters": {"notebook": "ops"}}]))
    run("granted with fewer parameters (notebook dropped)", "permissions", grant_with(permissions=[{"id": "notes.read"}]))
    run("granted with an unknown member in a permission", "permissions",
        grant_with(permissions=[{"id": "notes.read", "parameters": {"notebook": "ops"}, "scope": "admin"}]))
    run("granted without credential", "credential", grant_with(credential=None))
    run("granted with expires beyond the decision time plus the ttl (check 9)", "expires", grant_with(expires=int(time.time()) + 10**6))
    run("granted without evidence", "evidence", grant_with(evidence=None))
    run("granted with evidence lacking expiry (check 9)", "evidence", grant_with(evidence_expiry=None))
    run("granted with evidence.observation 'trusted' (check 9)", "evidence", grant_with(evidence_observation="trusted"))
    run("granted with evidence.expiry 'never' (check 9)", "evidence", grant_with(evidence_expiry="never"))
    run("control: evidence.expiry 'owner' (s4.3) is accepted", None, grant_with(evidence_expiry="owner"))
    run("control: evidence.observation 'probes' with probes 3", None, grant_with(evidence_observation="probes", evidence_probes=3))
    run("granted without grant", "grant", signed(grant=None))
    run("revoked decision that still carries a credential (check 10)", "credential",
        grant_with("revoked", credential=oc.seal(CREDENTIAL, oc.public_jwk(subject))))
    run("expired decision that still carries a credential (check 10)", "credential",
        grant_with("expired", credential=oc.seal(CREDENTIAL, oc.public_jwk(subject))))

    def with_grant(st: str, **extra: Any) -> Callable[[dict, str], tuple[int, str, bytes]]:
        def answer(p: dict, c: str) -> tuple[int, str, bytes]:
            d = decision(p["id"], c)
            d.update(status=st, **extra)
            return jose(fake.sign(d))
        return answer
    run("denied decision with a grant and credential (check 10)", "grant", with_grant("denied"))
    run("pending decision with a grant (check 10)", "grant", with_grant("pending", approval={"code": "402917"}))
    run("failed decision with a grant (check 10)", "grant", with_grant("failed"))
    run("control: a revoked request that was pending, without grant", None, signed(_status="revoked", grant=None))

    # ---------------- a final decision never changes, except removed: unconfirmed -> final (s4.3, s5.2)
    run("control: granted request", None, answer_with(lambda p, c: fake.sign(decision(p["id"], c))))

    def final(st: str, removed: Optional[str], reason: Optional[str] = None, note: Optional[str] = None):
        def answer(p: dict, c: str) -> tuple[int, str, bytes]:
            d = decision(p["id"], kept["req"].compact, st)
            first = oc.verify_client_message(kept["req"].compact).payload
            d["grant"]["expires"] = kept.setdefault("final_expires", d["time"] + first["ttl"])
            if removed is None:
                d["grant"]["evidence"].pop("removed")
            else:
                d["grant"]["evidence"]["removed"] = removed
            if reason:
                d["reason"] = reason
            if note:
                d["grant"]["evidence"]["note"] = note
            return jose(fake.sign(d))
        return answer
    run("control: revoked with evidence.removed unconfirmed", None,
        final("revoked", "unconfirmed", "the service did not answer"), call="status")
    run("control: same request later: removed service (unconfirmed may change once)", None,
        final("revoked", "service", "revoked by the requester"), call="status")
    run("same request later: a member of evidence other than removed changed", "final_changed",
        final("revoked", "service", "revoked by the requester", note="looked again"), call="status")
    run("same request later: removed back to unconfirmed", "final_changed",
        final("revoked", "unconfirmed", "the service did not answer"), call="status")
    run("same request later: status expired instead of revoked", "final_changed", final("expired", "service"), call="status")
    run("same request later: grant.expires changed", "final_changed",
        lambda p, c: (kept.__setitem__("final_expires", kept["final_expires"] - 5), final("revoked", "service", "revoked by the requester")(p, c))[1],
        call="status")
    kept["final_expires"] += 5
    run("control: same request later: unchanged final decision", None,
        final("revoked", "service", "revoked by the requester"), call="status")
    run("control: another granted request", None, answer_with(lambda p, c: fake.sign(decision(p["id"], c))))
    kept.pop("final_expires", None)
    run("control: revoked, removed unconfirmed, the decision's reason says why", None,
        final("revoked", "unconfirmed", "the removal waits for the owner"), call="status")
    run("control: same request later: removed service, and the reason no longer says so (gone)", None,
        final("revoked", "service"), call="status")
    run("same request later: removed service -> unconfirmed", "final_changed", final("revoked", "unconfirmed"), call="status")

    # ---------------- credential life (s5.4): from the decision that first carried the credential
    def life(p: dict, c: str) -> tuple[int, str, bytes]:
        t0 = kept.setdefault("t0", int(time.time()) - 60)
        req_c = c if p["type"] == "request" else kept["req"].compact
        d = decision(p["id"], req_c, time=t0 if p["type"] == "request" else t0 + 50)
        d["grant"]["expires"], d["grant"]["credential_expires"] = t0 + 600, t0 + 100
        if p["type"] != "request":
            d["grant"]["credential"] = kept["life_credential"]
        else:
            kept["life_credential"] = d["grant"]["credential"]
        return jose(fake.sign(d))
    run("control: granted with credential_expires (first carried at t0)", None, life)
    run("control: status at t0+50 carries the same credential", None, life, call="status")
    t0 = kept["t0"]
    got = client.refresh_at(kept["decision"])
    report(got == t0 + 80, "refresh time counts the life from the first decision (t0..t0+100 -> t0+80)",
           f"refresh at t0+{got - t0} (t0+90 would count from the later decision)")

    # ---------------- HTTP binding (s3, s3.1)
    run("decision served as application/json", "content_type",
        lambda p, c: (200, "application/json", fake.sign(decision(p["id"], c)).encode()))
    run("control: media type 'Application/JOSE; charset=utf-8' (case and parameters ignored)", None,
        lambda p, c: (200, "Application/JOSE; charset=utf-8", fake.sign(decision(p["id"], c)).encode()))
    run("form feed around the compact text is not ignored (only SP, HTAB, CR, LF)", "encoding",
        lambda p, c: (200, "application/jose", fake.sign(decision(p["id"], c)).encode() + b"\x0c"))
    run("vertical tab before the compact text is not ignored", "encoding",
        lambda p, c: (200, "application/jose", b"\x0b" + fake.sign(decision(p["id"], c)).encode()))
    run("no-break space after the compact text is not ignored", "jws",
        lambda p, c: (200, "application/jose", fake.sign(decision(p["id"], c)).encode() + "\u00a0".encode()))
    run("control: white space around the compact text is ignored", None,
        lambda p, c: (200, "application/jose", b"\r\n  " + fake.sign(decision(p["id"], c)).encode() + b" \n"))
    run("201 with a validly signed decision is not an answer (only 200)", "no_code",
        lambda p, c: (201, "application/jose", fake.sign(decision(p["id"], c)).encode()), expect_exc=oc.ErrorAnswer)
    before = fake.posts
    run("redirect from the Authority is an error, not followed", "no_code",
        lambda p, c: (307, "text/plain", b""), expect_exc=oc.ErrorAnswer)
    report(fake.posts - before == 1, "the redirect was not followed", f"{fake.posts - before} POST(s)")
    run("500 with an HTML body is an error without code", "no_code",
        lambda p, c: (500, "text/html", b"<html>oops</html>"), expect_exc=oc.ErrorAnswer)
    run("an error 'unknown_request' is not a decision (errors prove nothing)", "unknown_request",
        lambda p, c: (404, "application/json", b'{"error":"unknown_request","message":"access ended"}'),
        call="status", expect_exc=oc.ErrorAnswer)
    run("HTTP 200 whose body is an error object", "jws",
        lambda p, c: (200, "application/jose", b'{"error":"internal"}'))

    # ---------------- listing (s5.3)
    def listing(**over: Any) -> Callable[[dict, str], tuple[int, str, bytes]]:
        def answer(p: dict, c: str) -> tuple[int, str, bytes]:
            entry = {"request": kept["req"].id, "request_hash": kept["req"].hash, "service": SERVICE,
                     "status": "granted", "subject": "dev-agent", "expires": int(time.time()) + 60}
            entry.update(over.pop("entry", {}))
            l = {"oasi": "0.0.1-draft", "type": "listing", "id": oc.new_id(), "time": int(time.time()), "authority": AUTH,
                 "reply_to": p["id"], "requests": [{k: v for k, v in entry.items() if v is not None}]}
            l.update(over)
            return jose(fake.sign(l))
        return answer
    run("control: a correct listing", None, listing(), call="list")
    run("listing answering another message", "reply_to", listing(reply_to="BBBBBBBBBBBBBBBBBBBBBB"), call="list")
    run("listing naming another Authority", "authority", listing(authority="https://elsewhere.example"), call="list")
    run("listing with a revoked entry", "requests", listing(entry={"status": "revoked"}), call="list")
    run("listing entry without subject", "requests", listing(entry={"subject": None}), call="list")
    run("listing entry without request_hash", "requests", listing(entry={"request_hash": None}), call="list")
    run("listing: a granted entry without expires", "requests", listing(entry={"expires": None}), call="list")
    run("listing signed with a jwk", "key_carried", lambda p, c: jose(oc.sign_message(
        {"oasi": "0.0.1-draft", "type": "listing", "id": oc.new_id(), "time": int(time.time()), "authority": AUTH,
         "reply_to": p["id"], "requests": []}, fake.key)), call="list")

    # ---------------- metadata (s3.2): every kid recomputed, one bad key refuses all
    def bad_meta(name: str, reason: str, change: Callable[[dict], dict]) -> None:
        fake.meta_override = change
        run(name, reason, answer_with(lambda p, c: fake.sign(decision(p["id"], c))),
            with_client=oc.OasiClient(AUTH, oc.generate_key(), transport=fake))
        fake.meta_override = None

    def keyed(jwk: dict, **over: Any) -> dict:
        k = dict(jwk, **over)
        return dict(k, kid=oc.thumbprint(k))  # the kid is right for the key as written
    first = lambda d: d["keys"][0]  # noqa: E731
    bad_meta("metadata naming another Authority URL", "metadata_authority", lambda d: dict(d, authority="https://evil.example"))
    bad_meta("metadata of another version", "metadata", lambda d: dict(d, oasi="unsupported-version"))
    bad_meta("metadata key whose kid is not its thumbprint", "metadata_kid",
             lambda d: dict(d, keys=[dict(first(d), kid=oc.thumbprint(oc.public_jwk(stranger)))]))
    bad_meta("metadata whose second key has a wrong kid (the signing key is fine)", "metadata_kid",
             lambda d: dict(d, keys=[first(d), dict(oc.public_jwk(stranger), kid=fake.kid)]))
    bad_meta("metadata key without kid", "metadata_kid", lambda d: dict(d, keys=[{k: v for k, v in first(d).items() if k != "kid"}]))
    bad_meta("metadata key carrying d", "jwk_private", lambda d: dict(d, keys=[dict(first(d), d="AAAA")]))
    bad_meta("metadata key with a 33-byte x (kid computed over it)", "jwk_coordinate",
             lambda d: dict(d, keys=[keyed(first(d), x=oc.b64u_encode(b"\0" + oc.b64u_decode(first(d)["x"])))]))
    alphabet = ALPHABET
    bad_meta("metadata key whose x has a non-zero spare bit (kid computed over it)", "jwk_coordinate",
             lambda d: dict(d, keys=[keyed(first(d), x=first(d)["x"][:-1] + alphabet[alphabet.index(first(d)["x"][-1]) | 1])]))
    bad_meta("metadata key whose y is padded", "jwk_coordinate", lambda d: dict(d, keys=[keyed(first(d), y=first(d)["y"] + "=")]))
    bad_meta("metadata key with a repeated member (kid twice)", "json_duplicate",
             lambda d: json.dumps(d).replace('"kid": ', '"kid": "x", "kid": ', 1).encode())
    local("Authority URL over plain http on a public host", "authority_url", lambda: oc.check_authority_url("http://authority.example"))
    local("Authority URL with a trailing slash", "authority_url", lambda: oc.check_authority_url("https://authority.example/"))

    # ---------------- sealed credentials (s2.4, end of the section)
    sub_jwk = oc.public_jwk(subject)
    good = {"alg": "ECDH-ES", "enc": "A256GCM", "typ": "oasi+jwe"}

    def reseal(header: dict, enc_key: str = "", raw: Optional[bytes] = None, plaintext: Optional[bytes] = None) -> str:
        eph = oc.generate_key()
        h = dict(header)
        h.setdefault("epk", oc.public_jwk(eph))
        hb = raw.replace(b"EPK", oc.json_bytes(oc.public_jwk(eph))) if raw else oc.json_bytes(h)
        s = oc.seal(plaintext or CREDENTIAL, sub_jwk, ephemeral=eph, header=hb).split(".")
        s[1] = enc_key
        return ".".join(s)
    control("control: a correct sealed credential opens", lambda: str(oc.open_sealed(reseal(good), subject) == CREDENTIAL))
    control("control: an unknown JWE header member is ignored",
            lambda: str(oc.open_sealed(reseal(dict(good, kid="note")), subject) == CREDENTIAL))
    for member, value in (("zip", "DEF"), ("apu", "AAAA"), ("apv", "AAAA"), ("crit", ["x"])):
        local(f"sealed credential header with {member}", "jwe_header", lambda m=member, v=value: oc.open_sealed(reseal(dict(good, **{m: v})), subject))
    local("sealed credential with enc A128GCM", "jwe_alg", lambda: oc.open_sealed(reseal(dict(good, enc="A128GCM")), subject))
    local("sealed credential with alg ECDH-ES+A256KW", "jwe_alg", lambda: oc.open_sealed(reseal(dict(good, alg="ECDH-ES+A256KW")), subject))
    local("sealed credential with alg as a list", "jwe_alg", lambda: oc.open_sealed(reseal(dict(good, alg=["ECDH-ES"])), subject))
    local("sealed credential with typ JWT", "jwe_typ", lambda: oc.open_sealed(reseal(dict(good, typ="JWT")), subject))
    local("sealed credential without typ", "jwe_typ", lambda: oc.open_sealed(reseal({"alg": "ECDH-ES", "enc": "A256GCM"}), subject))
    off_curve = dict(oc.public_jwk(oc.generate_key()), y=sub_jwk["y"])
    local("sealed credential whose epk is not on P-256", "jwk_not_on_curve", lambda: oc.open_sealed(reseal(dict(good, epk=off_curve)), subject))
    local("sealed credential whose epk has d", "jwk_private",
          lambda: oc.open_sealed(reseal(dict(good, epk=oc.private_jwk(oc.generate_key()))), subject))
    local("sealed credential whose epk has a 33-byte x", "jwk_coordinate",
          lambda: oc.open_sealed(reseal(dict(good, epk=dict(sub_jwk, x=oc.b64u_encode(b"\0" + oc.b64u_decode(sub_jwk["x"]))))), subject))
    local("sealed credential whose epk x has a non-zero spare bit", "jwk_coordinate",
          lambda: oc.open_sealed(reseal(dict(good, epk=dict(sub_jwk, x=sub_jwk["x"][:-1] + alphabet[alphabet.index(sub_jwk["x"][-1]) | 1]))), subject))
    local("sealed credential with a non-empty encrypted key", "jwe", lambda: oc.open_sealed(reseal(good, "AAAA"), subject))
    local("sealed credential header with alg twice", "json_duplicate",
          lambda: oc.open_sealed(reseal(good, raw=b'{"alg":"ECDH-ES","enc":"A256GCM","typ":"oasi+jwe","alg":"ECDH-ES","epk":EPK}'), subject))
    local("credential plaintext with a repeated member", "json_duplicate",
          lambda: oc.open_sealed(reseal(good, plaintext=b'{"type":"http","origins":["https://notes.example"],"origins":["https://evil.example"]}'), subject))
    tampered = reseal(good).split(".")
    tampered[4] = oc.b64u_encode(bytes(16))
    local("sealed credential with a changed tag", "jwe_decrypt", lambda: oc.open_sealed(".".join(tampered), subject))
    swapped = reseal(good).split(".")
    swapped[0] = oc.b64u_encode(oc.json_bytes(dict(good, epk=oc.json_loads(oc.b64u_decode(swapped[0]))["epk"], kid="x")))
    local("sealed credential whose header was changed (AAD)", "jwe_decrypt", lambda: oc.open_sealed(".".join(swapped), subject))

    # ---------------- holder (s6)
    sent: list[tuple] = []

    def recording(m: str, u: str, hd: Any, b: Any, t: float, **kw: Any) -> oc.HttpResponse:
        sent.append((m, u, dict(hd), kw))
        return oc.HttpResponse(200, {}, b"ok")
    h = oc.HttpCredential(CREDENTIAL, not_after=int(time.time()) + 60)
    for url in ("https://notes.example.evil.com/x", "http://notes.example/x", "https://notes.example:8443/x",
                "https://evil.example/?u=https://notes.example"):
        local(f"holder does not send a request to {url}", "CredentialError", lambda u=url: h.send("GET", u, transport=recording),
              exc_type=oc.CredentialError)
    report(not sent, "none of those requests left (not sent at all, not sent bare)", f"{len(sent)} sent")
    local("holder does not attach after grant.expires", "CredentialError",
          lambda: oc.HttpCredential(CREDENTIAL, not_after=int(time.time()) - 1).apply(SERVICE + "/x"), exc_type=oc.CredentialError)
    local("holder does not guess an unknown credential type", "CredentialError",
          lambda: oc.holder_for({"type": "kerberos", "ticket": "..."}), exc_type=oc.CredentialError)
    local("http credential naming one header twice in different case", "CredentialError",
          lambda: oc.HttpCredential(dict(CREDENTIAL, headers={"Authorization": "a", "authorization": "b"})), exc_type=oc.CredentialError)
    url, hdrs = h.apply("https://NOTES.example:443/notebooks/ops/notes", {"AUTHORIZATION": "Bearer caller", "accept": "x"})
    report(hdrs == {"accept": "x", "authorization": "Bearer fake"}, "holder replaces a caller header of the same name in any case",
           f"headers={sorted(hdrs)} (values hidden)")
    hq = oc.HttpCredential({"type": "http", "origins": [SERVICE], "query": {"key": "secret"}})
    url, _ = hq.apply(SERVICE + "/x?key=caller&KEY=other&a=1%202")
    report(url == SERVICE + "/x?KEY=other&a=1%202&key=secret", "holder replaces a query parameter of exactly the same name only",
           url.replace("secret", "<hidden>"))
    redirect = lambda m, u, hd, b, t, **kw: oc.HttpResponse(302, {"location": "https://evil.example/"}, b"")  # noqa: E731
    r = h.send("GET", SERVICE + "/x", transport=redirect)
    report(r.status == 302, "holder returns a redirect to the caller instead of following it", f"{r.status} {r.headers}")
    report("fake" not in repr(h) and "fake" not in str(h), "holder never shows the secret in repr/str", repr(h))

    # `ca` (s6): trusted for the credential's origins and nothing else
    pem = make_ca()
    hc = oc.HttpCredential(dict(CREDENTIAL, ca=pem))
    sent.clear()
    hc.send("GET", SERVICE + "/x", transport=recording)
    ctx = sent[0][3].get("ssl_context") if sent else None
    cas = ctx.get_ca_certs() if ctx else []
    base = ssl.create_default_context().get_ca_certs()
    ours = [c for c in cas if c["subject"] == ((("commonName", "OASI test private CA"),),)]
    report(len(ours) == 1 and len(cas) == len(base) + 1,
           "ca: the credential's origin trusts the given authority besides those trusted anyway",
           f"{len(cas)} listed authorities = {len(base)} trusted anyway + {len(ours)} from ca")
    report(oc.ca_origins({"type": "url", "url": "postgres://u:p@DB.example:5433/notes", "ca": pem}) == [("db.example", 5433)],
           "ca on a url credential: trusted for the host and port of its URL",
           f"{oc.ca_origins({'type': 'url', 'url': 'postgres://u:p@DB.example:5433/notes'})}")
    local("ca: a request to another origin is not sent at all", "CredentialError",
          lambda: hc.send("GET", "https://evil.example/x", transport=recording), exc_type=oc.CredentialError)
    report(len(sent) == 1, "ca: the private authority was used for no other request", f"{len(sent)} request(s) sent")
    local("ca that is not PEM", "CredentialError", lambda: oc.HttpCredential(dict(CREDENTIAL, ca="not a certificate")), exc_type=oc.CredentialError)
    control("control: credential without ca uses the default trust", lambda: f"private ca: {h.trusts_private_ca}")

    # `set` (s6)
    FILES = "https://files.example"
    the_set = {"type": "set", "expires": int(time.time()) + 60, "credentials": [
        CREDENTIAL,
        {"type": "http", "origins": [FILES, "https://files.example:8443"], "headers": {"x-api-key": "files-key"}},
        {"type": "url", "url": "postgres://u:p@db.example/notes"},
        {"type": "sigv4", "access_key_id": "AK", "secret_access_key": "SK", "region": "eu", "service": "s3",
         "origins": ["https://s3.example"]}]}
    hs = oc.holder_for(the_set)
    sent.clear()
    hs.send("GET", "https://NOTES.example/a", {"Authorization": "caller"}, transport=recording)
    hs.send("GET", FILES + ":443/b", transport=recording)
    picked = [sorted(s[2]) for s in sent]
    report(isinstance(hs, oc.CredentialSet) and picked == [["authorization"], ["x-api-key"]],
           "set: each request carries the member whose origins hold its address", f"headers sent: {picked} (values hidden)")
    local("set: a request no member's origins hold is not sent", "CredentialError",
          lambda: hs.send("GET", "https://evil.example/", transport=recording), exc_type=oc.CredentialError)
    report(len(sent) == 2, "set: that request did not leave", f"{len(sent)} sent")
    control("set: a sigv4 member is found for its origin and left to the application to sign",
            lambda: f"member_for -> {hs.member_for('https://s3.example/bucket')['type']}")
    local("set: sending through the sigv4 member is left to the application", "CredentialError",
          lambda: hs.send("GET", "https://s3.example/bucket", transport=recording), exc_type=oc.CredentialError)
    local("set: the set's expires applies to its members", "CredentialError",
          lambda: oc.CredentialSet(dict(the_set, expires=int(time.time()) - 1)).send("GET", SERVICE + "/x", transport=recording),
          exc_type=oc.CredentialError)
    local("set whose two members share an origin", "CredentialError", lambda: oc.CredentialSet(
        dict(the_set, credentials=[CREDENTIAL, {"type": "http", "origins": ["https://notes.example:443"], "headers": {}}])),
        exc_type=oc.CredentialError)
    local("set with one member", "CredentialError", lambda: oc.CredentialSet(dict(the_set, credentials=[CREDENTIAL])), exc_type=oc.CredentialError)
    local("set with nine members", "CredentialError", lambda: oc.CredentialSet(dict(the_set, credentials=[
        {"type": "values", "values": {"n": str(i)}} for i in range(9)])), exc_type=oc.CredentialError)
    def nested() -> str:
        cs = oc.CredentialSet(dict(the_set, credentials=[CREDENTIAL, dict(the_set)]))
        sent.clear()
        cs.send("GET", SERVICE + "/x", transport=recording)
        if cs.ignored != 1 or len(sent) != 1:
            raise AssertionError(f"ignored {cs.ignored}, sent {len(sent)}")
        return "the inner set is ignored, the http member is used"
    control("set inside a set: the inner set is ignored", nested)

    def unknown_member() -> str:
        cs = oc.CredentialSet(dict(the_set, credentials=[CREDENTIAL, {"type": "kerberos", "ticket": "t"}]))
        sent.clear()
        cs.send("GET", SERVICE + "/x", transport=recording)
        if [m["type"] for m in cs.for_application] != ["kerberos"] or len(sent) != 1:
            raise AssertionError(f"for the application {cs.for_application}, sent {len(sent)}")
        return "the kerberos member is handed to the application, the http member is used"
    control("set with a member of an unknown type", unknown_member)
    def member_expires() -> str:
        cs = oc.CredentialSet(dict(the_set, credentials=[dict(CREDENTIAL, expires=int(time.time()) - 10),
                                                         {"type": "values", "values": {}}]))
        sent.clear()
        cs.send("GET", SERVICE + "/x", transport=recording)
        return f"a member's past expires is ignored, the set's expires counts: {len(sent)} sent"
    control("set member with its own expires: ignored", member_expires)
    report("fake" not in repr(hs) and "files-key" not in repr(hs), "set never shows a secret in repr", repr(hs))

    # ---------------- discovery (s3.3)
    service_doc = {"oasi": "0.0.1-draft", "type": "service", "service": SERVICE, "name": "Notes", "permissions": []}

    def well_known(doc: Any, status: int = 200, ctype: str = "application/json") -> None:
        fake.documents[WELL_KNOWN] = (status, ctype, json.dumps(doc).encode() if not isinstance(doc, bytes) else doc)

    well_known(dict(service_doc, authority=AUTH))
    found = oc.discover(SERVICE, fake)
    report(found.kind == "authority" and found.authority == AUTH, "case 1: a description naming an Authority that lists the service",
           f"{found.kind} {found.authority}")
    picked, source, _ = oc.find_authority(SERVICE, "https://configured.example", transport=fake)
    report(source == "configured", "case 1 with a configured Authority: the well-known one does not replace it by itself",
           f"{picked} ({source})")
    picked, source, _ = oc.find_authority(SERVICE, "https://configured.example", prefer_well_known=True, transport=fake)
    report(source == "well-known" and picked == AUTH, "case 1 when the owner chose the well-known Authority", f"{picked} ({source})")
    well_known(dict(service_doc, authority="https://other-authority.example"))
    fake.documents["https://other-authority.example"] = (200, "application/json", json.dumps(
        dict(fake.metadata(), authority="https://other-authority.example", services=[])).encode())
    found = oc.discover(SERVICE, fake)
    report(found.kind == "none", "case 1, but the named Authority does not list the service", f"{found.kind}: {found.detail}")
    well_known(dict(service_doc, authority="http://authority.example"))
    found = oc.discover(SERVICE, fake)
    report(found.kind == "none", "case 1 naming an Authority over plain http", f"{found.kind}: {found.detail}")

    operated = dict(service_doc, connection={"inputs": {}}, procedures={"grant": [], "revoke": []}, note_from_service="kept as published")
    well_known(operated)
    found = oc.discover(SERVICE, fake)
    report(found.kind == "operated" and found.document == operated, "case 2: a description that says how the service is operated",
           f"{found.kind}, document kept: {found.document == operated}")
    proposals: list[dict] = []

    def receipt(p: dict, c: str) -> tuple[int, str, bytes]:
        proposals.append(p)
        return jose(fake.sign({"oasi": "0.0.1-draft", "type": "receipt", "id": oc.new_id(), "time": int(time.time()),
                               "authority": AUTH, "reply_to": p["id"], "proposal": p["id"],
                               "proposal_hash": oc.message_hash(c), "status": "pending", "checks": []}))
    fake.handler = receipt

    def propose_published() -> str:
        _, rec = client.propose_published(found)
        sent_p = proposals[-1]
        if sent_p["description"] != operated or sent_p.get("source") != WELL_KNOWN:
            raise AssertionError(f"description changed or source {sent_p.get('source')!r}")
        return f"receipt {rec.status}; description unchanged; source={sent_p['source']}"
    control("case 2: the published document is proposed unchanged, its address in source", propose_published)
    templated = dict(operated, service="{connection.origin}")
    well_known(templated)
    found = oc.discover(SERVICE, fake)
    report(found.kind == "operated" and found.document == templated,
           "case 2 with service a template over the connection (read at the service's origin)",
           f"{found.kind}, service {templated['service']!r}")
    def propose_templated() -> str:
        client.propose_published(found)
        if proposals[-1]["description"] != templated or proposals[-1].get("source") != WELL_KNOWN:
            raise AssertionError("description changed or wrong source")
        return f"description unchanged, source={proposals[-1]['source']}"
    control("case 2 with a template: proposed unchanged, source the well-known address", propose_templated)
    well_known(dict(operated, service="https://other.example"))
    found = oc.discover(SERVICE, fake)
    report(found.kind == "none", "case 2 whose service is another URI (not a template)", f"{found.kind}: {found.detail}")
    well_known(dict(operated, service="https://{tenant}.example"))
    found = oc.discover(SERVICE, fake)
    report(found.kind == "none", "case 2 whose service is a template over something other than the connection",
           f"{found.kind}: {found.detail}")
    well_known(dict(service_doc, service="{connection.origin}", authority=AUTH))
    found = oc.discover(SERVICE, fake)
    report(found.kind == "none", "a document with authority and a templated service (case 1 names the URI itself)",
           f"{found.kind}: {found.detail}")
    local("proposal source that is not http(s)", "ValueError", lambda: client.propose(operated, source="ftp://notes.example/oasi"),
          exc_type=ValueError)
    local("proposal source longer than 2048 characters", "ValueError",
          lambda: client.propose(operated, source="https://notes.example/" + "a" * 2048), exc_type=ValueError)

    for label, setup in (("case 3: 404 at the well-known address", lambda: well_known(b'{"error":"not_found"}', 404)),
                         ("case 3: a document for another service URI", lambda: well_known(dict(service_doc, service="https://other.example", authority=AUTH))),
                         ("case 3: a unsupported-version document", lambda: well_known(dict(service_doc, oasi="unsupported-version", authority=AUTH))),
                         ("case 3: a document served as text/html", lambda: well_known(dict(service_doc, authority=AUTH), ctype="text/html")),
                         ("case 3: a description with neither authority nor connection and procedures", lambda: well_known(service_doc)),
                         ("case 3: a document with a repeated member", lambda: well_known(b'{"oasi":"0.0.1-draft","type":"service","service":"https://notes.example","permissions":[],"authority":"https://x.example","authority":"https://authority.example"}'))):
        setup()
        found = oc.discover(SERVICE, fake)
        report(found.kind == "none", label, f"{found.kind}: {found.detail}")
    well_known(b"", 302)
    before = len(fake.gets)
    found = oc.discover(SERVICE, fake)
    report(found.kind == "none" and len(fake.gets) - before == 1, "case 3: a redirect is not followed",
           f"{found.kind} after {len(fake.gets) - before} GET: {found.detail}")
    before = len(fake.gets)
    found = oc.discover("http://notes.example", fake)
    report(found.kind == "none" and len(fake.gets) == before, "the well-known document of a public http service is not read",
           f"{found.kind}: {found.detail}")
    fake.documents.clear()

    # ---------------- what the client sends (s4.1, s2.1 rule 2)
    def build(**over: Any) -> Any:
        p = {"oasi": "0.0.1-draft", "type": "request", "id": oc.new_id(), "time": int(time.time()), "authority": AUTH,
             "service": SERVICE, "subject": {"name": "dev-agent", "key": oc.public_jwk(subject)}, "permissions": PERMS,
             "purpose": "deviation test", "ttl": 600}
        p.update(over)
        return oc.validate_request(p, fake.description)
    local("request: subject.name made of U+3000 and U+0085 (White_Space)", "ValueError",
          lambda: build(subject={"name": "\u3000\u0085", "key": oc.public_jwk(subject)}), exc_type=ValueError)
    control("control: subject.name U+001C is not White_Space, so it is not only white space",
            lambda: f"accepted: {build(subject={'name': chr(0x1c), 'key': oc.public_jwk(subject)}) is None}")
    local("request: client.name of 201 characters", "ValueError", lambda: build(client={"name": "c" * 201}), exc_type=ValueError)
    local("request: subject.key with a 33-byte x", "ValueError", lambda: build(subject={"name": "s", "key": dict(
        oc.public_jwk(subject), x=oc.b64u_encode(b"\0" + oc.b64u_decode(oc.public_jwk(subject)["x"])))}), exc_type=ValueError)

    passed = sum(results)
    print(f"\n{passed}/{len(results)} deviation checks passed")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
