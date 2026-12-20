"""Check every value of the OASI 0.0.1-draft test vectors with oasi_client.py.

Usage: python check_vectors.py [path/to/0.0.1-draft.json]
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Callable

from cryptography.hazmat.primitives.asymmetric import ec

import oasi_client as oc

DEFAULT = Path(__file__).resolve().parent.parent.parent / "spec" / "vectors" / "0.0.1-draft.json"
results: list[bool] = []


def check(name: str, fn: Callable[[], Any]) -> None:
    """Run one check: fn returns a detail string (pass) or raises (fail)."""
    try:
        detail = fn()
        ok = True
    except Exception as exc:  # noqa: BLE001 - every failure is reported
        detail, ok = f"{type(exc).__name__}: {exc}", False
    results.append(ok)
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  ({detail})" if detail else ""))


def equal(got: Any, want: Any, what: str) -> str:
    if got != want:
        raise AssertionError(f"{what}: got {got!r}, want {want!r}")
    return f"{what} ok"


def refused(fn: Callable[[], Any], reason: str) -> str:
    try:
        fn()
    except oc.Refused as exc:
        if exc.reason != reason:
            raise AssertionError(f"refused for {exc.reason!r} ({exc.detail}), expected {reason!r}") from None
        return f"refused: {exc.reason}: {exc.detail}"
    raise AssertionError("accepted")


def main() -> int:
    v = json.loads(Path(sys.argv[1] if len(sys.argv) > 1 else DEFAULT).read_text("utf-8"))
    check("vectors name 0.0.1-draft", lambda: equal(v["oasi"], oc.VERSION, "oasi"))

    # --- keys and thumbprints (s2.1)
    privs: dict[str, ec.EllipticCurvePrivateKey] = {}
    for who in ("client", "authority", "subject"):
        pair = v["keys"][who]
        check(f"thumbprint {who}", lambda p=pair, w=who: equal(oc.thumbprint(p["public"]), v["thumbprints"][w], "thumbprint"))
        check(f"public key {who} is a P-256 point", lambda p=pair: (oc.public_key_from_jwk(p["public"]), "on curve")[1])
        privs[who] = oc.private_key_from_jwk(pair["private"])
        check(f"private key {who} matches its public key",
              lambda p=pair, w=who: equal(oc.public_jwk(privs[w]), {k: p["public"][k] for k in ("kty", "crv", "x", "y")}, "x,y"))
        check(f"private JWK {who} refused as a public key",
              lambda p=pair: refused(lambda: oc.public_key_from_jwk(p["private"]), "jwk_private"))
        check(f"public key {who}: x and y are 43 characters in the canonical form (s2.1 rule 2)",
              lambda p=pair: equal([(len(p["public"][c]), oc.b64u_encode(oc.b64u_decode(p["public"][c])) == p["public"][c])
                                    for c in ("x", "y")], [(43, True), (43, True)], "length, canonical"))

    # the same client point written differently is refused: it would have another thumbprint (s2.1 rule 2)
    cpub = {k: v["keys"]["client"]["public"][k] for k in ("kty", "crv", "x", "y")}
    long_x = dict(cpub, x=oc.b64u_encode(b"\0" + oc.b64u_decode(cpub["x"])))
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    # the last of 43 characters carries 4 bits of data and 2 spare bits: set one spare bit
    spare = dict(cpub, x=cpub["x"][:-1] + alphabet[alphabet.index(cpub["x"][-1]) | 1])
    check("client key with a 33-byte x (leading zero) is refused, its thumbprint differs",
          lambda: refused(lambda: oc.public_key_from_jwk(long_x), "jwk_coordinate")
          + f"; thumbprint {oc.thumbprint(long_x)} != {v['thumbprints']['client']}")
    check("client key whose x has a non-zero spare bit (same 32 bytes) is refused",
          lambda: refused(lambda: oc.public_key_from_jwk(spare), "jwk_coordinate")
          + f"; thumbprint {oc.thumbprint(spare)} != {v['thumbprints']['client']}")
    check("client key whose x is padded with '=' is refused",
          lambda: refused(lambda: oc.public_key_from_jwk(dict(cpub, x=cpub["x"] + "=")), "jwk_coordinate"))

    authority = "https://authority.example"
    meta = {"oasi": "0.0.1-draft", "type": "authority", "authority": authority, "name": "Example Authority",
            "keys": [dict(v["keys"]["authority"]["public"], kid=v["thumbprints"]["authority"])], "services": []}
    keys = oc.check_metadata(meta, authority)
    check("metadata built from the vectors lists the authority kid",
          lambda: equal(list(keys), [v["thumbprints"]["authority"]], "kids"))

    # --- client messages: signature, payload, hash (s2.1, s2.2)
    sent: dict[str, oc.SentMessage] = {}
    for name in ("request", "request_not_ascii", "status", "revoke"):
        vec = v[name]
        msg = oc.verify_client_message(vec["compact"])  # raises if bad; reported below
        check(f"{name}: signature verifies with the jwk it carries",
              lambda n=name: (oc.verify_client_message(v[n]["compact"]), "ES256 ok")[1])
        check(f"{name}: signed by the client key", lambda m=msg: equal(m.key_thumbprint, v["thumbprints"]["client"], "thumbprint"))
        check(f"{name}: header is alg, typ, jwk", lambda m=msg: equal(m.header, {"alg": "ES256", "typ": "oasi+jws", "jwk": {
            k: v["keys"]["client"]["public"][k] for k in ("kty", "crv", "x", "y")}}, "header"))
        check(f"{name}: payload decodes to the vector payload", lambda m=msg, n=name: equal(m.payload, v[n]["payload"], "payload"))
        if "hash" in vec:
            check(f"{name}: hash", lambda n=name: equal(oc.message_hash(v[n]["compact"]), v[n]["hash"], "hash"))
        sent[name] = oc.SentMessage(vec["compact"], msg.payload)
    check("request: payload passes the client's own request checks",
          lambda: (oc.validate_request(v["request"]["payload"]), "valid")[1])
    check("request_not_ascii: payload part is raw UTF-8 and round-trips",
          lambda: equal(oc.json_loads(oc.b64u_decode(v["request_not_ascii"]["compact"].split(".")[1]))["purpose"],
                        v["request_not_ascii"]["payload"]["purpose"], "purpose"))
    check("re-signing the request bytes gives the same hash (s2.2)",
          lambda: equal(oc.message_hash(oc.sign_raw(oc.b64u_decode(v["request"]["compact"].split(".")[0]),
                                                    oc.b64u_decode(v["request"]["compact"].split(".")[1]), privs["client"])),
                        v["request"]["hash"], "hash"))

    # --- Authority answers: every check of s4.2
    request = sent["request"]
    for name, reply_to in (("pending", request.id), ("decision", sent["status"].id), ("revoked", sent["revoke"].id)):
        vec = v[name]
        check(f"{name}: signature verifies with the listed kid",
              lambda n=name: (oc.verify_authority_message(v[n]["compact"], keys), "ES256 ok")[1])
        check(f"{name}: payload decodes to the vector payload",
              lambda n=name: equal(oc.verify_authority_message(v[n]["compact"], keys).payload, v[n]["payload"], "payload"))
        check(f"{name}: passes every decision check (s4.2)",
              lambda n=name, r=reply_to: "status " + oc.check_decision(
                  v[n]["compact"], keys=keys, authority=authority, reply_to=r, request=request).status)
        check(f"{name}: request_hash is the hash of the request",
              lambda n=name: equal(v[n]["payload"]["request_hash"], v["request"]["hash"], "request_hash"))
    check("pending: approval.code is six decimal digits",
          lambda: equal(oc.CODE_RE.fullmatch(v["pending"]["payload"]["approval"]["code"]) is not None, True, "code"))
    check("decision as an answer to another message is refused (reply_to)",
          lambda: refused(lambda: oc.check_decision(v["decision"]["compact"], keys=keys, authority=authority,
                                                    reply_to=sent["revoke"].id, request=request), "reply_to"))
    check("decision for another request is refused (request)",
          lambda: refused(lambda: oc.check_decision(v["decision"]["compact"], keys=keys, authority=authority,
                                                    reply_to=sent["status"].id, request=sent["request_not_ascii"]), "request"))
    check("decision read from another Authority URL is refused (authority)",
          lambda: refused(lambda: oc.check_decision(v["decision"]["compact"], keys=keys, authority=authority + "/",
                                                    reply_to=sent["status"].id, request=request), "authority"))

    # --- sealing (s2.4), reproduced from the ephemeral key and nonce
    s = v["sealing"]
    eph = oc.private_key_from_jwk(s["ephemeral"]["private"])
    subject_pub = oc.public_key_from_jwk(v["keys"]["subject"]["public"])
    z = eph.exchange(ec.ECDH(), subject_pub)
    check("sealing: Z from ephemeral private and subject public", lambda: equal(oc.b64u_encode(z), s["z"], "z"))
    check("sealing: Z from subject private and ephemeral public",
          lambda: equal(oc.b64u_encode(privs["subject"].exchange(ec.ECDH(), oc.public_key_from_jwk(s["ephemeral"]["public"]))), s["z"], "z"))
    check("sealing: content key (Concat KDF)", lambda: equal(oc.b64u_encode(oc.concat_kdf(z)), s["content_key"], "content_key"))
    header_bytes = oc.b64u_decode(s["protected_header"])
    check("sealing: protected header has alg, enc, typ and the ephemeral public key as epk",
          lambda: equal(oc.json_loads(header_bytes), {"alg": "ECDH-ES", "enc": "A256GCM", "typ": "oasi+jwe",
                                                      "epk": {k: s["ephemeral"]["public"][k] for k in ("kty", "crv", "x", "y")}}, "header"))
    check("sealing: plaintext parses to the credential", lambda: equal(oc.json_loads(s["plaintext"]), v["credential"], "credential"))
    check("sealing: nonce is 96 bits", lambda: equal(len(oc.b64u_decode(s["iv"])), 12, "nonce bytes"))
    # Appendix B: seal the bytes of sealing.plaintext under sealing.protected_header, same key and nonce
    resealed = oc.seal(s["plaintext"].encode("utf-8"), v["keys"]["subject"]["public"], ephemeral=eph,
                       iv=oc.b64u_decode(s["iv"]), header=header_bytes)
    check("sealing: plaintext bytes under the given header, key and nonce give exactly sealing.sealed",
          lambda: equal(resealed, s["sealed"], "sealed"))
    my_header = oc.json_bytes({"alg": "ECDH-ES", "enc": "A256GCM", "typ": "oasi+jwe", "epk": oc.public_jwk(eph)})
    mine = oc.seal(v["credential"], v["keys"]["subject"]["public"], ephemeral=eph, iv=oc.b64u_decode(s["iv"]), header=my_header)
    check("sealing: this client's own header and JSON (same member order) give sealing.sealed too",
          lambda: equal(mine, s["sealed"], "sealed"))
    other_order = oc.json_bytes({"epk": oc.public_jwk(eph), "typ": "oasi+jwe", "enc": "A256GCM", "alg": "ECDH-ES"})
    reordered = oc.seal(oc.json_bytes(dict(reversed(list(v["credential"].items())))), v["keys"]["subject"]["public"],
                        ephemeral=eph, iv=oc.b64u_decode(s["iv"]), header=other_order)
    check("sealing: another member order gives another text that opens to the same credential",
          lambda: equal((reordered != s["sealed"], oc.open_sealed(reordered, privs["subject"])), (True, v["credential"]), "opened"))
    check("sealing: sealed equals decision grant.credential",
          lambda: equal(s["sealed"], v["decision"]["payload"]["grant"]["credential"], "credential"))
    check("sealing: first part is the protected header", lambda: equal(s["sealed"].split(".")[0], s["protected_header"], "part 1"))
    check("sealing: encrypted key part is empty", lambda: equal(s["sealed"].split(".")[1], "", "part 2"))
    check("opening: sealing.sealed opens with the subject key to the credential",
          lambda: equal(oc.open_sealed(s["sealed"], privs["subject"]), v["credential"], "credential"))
    decision = oc.check_decision(v["decision"]["compact"], keys=keys, authority=authority,
                                 reply_to=sent["status"].id, request=request)
    check("opening: the decision's credential opens with the subject key",
          lambda: equal(decision.open_credential(privs["subject"]), v["credential"], "credential"))
    check("opening: the credential does not open with another key",
          lambda: refused(lambda: oc.open_sealed(s["sealed"], privs["client"]), "jwe_decrypt"))
    check("holder: the opened credential attaches to its origin only",
          lambda: equal((oc.HttpCredential(v["credential"]).applies_to("https://NOTES.example:443/x"),
                         oc.HttpCredential(v["credential"]).applies_to("https://notes.example:8443/x")), (True, False), "origin"))

    # --- error body (s3.1)
    e = v["error"]
    check("error: body has a code and a message", lambda: equal(sorted(e["body"]), ["error", "message"], "members"))
    check("error: conflict is answered with 409", lambda: equal((e["body"]["error"], e["status"]), ("conflict", 409), "code/status"))
    check("error: read as an unsigned ErrorAnswer", lambda: equal(oc._error_from(oc.HttpResponse(
        e["status"], {"content-type": "application/json"}, json.dumps(e["body"]).encode())).code, "conflict", "code"))

    # --- refuse (Appendix B): read each case as the kind of message `as` names, the way its receiver
    # does, and require the machine-readable `reason`. This client's reason codes are those words.
    # `encoding`: base64url not in its one form, also where the signature is valid for the text.
    reasons = {"signature", "unknown_key", "key_carried", "key_named", "encoding"}
    check("refuse: every case has name, reason and as; reasons are the words of Appendix B",
          lambda: equal([(sorted(set(c) - {"compact"}), c["reason"] in reasons) for c in v["refuse"]],
                        [(["as", "name", "reason"], True)] * len(v["refuse"]), "members"))
    for case in v["refuse"]:
        label = f"refuse as {case['as']}, reason {case['reason']} [{case['name']}]"
        if case["as"] == "decision":  # a client reading the answer to its status message (s4.2)
            rereads: list[str] = []

            def lookup(kid: str, rr: list = rereads) -> Any:  # an unknown kid: metadata read again, once (s3.2)
                if kid not in keys:
                    rr.append(kid)
                    return oc.check_metadata(meta, authority).get(kid)
                return keys[kid]

            def run(c=case, lk=lookup) -> Any:
                return oc.check_decision(c["compact"], keys=lk, authority=authority, reply_to=sent["status"].id,
                                         request=request)
            check(label, lambda c=case, f=run: refused(f, c["reason"]))
            if case["reason"] == "encoding":  # the text as written verifies: only its form is wrong
                def lenient_verify(c=case) -> str:
                    import base64
                    h, p, sg = c["compact"].split(".")
                    sig = base64.urlsafe_b64decode(sg + "=" * (-len(sg) % 4))
                    ok = oc._es256_verify(keys[v["thumbprints"]["authority"]], f"{h}.{p}".encode(), sig)
                    return equal(ok, True, "signature valid for the text as written")
                check(f"{label}: the signature is valid for the text as written", lenient_verify)
            if case["reason"] == "unknown_key":
                check(f"{label}: metadata was read again exactly once", lambda rr=rereads: equal(len(rr), 1, "re-reads"))
        elif case["as"] == "request":  # an Authority reading a client message (s2.1 rule 4)
            check(label, lambda c=case: refused(lambda: oc.verify_client_message(c["compact"]), c["reason"]))
        else:
            check(label, lambda c=case: (_ for _ in ()).throw(AssertionError(f"unknown 'as' {c['as']}")))

    passed = sum(results)
    print(f"\n{passed}/{len(results)} checks passed")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
