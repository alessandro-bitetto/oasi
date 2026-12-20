"""Interoperability run of oasi_client.py against a live OASI 0.0.1-draft Authority.

Usage: python interop.py [authority-url]
Expectations come from the specification text, not from what the Authority happens to do.
"""
from __future__ import annotations

import json
import sys
import time
import traceback
from typing import Any, Callable, Optional

import oasi_client as oc

AUTH = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:47210"
STATUS_OF = {"invalid_message": {400, 413, 415}, "unsupported_version": {400}, "wrong_authority": {400},
             "unknown_service": {404}, "invalid_request": {400}, "not_allowed": {403}, "unknown_request": {404},
             "conflict": {409}, "unsupported": {501}, "not_found": {404}, "internal": {500}}  # s3.1
results: list[tuple[str, bool]] = []
infos: list[str] = []


def case(name: str, fn: Callable[[], str]) -> None:
    """Run one case; fn returns what was seen (PASS) or raises (FAIL)."""
    try:
        seen, ok = fn(), True
    except AssertionError as exc:
        seen, ok = str(exc), False
    except Exception as exc:  # noqa: BLE001
        seen, ok = f"{type(exc).__name__}: {exc}", False
        if "-v" in sys.argv:
            traceback.print_exc()
    results.append((name, ok))
    print(f"{'PASS' if ok else 'FAIL'}  {name}: {seen}")


def info(name: str, fn: Callable[[], str]) -> None:
    """Something the specification leaves open: report what the Authority did, count nothing."""
    try:
        seen = fn()
    except Exception as exc:  # noqa: BLE001
        seen = f"{type(exc).__name__}: {exc}"
    infos.append(name)
    print(f"INFO  {name}: {seen}")


def expect(cond: bool, seen: str) -> str:
    if not cond:
        raise AssertionError(seen)
    return seen


# ------------------------------------------------------------------ setup

key = oc.generate_key()
other_key = oc.generate_key()
client = oc.OasiClient(AUTH, key, client_name="oasi-python-interop")
other = oc.OasiClient(AUTH, other_key, client_name="oasi-python-interop-other")
subject = oc.generate_key()
state: dict[str, Any] = {}


def now() -> int:
    return int(time.time())


def base_request(purpose: str = "interop: read the ops notebook", **over: Any) -> dict:
    p = {"oasi": "0.0.1-draft", "type": "request", "id": oc.new_id(), "time": now(), "authority": AUTH,
         "service": state["service"], "subject": {"name": "interop-agent", "key": oc.public_jwk(subject)},
         "permissions": [{"id": "notes.read", "parameters": {"notebook": "ops"}}], "purpose": purpose, "ttl": 600,
         "client": {"name": "oasi-python-interop"}}
    p.update(over)
    return {k: v for k, v in p.items() if v is not None}


def raw_post(body: bytes, content_type: str = "application/jose") -> oc.HttpResponse:
    return oc.http_request("POST", AUTH, {"content-type": content_type}, body, 30)


def expect_error(compact_or_body: str | bytes, code: str, content_type: str = "application/jose") -> str:
    """POST something and require the error `code` (decided on `error` alone, s3.1); also report the status."""
    body = compact_or_body.encode() if isinstance(compact_or_body, str) else compact_or_body
    r = raw_post(body, content_type)
    if r.status < 400:
        try:  # do not leave an access the Authority should not have granted
            client.revoke(oc.SentMessage.from_compact(body.decode().strip()))
        except Exception:  # noqa: BLE001
            pass
        raise AssertionError(f"HTTP {r.status} {r.media_type}, expected error {code}")
    err = oc._error_from(r)
    status_note = "" if r.status in STATUS_OF.get(err.code, {r.status}) else f" [status {r.status} not in table for {err.code}]"
    if err.code != code or status_note:
        raise AssertionError(f"got {err.code} ({r.status}) {err.message!r}, expected {code}{status_note}")
    return f"{err.code} ({r.status}) {err.message!r}"


def sign(payload: dict, k: oc.PrivateKey = key, header: Optional[dict] = None) -> str:
    return oc.sign_message(payload, k, header)


def sign_bytes(payload: bytes, k: oc.PrivateKey = key) -> str:
    """Sign exact payload bytes under the client header (for repeated members and number forms)."""
    return oc.sign_raw(oc.json_bytes(oc.client_header(k)), payload, k)


def with_numbers(p: dict, **written: str) -> bytes:
    """JSON bytes of `p` with the named top-level members written exactly as given."""
    p = dict(p, **{m: f"__{m}__" for m in written})
    out = oc.json_bytes(p)
    for m, text in written.items():
        out = out.replace(f'"__{m}__"'.encode(), text.encode())
    return out


def accept(compact: str, content_type: str = "application/jose", body: Optional[bytes] = None) -> oc.Decision:
    """POST a request the Authority must take, check its decision as the client does, then revoke it."""
    r = raw_post(body if body is not None else compact.encode(), content_type)
    req = oc.SentMessage.from_compact(compact)
    d = oc.check_decision(oc.signed_answer(r), keys=client._key_lookup(), authority=AUTH, reply_to=req.id, request=req)
    client.revoke(req)
    return d


def creds_for(decision: oc.Decision) -> oc.HttpCredential:
    return oc.HttpCredential(decision.open_credential(subject), decision.expires)


# ------------------------------------------------------------------ discovery, metadata, description

def c_metadata() -> str:
    m = client.metadata()
    svc = m["services"][0]
    state["service"], state["description_url"] = svc["service"], svc["description"]
    return f"name={m['name']!r} kid={m['keys'][0]['kid']} services={[s['service'] for s in m['services']]} proposals={m.get('proposals')}"


def c_description() -> str:
    d = client.description(state["service"])
    state["desc"] = d
    return (f"service={d['service']} permissions={[p['id'] for p in d['permissions']]} limits={d.get('limits')} "
            f"credential={d.get('credential')}")


def c_discovery() -> str:
    # s3.3: the Notes service answers 404 at its well-known address: case 3, the configured Authority is used.
    picked, source, found = oc.find_authority(state["service"], configured=AUTH, prefer_well_known=True)
    known = client.knows(state["service"])
    return expect(found.kind == "none" and picked == AUTH and source == "configured" and known,
                  f"{found.url}: case 3 ({found.detail.strip()}); configured {picked} used ({source}), "
                  f"and it lists the service: {known}")


# ------------------------------------------------------------------ granted request and the credential

def c_granted() -> str:
    req, first = client.request(state["service"], "interop-agent", subject,
                                [{"id": "notes.read", "parameters": {"notebook": "ops"}}],
                                "interop: read the ops notebook", 600)
    state["granted_req"] = req
    d = first if first.status != "pending" else client.wait_for_decision(req, timeout=30)
    state["granted"] = d
    ev = d.grant.get("evidence") if d.grant else None
    return expect(d.status == "granted", f"first answer {first.status}"
                  + (f" (code {first.approval_code})" if first.status == "pending" else "")
                  + f", then {d.status}; expires in {(d.expires or 0) - d.payload['time']}s; evidence={ev}")


def c_open() -> str:
    cred = state["granted"].open_credential(subject)
    want = state["desc"].get("credential", {}).get("origins")
    h = oc.HttpCredential(cred, state["granted"].expires)
    state["holder"] = h
    same = all(any(oc.same_origin(o, w) for w in want) for o in cred["origins"]) if want else True
    return expect(cred["type"] == "http" and same,
                  f"type={cred['type']} origins={cred['origins']} headers={sorted(cred.get('headers', {}))} "
                  f"query={sorted(cred.get('query', {}))} (values hidden); origins within the description's: {same}")


def c_use_allowed() -> str:
    url = state["holder"].origins[0] + "/notebooks/ops/notes"
    r = state["holder"].send("GET", url)
    return expect(r.status == 200, f"GET {url} -> {r.status} {r.body[:80]!r}")


def c_use_outside() -> str:
    h = state["holder"]
    r1 = h.send("GET", h.origins[0] + "/notebooks/finance/notes")
    r2 = h.send("POST", h.origins[0] + "/notebooks/ops/notes", {"content-type": "application/json"}, b'{"text":"x"}')
    return expect(r1.status in (401, 403) and r2.status in (401, 403),
                  f"GET finance -> {r1.status} {r1.body[:60]!r}; POST ops (write) -> {r2.status} {r2.body[:60]!r}")


def c_holder_origin() -> str:
    # s6 rule 1: a request to an origin the credential does not list is not sent at all.
    sent: list[str] = []

    def counting(m: str, u: str, *a: Any, **kw: Any) -> oc.HttpResponse:
        sent.append(u)
        return oc.http_request(m, u, *a, **kw)
    out = []
    for url in (AUTH + "/notebooks/ops/notes", "http://localhost:47211/notebooks/ops/notes",
                "https://127.0.0.1:47211/notebooks/ops/notes", "http://127.0.0.1:47212/notebooks/ops/notes"):
        try:
            state["holder"].send("GET", url, {"Authorization": "mine"}, transport=counting)
            out.append(f"{url}: SENT")
        except oc.CredentialError:
            out.append(f"{url}: refused")
    return expect(not sent, f"{'; '.join(out)}; requests that left: {len(sent)}")


def c_list_granted() -> str:
    lst = client.list()
    req = state["granted_req"]
    entry = next((e for e in lst.requests if e["request"] == req.id), None)
    return expect(entry is not None and entry["request_hash"] == req.hash and entry["status"] == "granted"
                  and entry["subject"] == "interop-agent" and "expires" in entry,
                  f"{len(lst.requests)} entries; ours: {entry}")


def c_resend_same() -> str:
    req = state["granted_req"]
    d = client.send_request(req)
    return expect(d.status == "granted" and d.payload["id"] != state["granted"].payload["id"],
                  f"same bytes again -> {d.status}, reply_to={d.payload['reply_to']} request_hash matches, new decision id")


def c_resend_conflict() -> str:
    req = state["granted_req"]
    p = dict(req.payload, purpose="interop: a different purpose under the same id")
    return expect_error(sign(p), "conflict")


def c_revoke() -> str:
    d = client.revoke(state["granted_req"])
    state["revoked"] = d
    g = d.grant or {}
    return expect(d.status == "revoked" and "credential" not in g
                  and g.get("evidence", {}).get("removed") in ("service", "unconfirmed", "expiry"),
                  f"status={d.status} reason={d.reason!r} grant without credential, evidence.removed={g.get('evidence', {}).get('removed')}")


def c_after_revoke_use() -> str:
    url = state["holder"].origins[0] + "/notebooks/ops/notes"
    r = state["holder"].send("GET", url)
    return expect(r.status in (401, 403), f"GET {url} with the revoked credential -> {r.status} {r.body[:60]!r}")


def c_list_after_revoke() -> str:
    ids = client.list().ids()
    return expect(state["granted_req"].id not in ids, f"revoked request listed: {state['granted_req'].id in ids}; {len(ids)} entries")


def c_revoke_closed() -> str:
    d = client.revoke(state["granted_req"])
    return expect(d.status == "revoked", f"revoke of a revoked request -> {d.status} (nothing changes)")


def c_status_closed() -> str:
    d = client.status(state["granted_req"])
    return expect(d.status == "revoked" and "credential" not in (d.grant or {}),
                  f"status of the revoked request -> {d.status}, no credential")


# ------------------------------------------------------------------ pending with a code, status with wait

def c_pending() -> str:
    req, d = client.request(state["service"], "interop-agent", subject,
                            [{"id": "notes.read", "parameters": {"notebook": "ops"}}],
                            "interop: hold me for a while", 600)
    state["held_req"], state["held_first"] = req, d
    return expect(d.status == "pending" and d.approval_code is not None,
                  f"status={d.status} verification code {d.approval_code} url={d.approval_url}")


def c_code_stable() -> str:
    d = client.status(state["held_req"], wait=0)
    return expect(d.status == "pending" and d.approval_code == state["held_first"].approval_code,
                  f"second pending decision code {d.approval_code} == {state['held_first'].approval_code}")


def c_status_wait() -> str:
    t0 = time.monotonic()
    d = client.status(state["held_req"], wait=20)
    took = time.monotonic() - t0
    state["held_decision"] = d
    return expect(d.status == "granted" and 1.0 < took < 19.0,
                  f"status wait=20 held {took:.1f}s and answered {d.status} as soon as it changed")


def c_held_granted() -> str:
    d = state["held_decision"]
    h = creds_for(d)
    r = h.send("GET", h.origins[0] + "/notebooks/ops/notes")
    client.revoke(state["held_req"])
    return expect(r.status == 200, f"held request granted; credential works ({r.status}); revoked afterwards")


def c_wait_granted_immediate() -> str:
    req, d = client.request(state["service"], "interop-agent", subject,
                            [{"id": "notes.read", "parameters": {"notebook": "ops"}}], "interop: wait on a settled one", 60)
    client.wait_for_decision(req, timeout=10)
    t0 = time.monotonic()
    d = client.status(req, wait=20)
    took = time.monotonic() - t0
    client.revoke(req)
    return expect(d.status == "granted" and took < 2, f"status wait=20 on a granted request answered in {took:.2f}s")


def c_revoke_pending() -> str:
    req, d = client.request(state["service"], "interop-agent", subject,
                            [{"id": "notes.read", "parameters": {"notebook": "ops"}}], "interop: hold me, then revoke", 600)
    r = client.revoke(req)
    time.sleep(6)
    later = client.status(req)
    return expect(d.status == "pending" and r.status == "revoked" and r.grant is None and later.status == "revoked",
                  f"pending -> revoke -> {r.status} without grant; 6s later (after the auto-approval time) still {later.status}")


# ------------------------------------------------------------------ denied

def c_denied() -> str:
    req, first = client.request(state["service"], "interop-agent", subject,
                                [{"id": "notes.read", "parameters": {"notebook": "ops"}}], "interop: refuse me please", 600)
    d = first if first.final else client.wait_for_decision(req, timeout=30)
    state["denied_req"] = req
    return expect(d.status == "denied" and d.grant is None,
                  f"first answer {first.status}, final {d.status}, reason={d.reason!r}, no grant")


def c_revoke_denied() -> str:
    d = client.revoke(state["denied_req"])
    return expect(d.status == "denied", f"revoke of a denied request -> {d.status}")


# ------------------------------------------------------------------ other keys, unknown ids

def c_other_key_status() -> str:
    msg = {"oasi": "0.0.1-draft", "type": "status", "id": oc.new_id(), "time": now(), "authority": AUTH,
           "request": state["denied_req"].id}
    return expect_error(sign(msg, other_key), "unknown_request")


def c_other_key_revoke() -> str:
    req, _ = client.request(state["service"], "interop-agent", subject,
                            [{"id": "notes.read", "parameters": {"notebook": "ops"}}], "interop: owned by the first key", 60)
    msg = {"oasi": "0.0.1-draft", "type": "revoke", "id": oc.new_id(), "time": now(), "authority": AUTH, "request": req.id}
    seen = expect_error(sign(msg, other_key), "unknown_request")
    listed = req.id in other.list().ids()
    client.revoke(req)
    return expect(not listed, seen + f"; listed for the other key: {listed}")


def c_unknown_request() -> str:
    msg = {"oasi": "0.0.1-draft", "type": "status", "id": oc.new_id(), "time": now(), "authority": AUTH, "request": oc.new_id()}
    return expect_error(sign(msg), "unknown_request")


# ------------------------------------------------------------------ errors of s3.1

def c_wrong_authority() -> str:
    a = expect_error(sign(base_request(authority=AUTH + "/")), "wrong_authority")
    b = expect_error(sign(base_request(authority="http://localhost:47210")), "wrong_authority")
    return f"trailing slash: {a}; localhost: {b}"


def c_unknown_service() -> str:
    return expect_error(sign(base_request(service="http://127.0.0.1:47299")), "unknown_service")


def c_unknown_permission() -> str:
    return expect_error(sign(base_request(permissions=[{"id": "notes.delete", "parameters": {"notebook": "ops"}}])), "invalid_request")


def c_bad_parameter() -> str:
    a = expect_error(sign(base_request(permissions=[{"id": "notes.read", "parameters": {"notebook": "Ops!"}}])), "invalid_request")
    b = expect_error(sign(base_request(permissions=[{"id": "notes.read"}])), "invalid_request")
    c = expect_error(sign(base_request(ttl=86401)), "invalid_request")
    return f"pattern: {a}; missing: {b}; ttl>max_ttl: {c}"


def c_broken_signature() -> str:
    compact = sign(base_request())
    h, p, s = compact.split(".")
    sig = bytearray(oc.b64u_decode(s))
    sig[10] ^= 1
    return expect_error(f"{h}.{p}.{oc.b64u_encode(bytes(sig))}", "invalid_message")


def c_content_type() -> str:
    a = expect_error(sign(base_request()), "invalid_message", "application/json")
    b = expect_error(sign(base_request()), "invalid_message", "text/plain")
    return f"application/json: {a}; text/plain: {b}"


def c_time_window() -> str:
    a = expect_error(sign(base_request(time=now() - 400)), "invalid_message")
    b = expect_error(sign(base_request(time=now() + 400)), "invalid_message")
    st = {"oasi": "0.0.1-draft", "type": "status", "id": oc.new_id(), "time": now() - 400, "authority": AUTH,
          "request": state["denied_req"].id}
    c = expect_error(sign(st), "invalid_message")
    return f"request -400s: {a}; request +400s: {b}; status -400s: {c}"


def c_retry_outside_window() -> str:
    p = base_request(time=now() - 298, purpose="interop: retried after its time left the window")
    req = oc.SentMessage(sign(p), p)
    first = client.send_request(req)
    time.sleep(4)
    again = client.send_request(req)  # now 302 s old: recognised before the time check (s2.3 rule 2)
    client.revoke(req)
    return expect(again.payload["request_hash"] == req.hash,
                  f"first {first.status}; same bytes 302s after its time -> {again.status} (recognised before the time check)")


def c_unsupported_version() -> str:
    return expect_error(sign(base_request(oasi="unsupported-version")), "unsupported_version")


def c_check_order() -> str:
    a = expect_error(sign(base_request(oasi="unsupported-version", authority="https://elsewhere.example")), "unsupported_version")
    b = expect_error(sign(base_request(id="short", authority="https://elsewhere.example")), "invalid_message")
    c = expect_error(sign(base_request(authority="https://elsewhere.example", service="http://127.0.0.1:47299")), "wrong_authority")
    return f"version before authority: {a}; shape before authority: {b}; authority before service: {c}"


def c_headers() -> str:
    jwk = oc.public_jwk(key)
    out = []
    out.append("kid: " + expect_error(sign(base_request(), header={"alg": "ES256", "typ": "oasi+jws", "kid": oc.thumbprint(jwk)}), "invalid_message"))
    out.append("kid+jwk: " + expect_error(sign(base_request(), header={"alg": "ES256", "typ": "oasi+jws", "jwk": jwk, "kid": oc.thumbprint(jwk)}), "invalid_message"))
    out.append("crit: " + expect_error(sign(base_request(), header={"alg": "ES256", "typ": "oasi+jws", "jwk": jwk, "crit": ["x"], "x": 1}), "invalid_message"))
    out.append("alg es256: " + expect_error(sign(base_request(), header={"alg": "es256", "typ": "oasi+jws", "jwk": jwk}), "invalid_message"))
    out.append("typ JWT: " + expect_error(sign(base_request(), header={"alg": "ES256", "typ": "JWT", "jwk": jwk}), "invalid_message"))
    out.append("jwk with d: " + expect_error(sign(base_request(), header={"alg": "ES256", "typ": "oasi+jws", "jwk": oc.private_jwk(key)}), "invalid_message"))
    return "; ".join(out)


def c_unknown_header_member() -> str:
    jwk = oc.public_jwk(key)
    req = base_request(purpose="interop: unknown header member is ignored")
    compact = sign(req, header={"alg": "ES256", "typ": "oasi+jws", "jwk": dict(jwk, use="sig"), "x-note": "ignored"})
    d = oc.check_decision(client.post(compact), keys=client._key_lookup(), authority=AUTH, reply_to=req["id"],
                          request=oc.SentMessage(compact, req))
    client.revoke(oc.SentMessage(compact, req))
    return f"accepted: {d.status}"


def c_not_utf8() -> str:
    jwk = oc.public_jwk(key)
    payload = oc.json_bytes(base_request(purpose="caf\u00e9")).replace("caf\u00e9".encode(), b"caf\xe9")
    return expect_error(oc.sign_raw(oc.json_bytes({"alg": "ES256", "typ": "oasi+jws", "jwk": jwk}), payload, key), "invalid_message")


def c_shape() -> str:
    out = []
    for label, over in (("ttl 0", {"ttl": 0}), ("ttl 1.5", {"ttl": 1.5}), ("ttl as text", {"ttl": "60"}),
                        ("permission twice", {"permissions": [{"id": "notes.read", "parameters": {"notebook": "ops"}}] * 2}),
                        ("parameter not text", {"permissions": [{"id": "notes.read", "parameters": {"notebook": 7}}]}),
                        ("unknown member in a permission", {"permissions": [{"id": "notes.read", "parameters": {"notebook": "ops"}, "scope": "all"}]}),
                        ("empty permissions", {"permissions": []}),
                        ("purpose only white space", {"purpose": "   "}),
                        ("purpose 2001 chars", {"purpose": "x" * 2001}),
                        ("subject name 201 chars", {"subject": {"name": "n" * 201, "key": oc.public_jwk(subject)}}),
                        ("subject key with d", {"subject": {"name": "s", "key": oc.private_jwk(subject)}}),
                        ("subject key off the curve", {"subject": {"name": "s", "key": dict(oc.public_jwk(subject), y=oc.public_jwk(key)["y"])}}),
                        ("id 15 chars", {"id": "abcdefghijklmno"}),
                        ("time as text", {"time": str(now())}),
                        ("time 1.5", {"time": now() + 0.5}),
                        ("no purpose", {"purpose": None}),
                        ("unknown type", {"type": "decision"})):
        out.append(f"{label}: " + expect_error(sign(base_request(**over)), "invalid_message").split(" '")[0])
    return "; ".join(out)


def c_unknown_member() -> str:
    p = base_request(purpose="interop: an unknown top-level member is ignored", extension={"x": 1})
    req = oc.SentMessage(sign(p), p)
    d = client.send_request(req)
    client.revoke(req)
    return f"accepted: {d.status}"


def c_status_shape() -> str:
    base = {"oasi": "0.0.1-draft", "type": "status", "time": now(), "authority": AUTH}
    rid = state["denied_req"].id
    out = []
    for label, extra in (("request and proposal", {"request": rid, "proposal": rid}), ("neither", {}),
                         ("wait -1", {"request": rid, "wait": -1}), ("wait 1.5", {"request": rid, "wait": 1.5}),
                         ("wait as text", {"request": rid, "wait": "5"})):
        out.append(f"{label}: " + expect_error(sign(dict(base, id=oc.new_id(), **extra)), "invalid_message").split(" '")[0])
    return "; ".join(out)


def c_wait_above_30() -> str:
    d = client.status(state["denied_req"], wait=120)
    return expect(d.status == "denied", f"wait=120 on a final request accepted (treated as 30): {d.status}")


def c_proposal() -> str:
    desc = dict(state["desc"], service="https://new.example")
    msg = {"oasi": "0.0.1-draft", "type": "proposal", "id": oc.new_id(), "time": now(), "authority": AUTH, "description": desc}
    return expect_error(sign(msg), "unsupported")


def c_empty_body() -> str:
    return expect_error(b"", "invalid_message")


def c_not_found() -> str:
    r = oc.http_request("GET", AUTH + "/no/such/path", {}, None, 10)
    err = oc._error_from(r)
    return expect(err.code == "not_found" and r.status == 404, f"{err.code} ({r.status}) {err.message!r}")


def c_large() -> str:
    body = sign(base_request(padding="x" * (300 * 1024)))
    r = raw_post(body.encode())
    if r.status >= 400:
        err = oc._error_from(r)
        return expect(err.code == "invalid_message", f"{len(body)} bytes -> {err.code} ({r.status}) (MAY refuse > 256 KiB)")
    return f"{len(body)} bytes accepted ({r.status}); refusing is a MAY"


def c_resign_same_bytes() -> str:
    p = base_request(purpose="interop: the hash leaves the signature out")
    first = sign(p)
    h, pl, _ = first.split(".")
    second = oc.sign_raw(oc.b64u_decode(h), oc.b64u_decode(pl), key)
    req = oc.SentMessage(first, p)
    client.send_request(req)
    d = client.send_request(oc.SentMessage(second, p))
    client.revoke(req)
    return expect(second != first and d.payload["request_hash"] == req.hash,
                  f"new signature over the same bytes -> {d.status}, same request_hash (no conflict)")


def c_conflict_variants() -> str:
    p = base_request(purpose="interop: conflict variants")
    req = oc.SentMessage(sign(p), p)
    client.send_request(req)
    a = expect_error(sign(p, other_key), "conflict")
    b = expect_error(sign({k: p[k] for k in reversed(list(p))}), "conflict")
    client.revoke(req)
    return f"same payload signed by another key: {a.split(' ')[0]}; same members in another order (other bytes): {b.split(' ')[0]}"


def c_two_permissions() -> str:
    perms = [{"id": "notes.write", "parameters": {"notebook": "ops"}}, {"id": "notes.read", "parameters": {"notebook": "ops"}}]
    req, _ = client.request(state["service"], "interop-agent", subject, perms, "interop: read and write ops", 60)
    d = client.wait_for_decision(req, timeout=10)
    h = creds_for(d)
    r1 = h.send("GET", h.origins[0] + "/notebooks/ops/notes")
    r2 = h.send("POST", h.origins[0] + "/notebooks/ops/notes", {"content-type": "application/json"}, b'{"text":"interop"}')
    client.revoke(req)
    return expect(d.status == "granted" and r1.status == 200 and r2.status in (200, 201, 204),
                  f"{d.status}; grant.permissions checked as a set; read -> {r1.status}, write -> {r2.status}; "
                  f"entitlements={d.grant['evidence'].get('entitlements')}")


def c_short_wait() -> str:
    req, _ = client.request(state["service"], "interop-agent", subject,
                            [{"id": "notes.read", "parameters": {"notebook": "ops"}}], "interop: hold me (short wait)", 60)
    t0 = time.monotonic()
    d = client.status(req, wait=2)
    took = time.monotonic() - t0
    client.revoke(req)
    return expect(d.status == "pending" and 1.5 < took < 4, f"wait=2 while pending -> {d.status} after {took:.1f}s")


def c_code_points() -> str:
    name = "\U0001F600" * 200  # 200 code points, 400 UTF-16 units, 800 UTF-8 bytes
    req, d = client.request(state["service"], name, subject, [{"id": "notes.read", "parameters": {"notebook": "ops"}}],
                            "\u6771" * 2000, 60)
    client.revoke(req)
    over = expect_error(sign(base_request(subject={"name": name + "\U0001F600", "key": oc.public_jwk(subject)})), "invalid_message")
    return f"name of 200 astral characters and purpose of 2000 CJK characters accepted ({d.status}); 201 -> {over.split(' ')[0]}"


def c_other_ids_not_remembered() -> str:
    req, _ = client.request(state["service"], "interop-agent", subject,
                            [{"id": "notes.read", "parameters": {"notebook": "ops"}}], "interop: status ids", 60)
    st = {"oasi": "0.0.1-draft", "type": "status", "id": oc.new_id(), "time": now(), "authority": AUTH, "request": req.id}
    compact = sign(st)
    a = oc.check_decision(client.post(compact), keys=client._key_lookup(), authority=AUTH, reply_to=st["id"], request=req)
    b = oc.check_decision(client.post(compact), keys=client._key_lookup(), authority=AUTH, reply_to=st["id"], request=req)
    client.revoke(req)
    return f"the same status message twice -> {a.status}, {b.status} (ids of status messages are not remembered)"


def c_pending_listed() -> str:
    req, _ = client.request(state["service"], "interop-agent", subject,
                            [{"id": "notes.read", "parameters": {"notebook": "ops"}}], "interop: hold me (listed)", 60)
    entry = next((e for e in client.list().requests if e["request"] == req.id), None)
    client.revoke(req)
    return expect(entry is not None and entry["status"] == "pending" and "expires" not in entry, f"pending entry: {entry}")


ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def other_forms(jwk: dict) -> list[tuple[str, dict]]:
    """The same point written in forms s2.1 rule 2 forbids."""
    x = jwk["x"]
    return [("33-byte x (leading zero)", dict(jwk, x=oc.b64u_encode(b"\0" + oc.b64u_decode(x)))),
            ("x with a non-zero spare bit", dict(jwk, x=x[:-1] + ALPHABET[ALPHABET.index(x[-1]) | 1])),
            ("x padded with '='", dict(jwk, x=x + "=")),
            ("31-byte x (leading byte dropped, another point)", dict(jwk, x=oc.b64u_encode(oc.b64u_decode(x)[1:])))]


def c_jwk_coordinate_length() -> str:
    # s2.1 rule 2: x and y are 32 bytes, 43 characters, in the one form whose spare bits are zero.
    out = []
    for label, jwk in other_forms(oc.public_jwk(key)):
        p = base_request(purpose=f"interop: header jwk {label}")
        out.append(f"{label}: " + expect_error(sign(p, header={"alg": "ES256", "typ": "oasi+jws", "jwk": jwk}),
                                               "invalid_message").split(" '")[0])
    return "; ".join(out)


def c_subject_key_forms() -> str:
    # s2.1 rule 2 "for every public key in a message, subject.key included"
    out = []
    for label, jwk in other_forms(oc.public_jwk(subject)):
        out.append(f"{label}: " + expect_error(sign(base_request(subject={"name": "s", "key": jwk})),
                                               "invalid_message").split(" '")[0])
    return "; ".join(out)


def c_redirect_policy() -> str:
    # The client never follows a redirect from an Authority: a fake 302 transport must fail, not be followed.
    def t(method: str, url: str, headers: Any, body: Any, timeout: float) -> oc.HttpResponse:
        return oc.HttpResponse(302, {"location": "http://127.0.0.1:47210/elsewhere"}, b"")
    calls: list[str] = []

    def counted(*a: Any, **kw: Any) -> oc.HttpResponse:
        calls.append(a[1])
        return t(*a, **kw)
    c = oc.OasiClient(AUTH, key, transport=counted)
    try:
        c.post(sign(base_request()))
    except oc.ErrorAnswer as exc:  # s3: any status but 200 is an error, also without an error body
        return expect(len(calls) == 1 and exc.code is None, f"an error without code after {len(calls)} request: {exc}")
    raise AssertionError("redirect followed or taken as an answer")


# ------------------------------------------------------------------ rules new in this revision of the specification

def c_duplicates() -> str:
    # s2.1 rule 6: a payload in which an object has two members of the same name, at any depth, is refused.
    p = base_request(purpose="interop: repeated member")
    b = oc.json_bytes(p)
    cases = (("purpose twice (top level)", b[:-1] + b',"purpose":"interop: another purpose"}'),
             ("subject.name twice", b.replace(b'"subject":{"name":"interop-agent"', b'"subject":{"name":"interop-agent","name":"other"')),
             ("notebook twice in parameters", b.replace(b'{"notebook":"ops"}', b'{"notebook":"ops","notebook":"finance"}')),
             ("ttl twice", b[:-1] + b',"ttl":86400}'),
             ("subject.key.x twice", b.replace(b'"key":{"kty":"EC"', b'"key":{"x":"' + oc.public_jwk(key)["x"].encode() + b'","kty":"EC"')))
    out = []
    for label, body in cases:
        assert body != b, label
        out.append(f"{label}: " + expect_error(sign_bytes(body), "invalid_message").split(" '")[0])
    return "; ".join(out)


def c_header_duplicate() -> str:
    # s2.1 rule 6: repeated members are refused in a protected header too
    jwk = oc.public_jwk(key)
    p = oc.json_bytes(base_request(purpose="interop: repeated header member"))
    top = oc.json_bytes({"alg": "ES256", "typ": "oasi+jws", "jwk": jwk})[:-1] + b',"typ":"oasi+jws"}'
    inner = oc.json_bytes({"alg": "ES256", "typ": "oasi+jws", "jwk": jwk}).replace(b'"kty":"EC"', b'"kty":"EC","kty":"EC"')
    return all_of([("typ twice in the header", lambda: expect_error(oc.sign_raw(top, p, key), "invalid_message")),
                   ("kty twice inside the header jwk", lambda: expect_error(oc.sign_raw(inner, p, key), "invalid_message"))])


def c_whole_numbers() -> str:
    # s2.1 rule 8: a whole number is a JSON number with an integer value (senders should not write 600.0).
    out = []
    for label, written in (("ttl 600.0", {"ttl": "600.0"}), ("ttl 6e2", {"ttl": "6e2"}), ("ttl 6.0E+2", {"ttl": "6.0E+2"}),
                           ("time written with .0", {"time": f"{now()}.0"})):
        p = base_request(purpose=f"interop: whole number {label}")
        body = with_numbers(p, **written)
        try:
            d = accept(sign_bytes(body))
            out.append(f"{label}: accepted ({d.status})")
        except oc.ErrorAnswer as exc:
            out.append(f"{label}: REFUSED {exc.code} ({exc.http_status}) {exc.message!r}")
    return expect(all("REFUSED" not in o for o in out), "; ".join(out))


def c_not_whole_numbers() -> str:
    out = []
    for label, written in (("ttl 600.5", {"ttl": "600.5"}), ("ttl 6.005e2", {"ttl": "6.005e2"}), ("ttl 6e-1", {"ttl": "6e-1"})):
        out.append(f"{label}: " + expect_error(sign_bytes(with_numbers(base_request(), **written)), "invalid_message").split(" '")[0])
    return "; ".join(out)


def c_missing_oasi() -> str:
    # s2.3 rule 5: unsupported_version, also when oasi is missing
    return expect_error(sign(base_request(oasi=None)), "unsupported_version")


def c_check_order_new() -> str:
    # s2.3 rule 5: signature and header, oasi, common shape, authority, time, type shape, then whether it can be served
    stale = now() - 400
    compact = sign(base_request(oasi="unsupported-version"))
    h, pl, sg = compact.split(".")
    bad_sig = f"{h}.{pl}.{sg[:-2]}{'AA' if not sg.endswith('AA') else 'BA'}"
    out = [("signature before oasi", expect_error(bad_sig, "invalid_message")),
           ("missing oasi before authority", expect_error(sign(base_request(oasi=None, authority="https://elsewhere.example")), "unsupported_version")),
           ("authority before time", expect_error(sign(base_request(authority="https://elsewhere.example", time=stale)), "wrong_authority")),
           ("time before service", expect_error(sign(base_request(time=stale, service="http://127.0.0.1:47299")), "invalid_message")),
           ("shape (ttl 0) before service", expect_error(sign(base_request(ttl=0, service="http://127.0.0.1:47299")), "invalid_message")),
           ("shape (permission twice) before service", expect_error(sign(base_request(
               service="http://127.0.0.1:47299", permissions=[{"id": "x", "parameters": {}}] * 2)), "invalid_message")),
           ("shape (33-byte subject key) before service", expect_error(sign(base_request(
               service="http://127.0.0.1:47299", subject={"name": "s", "key": other_forms(oc.public_jwk(subject))[0][1]})), "invalid_message")),
           ("service before parameters", expect_error(sign(base_request(
               service="http://127.0.0.1:47299", permissions=[{"id": "notes.delete", "parameters": {"notebook": "Ops!"}}])), "unknown_service"))]
    return "; ".join(f"{label}: {seen.split(' ')[0]}" for label, seen in out)


def c_media_type() -> str:
    # s3: a media type is compared without regard to case and without its parameters
    out = []
    for ctype in ("Application/JOSE", "application/jose; charset=utf-8", "APPLICATION/JOSE ;charset=UTF-8"):
        p = base_request(purpose=f"interop: content-type {ctype}")
        try:
            d = accept(sign(p), content_type=ctype)
            out.append(f"{ctype!r}: accepted ({d.status})")
        except oc.ErrorAnswer as exc:
            out.append(f"{ctype!r}: REFUSED {exc.code} ({exc.http_status}) {exc.message!r}")
    return expect(all("REFUSED" not in o for o in out), "; ".join(out))


def c_other_space() -> str:
    # s3: space, tab, CR and LF around the compact text are ignored, "and nothing else is"
    compact = sign(base_request(purpose="interop: other space"))
    return all_of([(label, lambda b=body: expect_error(b, "invalid_message")) for label, body in (
        ("form feed after", compact.encode() + b"\x0c"), ("vertical tab before", b"\x0b" + compact.encode()),
        ("no-break space after", compact.encode() + "\u00a0".encode()), ("NUL after", compact.encode() + b"\x00"))])


def c_white_space() -> str:
    # s3: white space around the compact text is ignored
    out = []
    for label, wrap in (("trailing CRLF", lambda c: c + b"\r\n"), ("leading spaces and trailing newline", lambda c: b"  " + c + b"\n"),
                        ("tabs", lambda c: b"\t" + c + b"\t")):
        compact = sign(base_request(purpose=f"interop: white space, {label}"))
        try:
            d = accept(compact, body=wrap(compact.encode()))
            out.append(f"{label}: accepted ({d.status})")
        except oc.ErrorAnswer as exc:
            out.append(f"{label}: REFUSED {exc.code} ({exc.http_status}) {exc.message!r}")
    return expect(all("REFUSED" not in o for o in out), "; ".join(out))


def all_of(parts: list[tuple[str, Callable[[], str]]]) -> str:
    """Run every sub-case, show each result, fail when any failed."""
    out, bad = [], 0
    for label, fn in parts:
        try:
            out.append(f"{label}: {fn().split(' ')[0]}")
        except Exception as exc:  # noqa: BLE001
            bad += 1
            out.append(f"{label}: MISMATCH {exc}")
    return expect(bad == 0, "; ".join(out))


def accepted(compact: str) -> str:
    try:
        return f"accepted ({accept(compact).status})"
    except oc.ErrorAnswer as exc:
        raise AssertionError(f"refused {exc.code} ({exc.http_status}) {exc.message!r}, expected acceptance") from None


def c_strict_base64() -> str:
    # s2.1 rule 7: base64url is read strictly everywhere: RFC 4648 s5 alphabet and no padding
    compact = sign(base_request())
    h, pl, sg = compact.split(".")
    pad = lambda t: t + "=" * (-len(t) % 4 or 2)  # noqa: E731
    std = sg.replace("-", "+").replace("_", "/")
    parts = [("payload padded", lambda: expect_error(f"{h}.{pad(pl)}.{sg}", "invalid_message")),
             ("signature padded", lambda: expect_error(f"{h}.{pl}.{pad(sg)}", "invalid_message")),
             ("header padded", lambda: expect_error(f"{pad(h)}.{pl}.{sg}", "invalid_message"))]
    if std != sg:
        parts.append(("signature in the standard alphabet", lambda: expect_error(f"{h}.{pl}.{std}", "invalid_message")))
    # and zero spare bits: the same bytes written differently would give another hash (s2.2)
    alt = sg[:-1] + ALPHABET[ALPHABET.index(sg[-1]) | 1]
    parts.append(("signature with a non-zero spare bit", lambda: expect_error(f"{h}.{pl}.{alt}", "invalid_message")))
    for n in range(1, 4):  # a payload whose base64url text has spare bits, signed over that text
        b64 = oc.b64u_encode(oc.json_bytes(base_request(purpose="interop: payload spare bit" + "." * n)))
        if len(b64) % 4:
            alt_pl = b64[:-1] + ALPHABET[ALPHABET.index(b64[-1]) | 1]
            hb = oc.b64u_encode(oc.json_bytes(oc.client_header(key)))
            signed_alt = f"{hb}.{alt_pl}.{oc.b64u_encode(oc._es256_sign(key, f'{hb}.{alt_pl}'.encode()))}"
            parts.append(("payload with a non-zero spare bit, signature valid for that text",
                          lambda: expect_error(signed_alt, "invalid_message")))
            break
    return all_of(parts)


def c_white_space_only() -> str:
    # s4.1: subject.name is "not only white space: the characters Unicode gives the property White_Space"
    def refused_name(name: str) -> Callable[[], str]:
        return lambda: expect_error(sign(base_request(subject={"name": name, "key": oc.public_jwk(subject)})), "invalid_message")
    return all_of([("name U+0085 NEL", refused_name("\u0085")), ("name U+3000 U+2028", refused_name("\u3000\u2028")),
                   ("name U+00A0 U+1680 U+205F", refused_name("\u00a0\u1680\u205f")),
                   ("name U+2000..U+200A", refused_name("".join(chr(c) for c in range(0x2000, 0x200B)))),
                   ("purpose U+0085 U+2029 (as for subject.name)",
                    lambda: expect_error(sign(base_request(purpose="\u0085\u2029")), "invalid_message"))])


def c_not_white_space() -> str:
    # s4.1: characters without the White_Space property make a name that is not only white space
    def taken(label: str, name: str) -> Callable[[], str]:
        return lambda: accepted(sign(base_request(subject={"name": name, "key": oc.public_jwk(subject)}, purpose=f"interop: name {label}")))
    return all_of([("name U+FEFF", taken("U+FEFF", "\ufeff")), ("name U+200B", taken("U+200B", "\u200b")),
                   ("name U+001C", taken("U+001C", "\u001c")), ("name U+180E", taken("U+180E", "\u180e"))])


def c_client_name() -> str:
    # s4.1: client.name is text of at most 200 characters
    a = expect_error(sign(base_request(client={"name": "c" * 201})), "invalid_message").split(" '")[0]
    b = expect_error(sign(base_request(client={"name": 7})), "invalid_message").split(" '")[0]
    d = accept(sign(base_request(client={"name": "\U0001F600" * 200}, purpose="interop: client.name of 200 code points")))
    return f"201 characters: {a}; a number: {b}; 200 astral characters: accepted ({d.status})"


def c_listing_checked() -> str:
    # s5.3: the client checks every entry (request, request_hash, service, status, subject; pending or granted)
    lst = client.list()
    statuses = sorted({e["status"] for e in lst.requests})
    return f"{len(lst.requests)} entries passed the listing checks; statuses {statuses}"


def c_final_unchanged() -> str:
    # s4.2/s5.2: a final decision never changes but for evidence.removed (unconfirmed -> final); the client checks it
    req, _ = client.request(state["service"], "interop-agent", subject, [{"id": "notes.read", "parameters": {"notebook": "ops"}}],
                            "interop: final decision stays", 60)
    client.wait_for_decision(req, timeout=10)
    first = client.revoke(req)
    later = [client.status(req), client.revoke(req), client.status(req, wait=3)]
    return (f"revoked (removed={first.evidence.get('removed')}), then status/revoke/status gave "
            f"{[d.status for d in later]} with nothing else changed (checked by the client)")


def main() -> int:
    print(f"Authority {AUTH}, client key {client.thumbprint}")
    for name, fn in [
        ("metadata", c_metadata), ("service description", c_description), ("discovery via well-known", c_discovery),
        ("request granted at once", c_granted), ("credential opened", c_open),
        ("credential: call the permission allows", c_use_allowed), ("credential: calls outside the permission", c_use_outside),
        ("holder: not attached to another origin", c_holder_origin), ("list shows the granted request", c_list_granted),
        ("same id, same bytes", c_resend_same), ("same id, different content", c_resend_conflict),
        ("revoke a granted request", c_revoke), ("revoked credential no longer works", c_after_revoke_use),
        ("list after revoke", c_list_after_revoke), ("revoke a closed request", c_revoke_closed),
        ("status of a revoked request", c_status_closed),
        ("pending with verification code", c_pending), ("verification code stays the same", c_code_stable),
        ("status with wait until granted", c_status_wait), ("held request then works", c_held_granted),
        ("status with wait on a settled request", c_wait_granted_immediate), ("revoke a pending request", c_revoke_pending),
        ("denied request", c_denied), ("revoke a denied request", c_revoke_denied),
        ("status from another key", c_other_key_status), ("revoke/list from another key", c_other_key_revoke),
        ("status of an unknown id", c_unknown_request),
        ("wrong authority", c_wrong_authority), ("unknown service", c_unknown_service),
        ("unknown permission", c_unknown_permission), ("parameters and ttl against the description", c_bad_parameter),
        ("broken signature", c_broken_signature), ("wrong content type", c_content_type),
        ("time outside the window", c_time_window), ("retry of a held request outside the window", c_retry_outside_window),
        ("unsupported version", c_unsupported_version), ("order of checks", c_check_order),
        ("bad headers", c_headers), ("unknown header member ignored", c_unknown_header_member),
        ("payload not UTF-8", c_not_utf8), ("message shape", c_shape), ("unknown member ignored", c_unknown_member),
        ("status shape", c_status_shape), ("wait above 30", c_wait_above_30), ("proposal (proposals: false)", c_proposal),
        ("empty body", c_empty_body), ("unknown path", c_not_found), ("message over 256 KiB", c_large),
        ("re-signed request bytes are the same request", c_resign_same_bytes), ("conflict variants", c_conflict_variants),
        ("two permissions in another order", c_two_permissions), ("status with a short wait while pending", c_short_wait),
        ("lengths in code points", c_code_points), ("ids of other messages not remembered", c_other_ids_not_remembered),
        ("a pending request is listed", c_pending_listed),
        ("client does not follow redirects", c_redirect_policy),
        ("header jwk in a forbidden form (s2.1 rule 2)", c_jwk_coordinate_length),
        ("subject.key in a forbidden form (s2.1 rule 2)", c_subject_key_forms),
        ("repeated member names at any depth (s2.1 rule 6)", c_duplicates),
        ("whole numbers written with a fraction or exponent (s2.1 rule 8)", c_whole_numbers),
        ("numbers that are not whole (s2.1 rule 8)", c_not_whole_numbers),
        ("strict base64url, zero spare bits (s2.1 rule 7)", c_strict_base64),
        ("missing oasi (s2.3 rule 5)", c_missing_oasi),
        ("order of checks (s2.3 rule 5)", c_check_order_new),
        ("media type without case and parameters (s3)", c_media_type),
        ("white space around the compact text (s3)", c_white_space),
        ("other characters around the compact text (s3)", c_other_space),
        ("repeated member in the protected header (s2.1 rule 6)", c_header_duplicate),
        ("only White_Space characters are refused (s4.1)", c_white_space_only),
        ("characters without White_Space are not white space (s4.1)", c_not_white_space),
        ("client.name (s4.1)", c_client_name),
        ("listing checked by the client (s5.3)", c_listing_checked),
        ("final decision unchanged on later questions (s5.2)", c_final_unchanged),
    ]:
        case(name, fn)

    passed = sum(ok for _, ok in results)
    print(f"\n{passed}/{len(results)} cases passed, {len(results) - passed} failed ({len(infos)} informational)")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
