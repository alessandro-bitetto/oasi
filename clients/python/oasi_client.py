"""OASI 0.0.1-draft client: one module, standard library plus `cryptography`.

Section numbers (for example "s4.2") refer to the specification oasi.md, version 0.0.1-draft.

Layers, from the bottom up:
  * encoding and keys (s2.1): strict base64url and JSON, whole numbers, P-256 JWKs, thumbprints;
  * signed messages (s2.1, s2.2): sign, verify, hash;
  * sealing (s2.4): open a sealed credential (and seal, for tests);
  * checks of Authority answers (s2.3, s4.2, s5.2, s5.3, s8);
  * HTTP binding (s3), metadata (s3.2), discovery (s3.3) and the client itself (`OasiClient`);
  * the holder of a credential (s6): `HttpCredential` and `CredentialSet`.
"""
from __future__ import annotations

import base64
import copy
import decimal
import hashlib
import http.client
import ipaddress
import json
import os
import re
import secrets
import ssl
import sys
import time as _time
import urllib.parse
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Optional

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

VERSION = "0.0.1-draft"
JWS_TYP = "oasi+jws"
JWE_TYP = "oasi+jwe"
STATUSES = ("pending", "granted", "denied", "failed", "revoked", "expired")  # s4.2
FINAL_STATUSES = frozenset({"denied", "failed", "revoked", "expired"})
NO_GRANT_STATUSES = frozenset({"pending", "denied", "failed"})  # s4.2 check 10
RECEIPT_STATUSES = ("pending", "accepted", "rejected")  # s8
OBSERVATIONS = ("service", "probes", "none")  # s4.3
EXPIRIES = ("service", "authority", "owner")  # s4.3
REMOVED_FINAL = ("service", "expiry")  # s4.3: values `unconfirmed` may still turn into (s5.2)
CREDENTIAL_TYPES = ("http", "sigv4", "url", "values")  # s6: the types a `set` may hold
# descriptions.md s6.1: a placeholder over the connection, as in "{connection.origin}" (s3.3 case 2)
CONNECTION_TEMPLATE_RE = re.compile(r"(?<!\{)\{connection\.[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+|\[[0-9]+\])*(?:\|[a-z]+)?\}")
ID_RE = re.compile(r"[A-Za-z0-9_-]{16,128}")  # s2.3
CODE_RE = re.compile(r"[0-9]{6}")  # s4.4 (not \d: that also matches non-ASCII digits)
MAX_WAIT = 30  # s5.1
P256_P = 2**256 - 2**224 + 2**192 + 2**96 - 1  # the field prime: a coordinate is below it
# s4.1: "white space" is what Unicode gives the property White_Space (PropList.txt), nothing else.
WHITE_SPACE = frozenset("\t\n\x0b\x0c\r \x85\xa0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006"
                        "\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000")


# --------------------------------------------------------------------------- errors

class OasiError(Exception):
    """Base class of every error raised by this module."""


class Refused(OasiError):
    """Something the client MUST NOT use: a message, document or credential failed a check.

    `reason` is a short stable code (for programs and tests), `detail` says what was seen.
    """

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason
        self.detail = detail


class ErrorAnswer(OasiError):
    """An answer that is not a signed message (s3, s3.1). It proves nothing and is never a decision.

    `code` is the `error` of the body, or None when the body is not an error object: a client then
    treats it as a failure of what it tried, as it does for a code it does not know.
    """

    def __init__(self, code: Optional[str], message: str, http_status: int) -> None:
        super().__init__(f"{code or 'no error code'} ({http_status}): {message}")
        self.code = code
        self.message = message
        self.http_status = http_status


class TransportError(OasiError):
    """No answer at all: the connection failed or timed out."""


class CredentialError(OasiError):
    """A holder rule of s6 forbids what was asked (wrong origin, expired, unknown type)."""


# --------------------------------------------------------------------------- encoding (s2.1 rules 6-8)

_B64U_RE = re.compile(r"[A-Za-z0-9_-]*")


def b64u_encode(data: bytes) -> str:
    """base64url without padding (s2.1)."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(text: Any, what: str = "base64url") -> bytes:
    """Strict base64url (s2.1 rule 7): RFC 4648 s5 alphabet, no padding, and spare bits zero.

    Anything else is refused with reason `encoding` (Appendix B): the same bytes written
    differently would give a message another hash (s2.2).
    """
    if not isinstance(text, str) or not _B64U_RE.fullmatch(text) or len(text) % 4 == 1:
        raise Refused("encoding", f"{what} is not base64url without padding")
    data = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if b64u_encode(data) != text:  # the one form whose spare bits are zero
        raise Refused("encoding", f"{what} is not in the one form of base64url (spare bits not zero)")
    return data


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict:
    """s2.1 rule 6: an object with two members of the same name is refused, at any depth, in every
    JSON text a receiver acts on: payload, protected header, opened credential, metadata, description."""
    obj: dict = {}
    for key, value in pairs:
        if key in obj:
            raise Refused("json_duplicate", f"member {key!r} appears twice")
        obj[key] = value
    return obj


def _no_constants(name: str) -> Any:
    raise Refused("json", f"{name} is not JSON")


def _number(text: str) -> Any:
    """s2.1 rule 8: a whole number is a number with an integer value, also when written 600.0 or 6e2.

    Such numbers become int, read exactly (no float rounding). Others stay float, which no whole
    number check accepts. Exponents beyond 10**20 are not expanded: no OASI number is that large.
    """
    d = decimal.Decimal(text)
    if d.is_finite() and d == d.to_integral_value() and d.adjusted() <= 20:
        return int(d)
    return float(text)


def json_loads(data: bytes | str, what: str = "JSON") -> Any:
    """Parse JSON from UTF-8 bytes (strict) or text. Repeated members, NaN and Infinity are refused."""
    if isinstance(data, bytes):
        try:
            data = data.decode("utf-8")  # strict: invalid UTF-8 is refused (s2.1 rule 6)
        except UnicodeDecodeError:
            raise Refused("utf8", f"{what} is not valid UTF-8") from None
    try:
        return json.loads(data, object_pairs_hook=_no_duplicates, parse_constant=_no_constants,
                          parse_float=_number)
    except ValueError as exc:
        raise Refused("json", f"{what} is not JSON: {exc}") from None


def json_bytes(obj: Any) -> bytes:
    """Compact UTF-8 JSON. Member order is kept; nothing is canonicalised (s2.1 rule 6)."""
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _is_int(value: Any) -> bool:
    """A whole number as `json_loads` returns it (s2.1 rule 8): an int, not a bool."""
    return isinstance(value, int) and not isinstance(value, bool)


def _code_points(text: str) -> int:
    """Lengths are counted in Unicode code points (s4.1); Python strings are code points."""
    return len(text)


def only_white_space(text: str) -> bool:
    """True for "" and for text made only of White_Space characters (s4.1)."""
    return all(ch in WHITE_SPACE for ch in text)


# --------------------------------------------------------------------------- keys (s2.1 rule 2)

PrivateKey = ec.EllipticCurvePrivateKey
PublicKey = ec.EllipticCurvePublicKey


def generate_key() -> PrivateKey:
    """A new P-256 key: the client's signing key, or a Subject's sealing key (Appendix A step 1)."""
    return ec.generate_private_key(ec.SECP256R1())


def public_jwk(key: PrivateKey | PublicKey) -> dict:
    """The public JWK with exactly `kty`, `crv`, `x`, `y` (32 byte coordinates)."""
    pub = key.public_key() if isinstance(key, ec.EllipticCurvePrivateKey) else key
    nums = pub.public_numbers()
    return {"kty": "EC", "crv": "P-256",
            "x": b64u_encode(nums.x.to_bytes(32, "big")), "y": b64u_encode(nums.y.to_bytes(32, "big"))}


def private_jwk(key: PrivateKey) -> dict:
    """The JWK of a private key (with `d`), for keeping a key on disk. Never send it."""
    jwk = public_jwk(key)
    jwk["d"] = b64u_encode(key.private_numbers().private_value.to_bytes(32, "big"))
    return jwk


def _coordinate(text: Any, what: str) -> int:
    """s2.1 rule 2: 32 bytes, as 43 base64url characters in the one form whose spare bits are zero."""
    if not isinstance(text, str) or len(text) != 43:
        raise Refused("jwk_coordinate", f"{what} is not 43 characters of base64url")
    try:
        value = int.from_bytes(b64u_decode(text, what), "big")
    except Refused as exc:
        raise Refused("jwk_coordinate", exc.detail) from None
    if value >= P256_P:
        raise Refused("jwk_coordinate", f"{what} is not below the field prime")
    return value


def public_key_from_jwk(jwk: Any, what: str = "key") -> PublicKey:
    """Read a public P-256 JWK: no member `d`, canonical coordinates, a point of P-256 (s2.1 rule 2).

    Used for every public key in a message or document: header `jwk`, `subject.key`, metadata keys,
    and the `epk` of a sealed credential. Other members (`use`, `kid`, ...) are ignored.
    """
    if not isinstance(jwk, dict):
        raise Refused("jwk", f"{what} is not an object")
    if "d" in jwk:
        raise Refused("jwk_private", f"{what} has a member d")
    if jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
        raise Refused("jwk", f"{what} is not an EC P-256 key")
    x, y = _coordinate(jwk.get("x"), f"{what}.x"), _coordinate(jwk.get("y"), f"{what}.y")
    try:
        return ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
    except ValueError:
        raise Refused("jwk_not_on_curve", f"{what} is not a point of P-256") from None


def private_key_from_jwk(jwk: Mapping[str, Any]) -> PrivateKey:
    """Read a private P-256 JWK (with `d`), checking that `x` and `y` belong to it."""
    d = int.from_bytes(b64u_decode(jwk.get("d"), "d"), "big")
    key = ec.derive_private_key(d, ec.SECP256R1())
    if "x" in jwk and public_jwk(key) != {k: jwk[k] for k in ("kty", "crv", "x", "y")}:
        raise Refused("jwk", "x and y do not belong to d")
    return key


def thumbprint(jwk: Mapping[str, Any]) -> str:
    """RFC 7638 SHA-256 thumbprint over `crv`, `kty`, `x`, `y`, base64url (43 characters, s2.1)."""
    members = {"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"], "y": jwk["y"]}
    canonical = json.dumps(members, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return b64u_encode(hashlib.sha256(canonical).digest())


def save_key(path: str, key: PrivateKey) -> None:
    """Keep a private key as a JWK file readable by its owner only."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(private_jwk(key), f)


def load_key(path: str) -> PrivateKey:
    """Read a key written by `save_key`."""
    with open(path, "rb") as f:
        return private_key_from_jwk(json_loads(f.read(), "key file"))


# --------------------------------------------------------------------------- signed messages (s2.1, s2.2)

def _es256_sign(key: PrivateKey, signing_input: bytes) -> bytes:
    """ES256: 64 bytes, R then S, not DER (s2.1)."""
    r, s = decode_dss_signature(key.sign(signing_input, ec.ECDSA(hashes.SHA256())))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def _es256_verify(pub: PublicKey, signing_input: bytes, signature: bytes) -> bool:
    if len(signature) != 64:
        return False
    r, s = int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
    try:
        pub.verify(encode_dss_signature(r, s), signing_input, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


def client_header(key: PrivateKey) -> dict:
    """Protected header of a client message: it carries the client's public key (s2.1)."""
    return {"alg": "ES256", "typ": JWS_TYP, "jwk": public_jwk(key)}


def sign_raw(header: bytes, payload: bytes, key: PrivateKey) -> str:
    """Sign exact header and payload bytes. Used for messages and for building bad messages in tests."""
    signing_input = b64u_encode(header) + "." + b64u_encode(payload)
    return signing_input + "." + b64u_encode(_es256_sign(key, signing_input.encode("ascii")))


def sign_message(payload: Mapping[str, Any], key: PrivateKey, header: Optional[Mapping[str, Any]] = None) -> str:
    """Sign a message as a compact JWS. The header defaults to the client header."""
    return sign_raw(json_bytes(header if header is not None else client_header(key)), json_bytes(payload), key)


def message_hash(compact: str) -> str:
    """The hash of a message (s2.2): base64url SHA-256 of `part1.part2`; the signature is not covered."""
    first, second, _ = compact.split(".")
    return b64u_encode(hashlib.sha256(f"{first}.{second}".encode("ascii")).digest())


@dataclass
class Message:
    """A verified signed message."""
    compact: str
    header: dict
    payload: dict
    key_thumbprint: str  # client key thumbprint, or the Authority `kid`

    @property
    def hash(self) -> str:
        return message_hash(self.compact)


def _split_jws(compact: Any) -> tuple[str, str, dict, bytes]:
    """Split a compact JWS and check the header rules common to both directions (s2.1 rules 1, 3, 7)."""
    if not isinstance(compact, str):
        raise Refused("jws", "a message is text")
    parts = compact.split(".")
    if len(parts) != 3:
        raise Refused("jws", "a message has three parts")
    header = json_loads(b64u_decode(parts[0], "header"), "header")
    if not isinstance(header, dict):
        raise Refused("jws", "the header is not an object")
    if header.get("alg") != "ES256":  # exact text: a non-text value is never equal
        raise Refused("alg", f"alg is {header.get('alg')!r}")
    if header.get("typ") != JWS_TYP:
        raise Refused("typ", f"typ is {header.get('typ')!r}")
    if "crit" in header:
        raise Refused("crit", "the header has crit")
    b64u_decode(parts[1], "payload")
    signature = b64u_decode(parts[2], "signature")
    if len(signature) != 64:
        raise Refused("signature", f"the signature has {len(signature)} bytes, not 64")
    return parts[0], parts[1], header, signature


def _payload(part: str) -> dict:
    """s2.1 rule 6: UTF-8 JSON, an object, no repeated member at any depth."""
    payload = json_loads(b64u_decode(part, "payload"), "payload")
    if not isinstance(payload, dict):
        raise Refused("payload", "the payload is not an object")
    return payload


def verify_client_message(compact: str) -> Message:
    """What an Authority does with a client message (s2.1 rule 4). Used by tests and tools."""
    h, p, header, signature = _split_jws(compact)
    if "kid" in header:
        raise Refused("key_named", "a client message carries its key and does not name it")
    if "jwk" not in header:
        raise Refused("no_jwk", "a client message carries jwk")
    pub = public_key_from_jwk(header["jwk"], "jwk")
    if not _es256_verify(pub, f"{h}.{p}".encode("ascii"), signature):
        raise Refused("signature", "the signature does not verify")
    return Message(compact, header, _payload(p), thumbprint(header["jwk"]))


KeyLookup = Callable[[str], Optional[PublicKey]]


def verify_authority_message(compact: str, keys: KeyLookup | Mapping[str, PublicKey]) -> Message:
    """Verify a message from an Authority (s2.1 rule 5): `kid`, no `jwk`, a key the metadata lists.

    `keys` maps a kid to a key, or is a function that may read the metadata again (s3.2).
    The signature is checked before the payload is read.
    """
    h, p, header, signature = _split_jws(compact)
    if "jwk" in header:
        raise Refused("key_carried", "an Authority message names its key and does not carry it")
    kid = header.get("kid")
    if not isinstance(kid, str):
        raise Refused("no_kid", "an Authority message has a kid")
    pub = keys(kid) if callable(keys) else keys.get(kid)
    if pub is None:
        raise Refused("unknown_key", f"kid {kid} is not listed by the Authority")
    if not _es256_verify(pub, f"{h}.{p}".encode("ascii"), signature):
        raise Refused("signature", "the signature does not verify")
    return Message(compact, header, _payload(p), kid)


# --------------------------------------------------------------------------- sealing (s2.4)

def concat_kdf(z: bytes) -> bytes:
    """One round of the Concat KDF of RFC 7518 s4.6 for A256GCM with empty apu and apv (s2.4)."""
    return hashlib.sha256(
        (1).to_bytes(4, "big") + z + (7).to_bytes(4, "big") + b"A256GCM"
        + (0).to_bytes(4, "big") + (0).to_bytes(4, "big") + (256).to_bytes(4, "big")
    ).digest()


def seal(credential: Mapping[str, Any] | bytes, subject_key: Mapping[str, Any] | PublicKey, *,
         ephemeral: Optional[PrivateKey] = None, iv: Optional[bytes] = None,
         header: Optional[bytes] = None) -> str:
    """Seal a credential to a Subject key (what an Authority does). For tests and vectors.

    `credential` may be exact plaintext bytes; `ephemeral`, `iv` and `header` (exact protected
    header bytes) make the result reproducible (Appendix B).
    """
    pub = subject_key if isinstance(subject_key, ec.EllipticCurvePublicKey) else public_key_from_jwk(subject_key)
    eph = ephemeral or generate_key()
    if header is None:
        header = json_bytes({"alg": "ECDH-ES", "enc": "A256GCM", "typ": JWE_TYP, "epk": public_jwk(eph)})
    nonce = iv if iv is not None else secrets.token_bytes(12)
    plaintext = credential if isinstance(credential, bytes) else json_bytes(credential)
    first = b64u_encode(header)
    sealed = AESGCM(concat_kdf(eph.exchange(ec.ECDH(), pub))).encrypt(nonce, plaintext, first.encode("ascii"))
    return ".".join([first, "", b64u_encode(nonce), b64u_encode(sealed[:-16]), b64u_encode(sealed[-16:])])


def open_sealed(sealed: Any, subject_key: PrivateKey) -> dict:
    """Open a sealed credential with the Subject's private key (s2.4). Returns the credential object.

    Refused (end of s2.4): `alg`, `enc` or `typ` of another text; `apu`, `apv`, `zip` or `crit`;
    a second part that is not empty; an `epk` that is not a point of P-256 or has `d`.
    Other header members are ignored.
    """
    if not isinstance(sealed, str):
        raise Refused("jwe", "a sealed credential is text")
    parts = sealed.split(".")
    if len(parts) != 5:
        raise Refused("jwe", "a sealed credential has five parts")
    first, encrypted_key, iv_b64, ct_b64, tag_b64 = parts
    header = json_loads(b64u_decode(first, "JWE header"), "JWE header")
    if not isinstance(header, dict):
        raise Refused("jwe", "the JWE header is not an object")
    for member in ("apu", "apv", "zip", "crit"):
        if member in header:
            raise Refused("jwe_header", f"the JWE header has {member}")
    if header.get("alg") != "ECDH-ES" or header.get("enc") != "A256GCM":
        raise Refused("jwe_alg", f"alg {header.get('alg')!r} enc {header.get('enc')!r}")
    if header.get("typ") != JWE_TYP:
        raise Refused("jwe_typ", f"typ is {header.get('typ')!r}")
    if encrypted_key != "":
        raise Refused("jwe", "the encrypted key part is not empty")
    epk = public_key_from_jwk(header.get("epk"), "epk")  # checks the point before use
    iv = b64u_decode(iv_b64, "nonce")
    ciphertext = b64u_decode(ct_b64, "ciphertext")
    tag = b64u_decode(tag_b64, "tag")
    if len(iv) != 12 or len(tag) != 16:
        raise Refused("jwe", "the nonce is 96 bits and the tag 128 bits")
    cek = concat_kdf(subject_key.exchange(ec.ECDH(), epk))
    try:
        plaintext = AESGCM(cek).decrypt(iv, ciphertext + tag, first.encode("ascii"))
    except InvalidTag:
        raise Refused("jwe_decrypt", "the sealed credential does not open with this key") from None
    credential = json_loads(plaintext, "credential")
    if not isinstance(credential, dict) or not isinstance(credential.get("type"), str):
        raise Refused("credential", "a credential is an object with a type")
    return credential


# --------------------------------------------------------------------------- permissions

def _permission_key(entry: Any, where: str) -> tuple[str, tuple[tuple[str, str], ...]]:
    """Check one permission entry (s4.1) and return a hashable form: id plus sorted parameters."""
    if not isinstance(entry, dict):
        raise Refused("permissions", f"{where}: an entry is an object")
    extra = set(entry) - {"id", "parameters"}
    if extra:  # s2.3 rule 4: the one place where an unknown member is refused
        raise Refused("permissions", f"{where}: unknown member {sorted(extra)}")
    pid, params = entry.get("id"), entry.get("parameters", {})
    if not isinstance(pid, str) or not isinstance(params, dict):
        raise Refused("permissions", f"{where}: id is text and parameters an object")
    for name, value in params.items():
        if not isinstance(value, str):
            raise Refused("permissions", f"{where}: parameter {name} is not text")
    return pid, tuple(sorted(params.items()))


def permission_set(entries: Any, where: str = "permissions") -> frozenset:
    """The permissions as a set of (id, parameters), for the comparison of s4.2 check 8."""
    if not isinstance(entries, list) or not entries:
        raise Refused("permissions", f"{where} is a non-empty list")
    keys = [_permission_key(e, where) for e in entries]
    if len(set(keys)) != len(keys):
        raise Refused("permissions", f"{where} names the same permission twice")
    return frozenset(keys)


# --------------------------------------------------------------------------- checks of Authority answers

def check_common(payload: Mapping[str, Any], expected_type: str, authority: str, reply_to: str) -> None:
    """Common members of an Authority message (s2.3): oasi, type, id, time, authority, reply_to."""
    if payload.get("oasi") != VERSION:
        raise Refused("version", f"oasi is {payload.get('oasi')!r}")
    if payload.get("type") != expected_type:
        raise Refused("type", f"type is {payload.get('type')!r}, expected {expected_type}")
    if not isinstance(payload.get("id"), str) or not ID_RE.fullmatch(payload["id"]):
        raise Refused("id", f"id {payload.get('id')!r} is not 16 to 128 of A-Z a-z 0-9 _ -")
    if not _is_int(payload.get("time")) or payload["time"] < 0:
        raise Refused("time", "time is a whole number of seconds")
    if payload.get("authority") != authority:  # exact text (s2.3 rule 1)
        raise Refused("authority", f"authority is {payload.get('authority')!r}, asked {authority!r}")
    if payload.get("reply_to") != reply_to:  # freshness (s2.3 rule 3)
        raise Refused("reply_to", f"reply_to is {payload.get('reply_to')!r}, sent {reply_to!r}")


@dataclass
class SentMessage:
    """A request or proposal as sent: keep `compact` to send exactly the same bytes again (s2.2, s4.1)."""
    compact: str
    payload: dict

    @property
    def id(self) -> str:
        return self.payload["id"]

    @property
    def hash(self) -> str:
        return message_hash(self.compact)

    def to_json(self) -> str:
        """What to store to follow, revoke or resend later (with the client key)."""
        return json.dumps({"compact": self.compact})

    @classmethod
    def from_compact(cls, compact: str) -> "SentMessage":
        """Rebuild from a kept compact text (the payload is read back, not trusted for anything)."""
        return cls(compact, _payload(compact.split(".")[1]))


@dataclass
class Decision:
    """A decision that passed every check of s4.2."""
    message: Message

    @property
    def payload(self) -> dict:
        return self.message.payload

    @property
    def status(self) -> str:
        return self.payload["status"]

    @property
    def final(self) -> bool:
        return self.status in FINAL_STATUSES

    @property
    def reason(self) -> Optional[str]:
        return self.payload.get("reason")

    @property
    def approval_code(self) -> Optional[str]:
        return (self.payload.get("approval") or {}).get("code")

    @property
    def approval_url(self) -> Optional[str]:
        return (self.payload.get("approval") or {}).get("url")

    @property
    def grant(self) -> Optional[dict]:
        return self.payload.get("grant")

    @property
    def evidence(self) -> dict:
        return (self.grant or {}).get("evidence") or {}

    @property
    def expires(self) -> Optional[int]:
        return (self.grant or {}).get("expires")

    @property
    def credential_expires(self) -> Optional[int]:
        return (self.grant or {}).get("credential_expires")

    @property
    def removal_confirmed(self) -> Optional[bool]:
        """After the end (s4.3, s5.2): False while `evidence.removed` is `unconfirmed`, None if absent."""
        removed = self.evidence.get("removed")
        return None if removed is None else removed != "unconfirmed"

    def open_credential(self, subject_key: PrivateKey) -> dict:
        """Open `grant.credential` (only present while granted)."""
        if self.status != "granted":
            raise CredentialError(f"no credential in a {self.status} decision")
        return open_sealed(self.grant["credential"], subject_key)

    def __repr__(self) -> str:  # never print the sealed credential
        return f"<Decision {self.status} request={self.payload.get('request')} id={self.payload.get('id')}>"


def check_decision(compact: str, *, keys: KeyLookup | Mapping[str, PublicKey], authority: str,
                   reply_to: str, request: SentMessage) -> Decision:
    """Every check of s4.2 (numbered as there) before a decision is used.

    `request` is the request this decision is about; `reply_to` the id of the message it answers.
    """
    msg = verify_authority_message(compact, keys)  # 1
    p = msg.payload
    check_common(p, "decision", authority, reply_to)  # 2, 3, 4
    if p.get("request") != request.id:  # 5
        raise Refused("request", f"decision for request {p.get('request')!r}, not {request.id!r}")
    if p.get("request_hash") != request.hash:
        raise Refused("request_hash", "request_hash is not the hash of the request sent")
    status = p.get("status")
    if status not in STATUSES:  # 6
        raise Refused("status", f"status {status!r}")
    if "reason" in p and not isinstance(p["reason"], str):
        raise Refused("reason", "reason is text")
    if status == "pending":  # 7
        approval = p.get("approval")
        if not isinstance(approval, dict) or not isinstance(approval.get("code"), str) \
                or not CODE_RE.fullmatch(approval["code"]):
            raise Refused("approval_code", f"approval.code is not six decimal digits: {approval!r}")
        if "url" in approval and not isinstance(approval["url"], str):
            raise Refused("approval_url", "approval.url is text")
    if status in NO_GRANT_STATUSES and "grant" in p:  # 10
        raise Refused("grant", f"a {status} decision has no grant")
    if status == "granted" and "grant" not in p:  # 8
        raise Refused("grant", "a granted decision has a grant")
    if "grant" in p:  # granted, or revoked / expired after having been granted
        _check_grant(p["grant"], status, p["time"], request)
    return Decision(msg)


def _check_grant(grant: Any, status: str, decision_time: int, request: SentMessage) -> None:
    if not isinstance(grant, dict):
        raise Refused("grant", "grant is an object")
    if permission_set(grant.get("permissions"), "grant.permissions") != permission_set(request.payload["permissions"]):
        raise Refused("permissions", "grant.permissions is not exactly the permissions of the request")  # 8
    if not _is_int(grant.get("expires")):
        raise Refused("expires", "grant.expires is a whole number")
    # 9: at most the decision's time plus the ttl asked. The grant is never later than a decision
    # that carries it, so this also holds for the revoked and expired decisions that follow.
    if grant["expires"] > decision_time + request.payload["ttl"]:
        raise Refused("expires", "grant.expires is later than the ttl allows")
    if status == "granted":
        if not isinstance(grant.get("credential"), str) or not grant["credential"]:  # 8
            raise Refused("credential", "a granted decision carries grant.credential")
    elif "credential" in grant:  # 10
        raise Refused("credential", f"a decision with status {status} carries a credential")
    if "credential_expires" in grant and (not _is_int(grant["credential_expires"])
                                          or grant["credential_expires"] > grant["expires"]):
        raise Refused("credential_expires", "credential_expires is a time before grant.expires")
    evidence = grant.get("evidence")  # 9, and s4.3: observation and expiry are always present
    if not isinstance(evidence, dict) or evidence.get("observation") not in OBSERVATIONS \
            or evidence.get("expiry") not in EXPIRIES:
        raise Refused("evidence", f"evidence lacks observation or expiry of s4.3: {evidence!r}")


def check_final_unchanged(earlier: Decision, later: Decision) -> None:
    """A final decision never changes (s4.2), with one exception (s5.2): `evidence.removed` may
    change once, from `unconfirmed` to its final value, and the decision's `reason`, which said why
    the removal was unconfirmed (s4.3), changes (or goes) with it. `id`, `time` and `reply_to` are
    new in every decision.
    """
    def without_news(d: Decision) -> tuple[dict, Any]:
        p = copy.deepcopy(d.payload)
        for member in ("id", "time", "reply_to"):
            p.pop(member, None)
        evidence = (p.get("grant") or {}).get("evidence") or {}
        return p, evidence.pop("removed", None)

    a, removed_a = without_news(earlier)
    b, removed_b = without_news(later)
    if removed_a != removed_b:
        if removed_a != "unconfirmed" or removed_b not in REMOVED_FINAL:
            raise Refused("final_changed", f"evidence.removed went from {removed_a!r} to {removed_b!r}")
        for p in (a, b):
            p.pop("reason", None)  # the decision's reason, not a member of evidence
    if a != b:
        changed = sorted(k for k in set(a) | set(b) if a.get(k) != b.get(k))
        raise Refused("final_changed", f"a {earlier.status} decision changed: {changed}")


def refresh_time(start: int, end: int) -> int:
    """s5.4: the start of the last fifth of a credential's life, or of its last 300 seconds."""
    return end - min((end - start) // 5, 300)


@dataclass
class Listing:
    """A checked `listing` (s5.3)."""
    message: Message

    @property
    def requests(self) -> list[dict]:
        return self.message.payload["requests"]

    def ids(self) -> set[str]:
        return {e["request"] for e in self.requests}


def check_listing(compact: str, *, keys: KeyLookup | Mapping[str, PublicKey], authority: str,
                  reply_to: str) -> Listing:
    """s5.3: checked as a decision (signature, oasi, type, authority, reply_to); every entry has
    request, request_hash, service, status and subject, its status is pending or granted, and a
    granted entry has `expires`, a whole number."""
    msg = verify_authority_message(compact, keys)
    p = msg.payload
    check_common(p, "listing", authority, reply_to)
    entries = p.get("requests")
    if not isinstance(entries, list):
        raise Refused("requests", "requests is a list")
    for e in entries:
        if not isinstance(e, dict) or not all(isinstance(e.get(k), str) for k in
                                              ("request", "request_hash", "service", "subject")):
            raise Refused("requests", f"an entry lacks request, request_hash, service or subject: {e!r}")
        if e.get("status") not in ("pending", "granted"):
            raise Refused("requests", f"a listing holds pending and granted requests only: {e.get('status')!r}")
        if e["status"] == "granted" and not _is_int(e.get("expires")):
            raise Refused("requests", "a granted entry has expires")
    return Listing(msg)


@dataclass
class Receipt:
    """A checked `receipt` (s8)."""
    message: Message

    @property
    def status(self) -> str:
        return self.message.payload["status"]

    @property
    def checks(self) -> list[dict]:
        return self.message.payload.get("checks", [])


def check_receipt(compact: str, *, keys: KeyLookup | Mapping[str, PublicKey], authority: str,
                  reply_to: str, proposal: SentMessage) -> Receipt:
    """A receipt is checked as a decision, with `proposal` and `proposal_hash` (s8)."""
    msg = verify_authority_message(compact, keys)
    p = msg.payload
    check_common(p, "receipt", authority, reply_to)
    if p.get("proposal") != proposal.id:
        raise Refused("proposal", f"receipt for proposal {p.get('proposal')!r}")
    if p.get("proposal_hash") != proposal.hash:
        raise Refused("proposal_hash", "proposal_hash is not the hash of the proposal sent")
    if p.get("status") not in RECEIPT_STATUSES:
        raise Refused("status", f"status {p.get('status')!r}")
    checks = p.get("checks", [])
    if not isinstance(checks, list) or not all(
            isinstance(c, dict) and isinstance(c.get("name"), str) and isinstance(c.get("ok"), bool) for c in checks):
        raise Refused("checks", "each check has name and ok")
    if p["status"] == "accepted" and not (isinstance(p.get("service"), str) and isinstance(p.get("observation"), str)):
        raise Refused("receipt", "an accepted receipt names service and observation")
    return Receipt(msg)


# --------------------------------------------------------------------------- HTTP (s3)

@dataclass
class HttpResponse:
    status: int
    headers: dict  # lower-case names
    body: bytes

    @property
    def media_type(self) -> str:
        """s3: compared without regard to case and without its parameters."""
        return self.headers.get("content-type", "").split(";")[0].strip().lower()


Transport = Callable[..., HttpResponse]  # (method, url, headers, body, timeout, ssl_context=None)


def http_request(method: str, url: str, headers: Mapping[str, str], body: Optional[bytes],
                 timeout: float, ssl_context: Optional[ssl.SSLContext] = None) -> HttpResponse:
    """One HTTP exchange with `http.client`. Redirects are never followed: a 3xx is returned as is."""
    u = urllib.parse.urlsplit(url)
    if u.scheme == "https":
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(
            u.hostname, u.port, timeout=timeout, context=ssl_context or ssl.create_default_context())
    elif u.scheme == "http":
        conn = http.client.HTTPConnection(u.hostname, u.port, timeout=timeout)
    else:
        raise TransportError(f"unsupported scheme {u.scheme!r}")
    target = (u.path or "/") + (f"?{u.query}" if u.query else "")
    try:
        conn.request(method, target, body=body, headers=dict(headers))
        resp = conn.getresponse()
        data = resp.read()
        return HttpResponse(resp.status, {k.lower(): v for k, v in resp.getheaders()}, data)
    except OSError as exc:
        raise TransportError(f"{method} {url}: {exc}") from exc
    finally:
        conn.close()


def is_loopback_host(host: Optional[str]) -> bool:
    """127.0.0.0/8, ::1, `localhost` and names ending in `.localhost` (s3)."""
    host = host.lower().rstrip(".") if host else ""
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def check_authority_url(url: Any) -> str:
    """An Authority URL: https (http only on loopback), maybe a path, no query, fragment, trailing slash."""
    if not isinstance(url, str):
        raise Refused("authority_url", "an Authority URL is text")
    u = urllib.parse.urlsplit(url)
    if u.scheme not in ("https", "http") or not u.hostname:
        raise Refused("authority_url", f"{url!r} is not an http(s) URL")
    if u.scheme == "http" and not is_loopback_host(u.hostname):
        raise Refused("authority_url", f"{url!r} must use https")
    if "?" in url or "#" in url or url.endswith("/") or u.username is not None:
        raise Refused("authority_url", f"{url!r} has a query, fragment, user or trailing slash")
    return url


def _error_from(resp: HttpResponse) -> ErrorAnswer:
    """Any status but 200 is an error (s3, s3.1), also when its body cannot be read as one.

    The client decides on `error` alone; without a readable code it is a plain failure.
    """
    try:
        body = json_loads(resp.body, "error body")
    except Refused:
        body = None
    if isinstance(body, dict) and isinstance(body.get("error"), str):
        message = body.get("message") if isinstance(body.get("message"), str) else ""
        return ErrorAnswer(body["error"], message, resp.status)
    if 300 <= resp.status < 400:
        return ErrorAnswer(None, f"redirect to {resp.headers.get('location')!r} not followed", resp.status)
    return ErrorAnswer(None, "the body is not an error object", resp.status)


def signed_answer(resp: HttpResponse) -> str:
    """s3: only a 200 with application/jose is a signed answer; a 200 with another media type is a
    failure of what the client tried. Space, tab, CR and LF around the text are ignored, nothing else."""
    if resp.status != 200:
        raise _error_from(resp)
    if resp.media_type != "application/jose":
        raise Refused("content_type", f"a 200 answer with content-type {resp.media_type!r}: a failure")
    try:
        return resp.body.decode("ascii").strip(" \t\r\n")
    except UnicodeDecodeError:
        raise Refused("jws", "the answer is not compact JWS text") from None


def get_json(url: str, transport: Transport = http_request, timeout: float = 30.0) -> Any:
    """GET a JSON document (metadata, description, well-known). No redirect is followed."""
    resp = transport("GET", url, {"accept": "application/json"}, None, timeout)
    if resp.status != 200:
        raise _error_from(resp)
    if resp.media_type != "application/json":
        raise Refused("content_type", f"GET {url}: content-type {resp.media_type!r}")
    return json_loads(resp.body, url)


def check_metadata(doc: Any, authority: str) -> dict[str, PublicKey]:
    """Check Authority metadata (s3.2) and return its keys by kid.

    `oasi`, `type` and `authority` first; then the thumbprint of every listed key is worked out,
    and one `kid` that is not the thumbprint of its key refuses the whole metadata.
    """
    if not isinstance(doc, dict) or doc.get("oasi") != VERSION or doc.get("type") != "authority":
        raise Refused("metadata", "not 0.0.1-draft Authority metadata")
    if doc.get("authority") != authority:
        raise Refused("metadata_authority", f"metadata names {doc.get('authority')!r}, read from {authority!r}")
    keys = doc.get("keys")
    if not isinstance(keys, list) or not keys:
        raise Refused("metadata", "keys is a non-empty list")
    out: dict[str, PublicKey] = {}
    for i, jwk in enumerate(keys):
        pub = public_key_from_jwk(jwk, f"keys[{i}]")  # canonical coordinates (s2.1 rule 2)
        if jwk.get("kid") != thumbprint(jwk):
            raise Refused("metadata_kid", f"keys[{i}].kid is not the thumbprint of the key")
        out[jwk["kid"]] = pub
    services = doc.get("services", [])
    if not isinstance(services, list) or not all(
            isinstance(s, dict) and isinstance(s.get("service"), str) and isinstance(s.get("description"), str)
            for s in services):
        raise Refused("metadata", "each service has service and description")
    return out


def check_description(doc: Any, service: str, template_allowed: bool = False) -> dict:
    """Check a service description (s3.4): version, type and the service it describes, compared as
    exact text. With `template_allowed` (s3.3 case 2 only), `service` may instead be a template over
    the connection, such as "{connection.origin}"."""
    if not isinstance(doc, dict) or doc.get("oasi") != VERSION or doc.get("type") != "service":
        raise Refused("description", "not a 0.0.1-draft service description")
    named = doc.get("service")
    templated = template_allowed and isinstance(named, str) and CONNECTION_TEMPLATE_RE.search(named) is not None
    if named != service and not templated:
        raise Refused("description", f"describes {named!r}, not {service!r}")
    if not isinstance(doc.get("permissions"), list):
        raise Refused("description", "permissions is a list")
    return doc


def service_origin(uri: str) -> str:
    """Scheme, host and port of a URI, as text (s3.3)."""
    u = urllib.parse.urlsplit(uri)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise Refused("origin", f"{uri!r} has no http(s) origin")
    host = u.hostname if ":" not in u.hostname else f"[{u.hostname}]"
    return f"{u.scheme}://{host}" + (f":{u.port}" if u.port is not None else "")


# --------------------------------------------------------------------------- discovery (s3.3)

@dataclass
class Discovery:
    """What `{origin}/.well-known/oasi` says about a service (s3.3)."""
    kind: str                        # "authority" (case 1), "operated" (case 2) or "none" (case 3)
    url: str                         # the well-known address
    authority: Optional[str] = None  # case 1: the Authority to ask; its metadata lists the service
    document: Optional[dict] = None  # case 2: the published description, to propose unchanged
    detail: str = ""                 # case 3: why nothing usable was found


def discover(service: str, transport: Transport = http_request, timeout: float = 30.0) -> Discovery:
    """Read the well-known document of a service and say which case of s3.3 it is.

    It is read at the origin of the service URI, over https except on a loopback address, without
    redirects, and used only when its `service` is the URI asked about, compared as exact text; in
    case 2 it may instead be a template over the connection, and the address read is what ties the
    document to the service. A named Authority whose metadata does not list the service is case 3.
    """
    try:
        origin = service_origin(service)
    except Refused as exc:
        return Discovery("none", "", detail=exc.detail)
    url = origin + "/.well-known/oasi"
    u = urllib.parse.urlsplit(origin)
    if u.scheme != "https" and not is_loopback_host(u.hostname):
        return Discovery("none", url, detail="not read: https only, except on a loopback address")
    try:
        doc = get_json(url, transport, timeout)
        operated = isinstance(doc, dict) and "authority" not in doc \
            and isinstance(doc.get("connection"), dict) and isinstance(doc.get("procedures"), dict)
        check_description(doc, service, template_allowed=operated)
    except OasiError as exc:
        return Discovery("none", url, detail=str(exc))
    if "authority" in doc:  # case 1: the service speaks OASI, and names itself by its URI
        try:
            authority = check_authority_url(doc["authority"])
            meta = get_json(authority, transport, timeout)
            check_metadata(meta, authority)
        except OasiError as exc:
            return Discovery("none", url, detail=f"the named Authority cannot be used: {exc}")
        if not any(s.get("service") == service for s in meta.get("services", [])):
            return Discovery("none", url, detail=f"{authority} does not list {service}")
        return Discovery("authority", url, authority=authority)
    if operated:  # case 2: described, operated by an Authority
        return Discovery("operated", url, document=doc)
    return Discovery("none", url, detail="a description with neither authority nor connection and procedures")


def find_authority(service: str, configured: Optional[str] = None, *, prefer_well_known: bool = False,
                   transport: Transport = http_request) -> tuple[Optional[str], str, Discovery]:
    """Pick the Authority for a service (s3.3). Returns (Authority URL or None, source, discovery).

    When a configured Authority and a well-known one both exist, the owner decides
    (`prefer_well_known`): a well-known document never replaces a configured Authority by itself.
    With source "configured" and discovery kind "operated", see `OasiClient.propose_published`.
    """
    found = discover(service, transport)
    if found.kind == "authority" and (configured is None or prefer_well_known):
        return found.authority, "well-known", found
    if configured is not None:
        return check_authority_url(configured), "configured", found
    return None, "none", found


# --------------------------------------------------------------------------- request validation

def new_id() -> str:
    """An id with 128 bits of randomness: 22 base64url characters (s2.3)."""
    return secrets.token_urlsafe(16)


def _text_ok(value: Any, low: int, high: int) -> bool:
    return isinstance(value, str) and low <= _code_points(value) <= high and not only_white_space(value)


def validate_request(payload: Mapping[str, Any], description: Optional[Mapping[str, Any]] = None) -> None:
    """Check a request before sending: the shape of s4.1 and, when given, the service description (s3.4).

    Raises ValueError with what to change. `rules` are sentences and cannot be checked here.
    """
    if not _text_ok((payload.get("subject") or {}).get("name"), 1, 200):
        raise ValueError("subject.name is 1 to 200 characters, not only white space")
    if not _text_ok(payload.get("purpose"), 1, 2000):
        raise ValueError("purpose is 1 to 2000 characters, not only white space")
    if not _is_int(payload.get("ttl")) or payload["ttl"] < 1:
        raise ValueError("ttl is a whole number of seconds, at least 1")
    if "client" in payload:
        if not isinstance(payload["client"], dict):
            raise ValueError("client is an object")
        name = payload["client"].get("name")
        if name is not None and (not isinstance(name, str) or _code_points(name) > 200):
            raise ValueError("client.name is text of at most 200 characters")
    key = (payload.get("subject") or {}).get("key")
    if not isinstance(key, dict) or set(key) != {"kty", "crv", "x", "y"}:
        raise ValueError("subject.key is a public P-256 key: kty, crv, x, y")
    try:
        public_key_from_jwk(key, "subject.key")  # s2.1 rule 2 holds for subject.key too
        permission_set(payload.get("permissions"))
    except Refused as exc:
        raise ValueError(exc.detail) from None
    if description is None:
        return
    if payload.get("service") != description.get("service"):
        raise ValueError("service is not the service of the description")
    known = {p["id"]: p for p in description.get("permissions", []) if isinstance(p, dict) and "id" in p}
    for entry in payload["permissions"]:
        spec = known.get(entry["id"])
        if spec is None:
            raise ValueError(f"unknown permission {entry['id']}")
        params, declared = entry.get("parameters", {}), spec.get("parameters", {}) or {}
        for name in params:
            if name not in declared:
                raise ValueError(f"permission {entry['id']} has no parameter {name}")
        for name, rule in declared.items():
            if name not in params:
                if not rule.get("optional"):
                    raise ValueError(f"permission {entry['id']} needs parameter {name}: {rule.get('description', '')}")
                continue
            value = params[name]
            if _code_points(value) > rule.get("max_length", 256):
                raise ValueError(f"parameter {name} is longer than {rule.get('max_length', 256)}")
            if "values" in rule and value not in rule["values"]:
                raise ValueError(f"parameter {name} is one of {rule['values']}")
            if "pattern" in rule and not _pattern_matches(rule["pattern"], value):
                raise ValueError(f"parameter {name} does not match {rule['pattern']}")
    limits = description.get("limits", {}) or {}
    if payload["ttl"] < limits.get("min_ttl", 1) or ("max_ttl" in limits and payload["ttl"] > limits["max_ttl"]):
        raise ValueError(f"ttl is outside the limits {limits}")


def _pattern_matches(pattern: str, value: str) -> bool:
    """A parameter pattern is ECMAScript and matches the whole value (s3.4). Within the subset that
    s3.4 recommends, Python's `re` reads it the same way; re.ASCII keeps \\d and \\w ASCII as in
    ECMAScript. A pattern Python cannot read is left to the Authority, which is the judge."""
    try:
        return re.fullmatch(pattern, value, re.ASCII) is not None
    except re.error:
        return True


# --------------------------------------------------------------------------- the client

class OasiClient:
    """A client of one Authority, named by its URL, with one signing key (the key *is* the client)."""

    def __init__(self, authority: str, key: PrivateKey, *, transport: Transport = http_request,
                 timeout: float = 30.0, client_name: Optional[str] = None) -> None:
        self.authority = check_authority_url(authority)
        self.key = key
        self.transport = transport
        self.timeout = timeout
        self.client_name = client_name
        self._metadata: Optional[dict] = None
        self._keys: dict[str, PublicKey] = {}
        self._finals: dict[str, Decision] = {}  # request id -> last final decision seen (s5.2)
        self._credential_start: dict[tuple[str, int], int] = {}  # (request, credential_expires) -> time (s5.4)

    @property
    def thumbprint(self) -> str:
        """How people and logs name this client (s2.1)."""
        return thumbprint(public_jwk(self.key))

    # ---- metadata and descriptions (s3.2, s3.4)

    def metadata(self, refresh: bool = False) -> dict:
        """The Authority's metadata, checked before use (oasi, type, authority, every kid)."""
        if self._metadata is None or refresh:
            doc = get_json(self.authority, self.transport, self.timeout)
            self._keys = check_metadata(doc, self.authority)
            self._metadata = doc
        return self._metadata

    def _key_lookup(self) -> KeyLookup:
        """A key lookup for one answer: an unknown kid reads the metadata again, once for that answer (s3.2)."""
        reread = [False]

        def lookup(kid: str) -> Optional[PublicKey]:
            self.metadata()
            if kid not in self._keys and not reread[0]:
                reread[0] = True
                self.metadata(refresh=True)
            return self._keys.get(kid)
        return lookup

    def knows(self, service: str) -> bool:
        """Whether the Authority's metadata lists the service."""
        return any(s.get("service") == service for s in self.metadata().get("services", []))

    def description(self, service: str) -> dict:
        """The description of a service, from the URL the metadata lists (never built by the client)."""
        for entry in self.metadata().get("services", []):
            if entry.get("service") == service:
                return check_description(get_json(entry["description"], self.transport, self.timeout), service)
        raise Refused("unknown_service", f"the Authority does not list {service!r}")

    # ---- the wire

    def post(self, compact: str, timeout: Optional[float] = None) -> str:
        """POST one signed message (s3). Returns the answer's compact text or raises ErrorAnswer."""
        resp = self.transport("POST", self.authority,
                              {"content-type": "application/jose", "accept": "application/jose"},
                              compact.encode("ascii"), timeout or self.timeout)
        return signed_answer(resp)

    def _message(self, type_: str, **members: Any) -> dict:
        msg = {"oasi": VERSION, "type": type_, "id": new_id(), "time": int(_time.time()),
               "authority": self.authority}
        msg.update({k: v for k, v in members.items() if v is not None})
        return msg

    def _decision(self, compact: str, reply_to: str, request: SentMessage) -> Decision:
        """Check a decision (s4.2), hold a final one to what it was (s5.2), note when a credential first came (s5.4)."""
        d = check_decision(compact, keys=self._key_lookup(), authority=self.authority, reply_to=reply_to,
                           request=request)
        if request.id in self._finals:
            check_final_unchanged(self._finals[request.id], d)
        if d.final:
            self._finals[request.id] = d
        if d.status == "granted" and d.credential_expires is not None:
            self._credential_start.setdefault((request.id, d.credential_expires), d.payload["time"])
        return d

    # ---- request (s4.1, s4.2)

    def build_request(self, service: str, subject_name: str, subject_key: PrivateKey | PublicKey,
                      permissions: list[dict], purpose: str, ttl: int, *, check: bool = True,
                      **extra: Any) -> SentMessage:
        """Sign a request. With `check`, it is first validated against the service description."""
        payload = self._message("request", service=service,
                                subject={"name": subject_name, "key": public_jwk(subject_key)},
                                permissions=permissions, purpose=purpose, ttl=ttl,
                                client={"name": self.client_name} if self.client_name else None, **extra)
        if check:
            validate_request(payload, self.description(service))
        return SentMessage(sign_message(payload, self.key), payload)

    def send_request(self, request: SentMessage, attempts: int = 2) -> Decision:
        """Send a signed request and check the decision. When no answer came, the same bytes are sent
        again (s4.1, Appendix A): the Authority recognises the request and answers its decision."""
        for attempt in range(attempts):
            try:
                return self._decision(self.post(request.compact), request.id, request)
            except TransportError:
                if attempt + 1 == attempts:
                    raise
                _time.sleep(1)
        raise AssertionError("unreachable")

    def request(self, service: str, subject_name: str, subject_key: PrivateKey | PublicKey,
                permissions: list[dict], purpose: str, ttl: int, **kw: Any) -> tuple[SentMessage, Decision]:
        """Build, sign and send a request. Returns it (keep it) and its first decision."""
        req = self.build_request(service, subject_name, subject_key, permissions, purpose, ttl, **kw)
        return req, self.send_request(req)

    # ---- follow and end (s5)

    def status(self, request: SentMessage, wait: Optional[int] = None) -> Decision:
        """Ask for the current decision. `wait` (0..30) lets the Authority hold the answer while pending."""
        msg = self._message("status", request=request.id, wait=wait)
        timeout = max(self.timeout, (min(wait, MAX_WAIT) if wait else 0) + 15)  # longer than wait (s3)
        return self._decision(self.post(sign_message(msg, self.key), timeout), msg["id"], request)

    def wait_for_decision(self, request: SentMessage, timeout: float = 600,
                          on_pending: Optional[Callable[[Decision], None]] = None) -> Decision:
        """Send `status` with `wait` until the status is no longer pending (Appendix A step 5)."""
        deadline = _time.monotonic() + timeout
        while True:
            left = deadline - _time.monotonic()
            decision = self.status(request, wait=max(0, min(MAX_WAIT, int(left))))
            if decision.status != "pending" or _time.monotonic() >= deadline:
                return decision
            if on_pending:
                on_pending(decision)

    def refresh_at(self, decision: Decision) -> Optional[int]:
        """When to send `status` for a new credential (s5.4). The credential's life runs from the time of
        the decision that first carried it (as far as this client saw) to `credential_expires`."""
        end = decision.credential_expires
        if end is None:
            return None
        start = self._credential_start.get((decision.payload["request"], end), decision.payload["time"])
        return refresh_time(start, end)

    def revoke(self, request: SentMessage) -> Decision:
        """End a request (s5.2). The answer is its decision."""
        msg = self._message("revoke", request=request.id)
        return self._decision(self.post(sign_message(msg, self.key)), msg["id"], request)

    def list(self) -> Listing:
        """The pending and granted requests of this client key (s5.3)."""
        msg = self._message("list")
        return check_listing(self.post(sign_message(msg, self.key)), keys=self._key_lookup(),
                             authority=self.authority, reply_to=msg["id"])

    # ---- proposals (s8)

    def propose(self, description: dict, test: Optional[dict] = None, note: Optional[str] = None,
                source: Optional[str] = None) -> tuple[SentMessage, Receipt]:
        """Propose a service description. Returns the proposal (keep it) and its receipt.

        `source` is the http(s) URL the description was read from, when the proposer did not write it.
        """
        if source is not None:
            u = urllib.parse.urlsplit(source) if isinstance(source, str) else None
            if u is None or u.scheme not in ("http", "https") or not u.hostname or len(source) > 2048:
                raise ValueError("source is an http or https URL of at most 2048 characters")
        if note is not None and (not isinstance(note, str) or _code_points(note) > 2000):
            raise ValueError("note is text of at most 2000 characters")
        payload = self._message("proposal", description=description, test=test, source=source, note=note)
        prop = SentMessage(sign_message(payload, self.key), payload)
        return prop, check_receipt(self.post(prop.compact), keys=self._key_lookup(), authority=self.authority,
                                   reply_to=prop.id, proposal=prop)

    def propose_published(self, found: Discovery, test: Optional[dict] = None) -> tuple[SentMessage, Receipt]:
        """s3.3 case 2: hand the service's own published description to this Authority, unchanged
        (the same JSON value), with its address in `source`."""
        if found.kind != "operated" or found.document is None:
            raise ValueError("only a well-known description that says how the service is operated")
        return self.propose(found.document, test=test, source=found.url)

    def proposal_status(self, proposal: SentMessage, wait: Optional[int] = None) -> Receipt:
        """`status` naming a proposal returns its receipt again."""
        msg = self._message("status", proposal=proposal.id, wait=wait)
        timeout = max(self.timeout, (min(wait, MAX_WAIT) if wait else 0) + 15)
        return check_receipt(self.post(sign_message(msg, self.key), timeout), keys=self._key_lookup(),
                             authority=self.authority, reply_to=msg["id"], proposal=proposal)


# --------------------------------------------------------------------------- the holder (s6)

def parse_origin(origin: Any) -> tuple[str, str, int]:
    """An origin `scheme://host[:port]` with no path, as (scheme, host, port) for comparison."""
    if not isinstance(origin, str):
        raise CredentialError("an origin is text")
    u = urllib.parse.urlsplit(origin)
    if not u.scheme or not u.hostname or u.path or u.query or u.fragment or "@" in u.netloc \
            or origin.endswith(("?", "#")):
        raise CredentialError(f"{origin!r} is not an origin")
    return _origin_tuple(u)


def _origin_tuple(u: urllib.parse.SplitResult) -> tuple[str, str, int]:
    scheme = u.scheme.lower()
    default = {"http": 80, "https": 443}.get(scheme, -1)
    return scheme, (u.hostname or "").lower(), u.port if u.port is not None else default


def same_origin(a: str, b: str) -> bool:
    """Scheme and host equal regardless of case, ports equal with the scheme's default when missing (s6)."""
    return parse_origin(a) == parse_origin(b)


def url_origin(url: str) -> tuple[str, str, int]:
    """The origin of a request URL, for rule 1 of s6."""
    try:
        return _origin_tuple(urllib.parse.urlsplit(url))
    except ValueError:
        raise CredentialError(f"{url!r} has no origin") from None


def ca_context(credential: Mapping[str, Any]) -> Optional[ssl.SSLContext]:
    """s6 `ca`: a TLS context that trusts the credential's certificate authorities besides the
    authorities trusted anyway. It is used for the credential's origins (`ca_origins`) and nothing else.
    """
    pem = credential.get("ca")
    if pem is None:
        return None
    if not isinstance(pem, str) or "-----BEGIN CERTIFICATE-----" not in pem:
        raise CredentialError("ca is PEM text")
    try:
        context = ssl.create_default_context()  # the authorities trusted anyway
        context.load_verify_locations(cadata=pem)  # and these, for this credential only
        return context
    except (ssl.SSLError, ValueError) as exc:
        raise CredentialError(f"ca cannot be read: {exc}") from None


def ca_origins(credential: Mapping[str, Any]) -> list[tuple[str, Optional[int]]]:
    """Where `ca` is trusted (s6): the origins of an `http` or `sigv4` credential, as (host, port);
    for a `url` credential the host and port of its URL (port None when the URL names none)."""
    if credential.get("type") == "url":
        u = urllib.parse.urlsplit(credential.get("url") or "")
        if not u.hostname:
            raise CredentialError("the url of a url credential has no host")
        return [(u.hostname.lower(), u.port)]
    return [(host, port) for _, host, port in (parse_origin(o) for o in credential.get("origins") or [])]


class HttpCredential:
    """The holder of an `http` credential: attaches it to requests under the rules of s6.

    The secret values are never shown by repr/str (rule 5). `not_after` is `grant.expires`.
    """

    def __init__(self, credential: Mapping[str, Any], not_after: Optional[int] = None) -> None:
        if credential.get("type") != "http":
            raise CredentialError(f"not an http credential: {credential.get('type')!r}")
        origins = credential.get("origins")
        if not isinstance(origins, list) or not origins:
            raise CredentialError("an http credential has at least one origin")
        self._origins = [parse_origin(o) for o in origins]
        self.origins = list(origins)
        self._headers = self._text_map(credential.get("headers", {}), "headers")
        if len({k.lower() for k in self._headers}) != len(self._headers):
            raise CredentialError("headers names a header twice (names are compared without regard to case)")
        self._query = self._text_map(credential.get("query", {}), "query")
        ends = [t for t in (not_after, credential.get("expires")) if _is_int(t)]
        self.not_after = min(ends) if ends else None
        self.summary = credential.get("summary")
        self._ssl_context = ca_context(credential)

    @staticmethod
    def _text_map(value: Any, name: str) -> dict[str, str]:
        if not isinstance(value, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in value.items()):
            raise CredentialError(f"{name} is an object of text")
        return dict(value)

    def __repr__(self) -> str:
        return f"<HttpCredential origins={self.origins} (values hidden)>"

    __str__ = __repr__

    @property
    def trusts_private_ca(self) -> bool:
        return self._ssl_context is not None

    def applies_to(self, url: str) -> bool:
        """Whether the origin of `url` is one of the credential's origins (rule 1)."""
        return url_origin(url) in self._origins

    def apply(self, url: str, headers: Optional[Mapping[str, str]] = None,
              now: Optional[float] = None) -> tuple[str, dict[str, str]]:
        """Return the URL and headers with the credential attached (rules 1, 2).

        A URL outside the credential's origins is refused: such a request is not sent at all.
        Header names are compared without regard to case, query names exactly.
        """
        if not self.applies_to(url):
            raise CredentialError(f"the credential is not for the origin of {url!r}: not sent")
        if self.not_after is not None and (now if now is not None else _time.time()) >= self.not_after:
            raise CredentialError("the credential has expired")
        names = {k.lower() for k in self._headers}
        out = {k: v for k, v in (headers or {}).items() if k.lower() not in names}
        out.update(self._headers)
        if self._query:
            u = urllib.parse.urlsplit(url)
            kept = [part for part in u.query.split("&") if part and
                    urllib.parse.unquote_plus(part.split("=", 1)[0]) not in self._query]
            query = "&".join(kept + [urllib.parse.urlencode(self._query)])
            url = urllib.parse.urlunsplit((u.scheme, u.netloc, u.path, query, u.fragment))
        return url, out

    def send(self, method: str, url: str, headers: Optional[Mapping[str, str]] = None,
             body: Optional[bytes] = None, timeout: float = 30.0,
             transport: Transport = http_request) -> HttpResponse:
        """Send one request with the credential. A redirect is returned to the caller, not followed (rule 3).
        With `ca`, TLS also trusts those authorities, and only on the credential's own origins."""
        url, hdrs = self.apply(url, headers)
        if self._ssl_context is not None:
            return transport(method, url, hdrs, body, timeout, ssl_context=self._ssl_context)
        return transport(method, url, hdrs, body, timeout)


class CredentialSet:
    """The holder of a `set` (s6): two to eight credentials, each used as if it had come alone.

    A request goes with the member whose origins hold its address; no origin is in two members; a
    request no member's origins hold is not sent. `expires` belongs to the set: one found on a
    member is ignored, and so is a member that is itself a set. A member of a type this holder does
    not know is handed to the application (`for_application`) and the other members are used.
    """

    def __init__(self, credential: Mapping[str, Any], not_after: Optional[int] = None) -> None:
        if credential.get("type") != "set":
            raise CredentialError(f"not a set: {credential.get('type')!r}")
        members = credential.get("credentials")
        if not isinstance(members, list) or not 2 <= len(members) <= 8:
            raise CredentialError("a set holds two to eight credentials")
        ends = [t for t in (not_after, credential.get("expires")) if _is_int(t)]
        self.not_after = min(ends) if ends else None
        self.members: list[dict] = []          # the members this holder uses, without `expires`
        self.for_application: list[dict] = []  # members of a type it does not know (rule 4)
        self.ignored = 0                       # members that were themselves sets
        self._by_origin: dict[tuple[str, str, int], int] = {}
        for i, m in enumerate(members):
            if not isinstance(m, dict) or not isinstance(m.get("type"), str):
                raise CredentialError(f"credentials[{i}] is not a credential")
            if m["type"] == "set":
                self.ignored += 1
                continue
            if m["type"] not in CREDENTIAL_TYPES:
                self.for_application.append(m)
                continue
            m = {k: v for k, v in m.items() if k != "expires"}
            origins = m.get("origins") if m["type"] in ("http", "sigv4") else None
            for o in (origins if isinstance(origins, list) else []):
                if parse_origin(o) in self._by_origin:
                    raise CredentialError(f"origin {o} appears in two members of the set")
                self._by_origin[parse_origin(o)] = len(self.members)
            self.members.append(m)
        self._http = {i: HttpCredential(m, self.not_after) for i, m in enumerate(self.members) if m["type"] == "http"}

    def __repr__(self) -> str:
        return (f"<CredentialSet types={[m['type'] for m in self.members]} "
                f"for the application={[m['type'] for m in self.for_application]} (values hidden)>")

    __str__ = __repr__

    def _index_for(self, url: str) -> int:
        i = self._by_origin.get(url_origin(url))
        if i is None:
            raise CredentialError(f"no member of the set is for the origin of {url!r}: not sent")
        return i

    def member_for(self, url: str) -> dict:
        """The member to attach to a request to `url` (rule 1). Refused when no member holds the address."""
        return self.members[self._index_for(url)]

    def send(self, method: str, url: str, headers: Optional[Mapping[str, str]] = None,
             body: Optional[bytes] = None, timeout: float = 30.0,
             transport: Transport = http_request) -> HttpResponse:
        """Send with the member for that origin. A sigv4 member is handed to the application to sign."""
        i = self._index_for(url)
        if i not in self._http:
            raise CredentialError(f"the {self.members[i]['type']} member for {url!r} is used by the application")
        return self._http[i].send(method, url, headers, body, timeout, transport)


def holder_for(credential: Mapping[str, Any], not_after: Optional[int] = None) -> HttpCredential | CredentialSet:
    """The holder for a credential. Other types are not guessed (rule 4): the caller gets a
    CredentialError and hands the object to the application (`ca_context` helps with `ca`)."""
    if credential.get("type") == "http":
        return HttpCredential(credential, not_after)
    if credential.get("type") == "set":
        return CredentialSet(credential, not_after)
    raise CredentialError(f"no holder for credential type {credential.get('type')!r}; hand it to the application")


# --------------------------------------------------------------------------- command line

def _main(argv: list[str]) -> int:
    """python oasi_client.py keygen FILE | thumbprint FILE | metadata AUTH | describe AUTH SERVICE
    | discover SERVICE | list AUTH KEYFILE"""
    if len(argv) < 2:
        print(_main.__doc__)
        return 2
    cmd, args = argv[1], argv[2:]
    if cmd == "keygen":
        save_key(args[0], generate_key())
        print(thumbprint(public_jwk(load_key(args[0]))))
    elif cmd == "thumbprint":
        print(thumbprint(public_jwk(load_key(args[0]))))
    elif cmd == "metadata":
        print(json.dumps(OasiClient(args[0], generate_key()).metadata(), indent=2))
    elif cmd == "describe":
        print(json.dumps(OasiClient(args[0], generate_key()).description(args[1]), indent=2))
    elif cmd == "discover":
        found = discover(args[0])
        print(found.kind, found.authority or found.detail or found.url)
    elif cmd == "list":
        for e in OasiClient(args[0], load_key(args[1])).list().requests:
            print(json.dumps(e))
    else:
        print(_main.__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(_main(sys.argv))
