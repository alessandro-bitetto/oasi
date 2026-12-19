"""Private, single-operator enrollment for the manual provisioning trial.

Local records are operator assertions. The directory, the terminal and the
broker pipe are trusted. A same-UID program is inside this trust boundary.
"""
import argparse
from contextlib import contextmanager
import json
import os
import re
import secrets
import stat
import subprocess
import sys
from tempfile import NamedTemporaryFile
import time

import channel
import exchange
from exchange import require
from provisioning import ReviewError, _utc

ISSUER = "urn:oasi:issuer:local"
NAMESPACE = "urn:oasi:namespace:local"
WEEK = 7 * 86400
UNBOUND = "Ask the resource owner to establish a mandate for this account, phase and scope."


def _encode(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode() + b"\n"


def _id(kind):
    return f"urn:oasi:{kind}:" + secrets.token_hex(16)


def _path(identifier):
    match = re.fullmatch(r"urn:oasi:(mandate|admission):([a-f0-9]{32})", identifier)
    require(match, "Expected the full local mandate or admission ID.")
    return channel.private_directory(create=True) / f"{match[1]}-{match[2]}.json"


def _save(record):
    # Keep exactly the compact representation validated over the broker pipe.
    # A new ID must never replace a previously established record.
    data = _encode(record).rstrip(b"\n")
    require(len(data) <= 262144, "Oversized trust record.")
    path = _path(record["id"])
    with NamedTemporaryFile(dir=path.parent) as tmp:
        tmp.write(data)
        tmp.flush()
        os.fsync(tmp.fileno())
        os.link(tmp.name, path)


def _load(path):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb") as source:
        info = os.fstat(source.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1
                and info.st_size <= 262144, "Unsafe local trust record.")
        record = exchange.parse(source.read(262145).decode())
    require(_path(record["id"]) == path and path.name.startswith(record["kind"] + "-"),
            "Local trust record ID mismatch.")
    return record


def _records(kind):
    for path in sorted(channel.private_directory(create=True).glob(f"{kind}-*.json")):
        try:
            record = _load(path)
        except FileNotFoundError:
            continue
        require(subprocess.run([exchange.BROKER, "--validate-trust"], input=_encode(record),
                               stderr=subprocess.DEVNULL).returncode == 0, "Invalid local trust record.")
        yield record


class Binding:
    """Immutable host presentation and one terminal admission for this plan."""

    def __init__(self, host, mandate, existing, request):
        self.host = host
        self.key = request["id"]
        self.sharing = False
        identity = host.identity
        self.mandate = mandate
        self.existing = existing
        self.expires_at = min(int(time.time()) + 86400, mandate["expires_at"])
        self.admission = dict(kind="admission", version="draft-01", id=_id("admission"),
                              mandate=mandate["id"], authority=mandate["authority"],
                              expires_at=self.expires_at, **identity)
        # A local release is the frozen proposal, never a claim about running code.
        self.args = [mandate["authority"], mandate["provisioner"], identity["issuer"],
                     identity["namespace"], identity["actor"], identity["subject"],
                     "urn:oasi:release:" + request["id"]]
        preflight = b"".join(map(_encode, (mandate, self.admission, request)))
        require(subprocess.run([exchange.BROKER, "--resolve", *self.args], input=preflight,
                               stderr=subprocess.DEVNULL).returncode == 0,
                "Invalid local mandate, admission or identity.")

    def check(self, *, require_admission=True):
        try:
            records = [self.mandate] if self.existing else []
            if require_admission:
                records.append(self.admission)
            for record in records:
                if _encode(_load(_path(record["id"]))) != _encode(record):
                    raise ValueError
            require(time.time() < self.expires_at)
        except (OSError, KeyError, TypeError, ValueError, RecursionError):
            raise ReviewError("trust_inactive", "Admission or mandate expired, changed or revoked.") from None

    def activate(self, save):
        _save(self.admission)
        try:
            if save and not self.existing:
                _save(self.mandate)
                self.existing = True
                print("Saved mandate  ", self.mandate["id"], "·", _utc(self.mandate["expires_at"]))
            self.check()
            self.host.active[self.key] = self
        except BaseException:
            self.close()
            raise
        print("Admission      ", self.admission["id"], "·", _utc(self.expires_at))

    def close(self):
        if self.sharing:
            return
        self.host.active.pop(self.key, None)
        _path(self.admission["id"]).unlink(missing_ok=True)


class Trust:
    def __init__(self, config, actor, subject):
        self.identity = dict(issuer=ISSUER, namespace=NAMESPACE, actor=actor, subject=subject)
        self.settings = getattr(config, "authority", {})
        self.registered_only = getattr(config, "registered_only", False)
        self.refused = set()
        self.denied = set()
        self.active = {}

    @contextmanager
    def disclosure(self, key):
        # Native cleanup runs as soon as the one-shot read finishes. Keep the
        # admission revocable until the operator has decided on the disclosure.
        binding = self.active[key]
        binding.sharing = True
        try:
            yield binding.check
        finally:
            binding.sharing = False
            binding.close()

    def candidates(self, service, account, phase):
        a = self.settings["authority"]
        return [r for r in _records("mandate")
                if r["owner"] == r["authority"] == a
                and r["provisioner"] == self.settings["provisioner"]
                and r["approval"] == r["provisioning"] == "manual"
                and (r["service"], r["account"], r["phase"]) == (service, account, phase)
                and time.time() < r["expires_at"]]

    def discover(self, service, account, phase):
        require(phase in ("build", "use") and all(isinstance(s, str) and s for s in (service, account)))
        if not self.candidates(service, account, phase):
            return []
        return [dict(kind="authority", version="draft-01", authority=self.settings["authority"],
                     service=service, account=account, phase=phase, approval="manual", provisioning="manual")]

    def present(self, request, guide):
        method = request["integration"]["method"]
        account = method["parameters"]["account"]
        key = (request["service"], account, request["phase"])
        rights = method["requires"]
        scope = {(key, right["resource"], right["action"]) for right in rights}
        if key in self.refused or scope & self.denied:
            raise ReviewError("refused", "Respect the previous refusal. Do not retry or reroute the request.")
        matches = [r for r in self.candidates(*key)
                   if set(map(_encode, rights)).issubset(map(_encode, r["permissions"]))]
        if len(matches) > 1:
            raise ReviewError("ambiguous_mandate", "The operator must resolve overlapping mandates.")
        if not matches and self.registered_only:
            raise ReviewError("delegation_required", UNBOUND)
        authority = self.settings["authority"]
        mandate = matches[0] if matches else dict(
            version="draft-01", kind="mandate", id=_id("mandate"), owner=authority,
            authority=authority, provisioner=self.settings["provisioner"],
            approval="manual", provisioning="manual", service=request["service"], account=account,
            phase=request["phase"], permissions=rights, expires_at=int(time.time()) + WEEK)
        t = guide.text
        print("\n────", t("Ammissione alla revisione", "Admission to review"), "────")
        print("Authority     ", authority)
        print("Actor         ", self.identity["actor"])
        print("Subject       ", self.identity["subject"])
        print("Service       ", json.dumps(request["service"]), "·", json.dumps(account), "·", request["phase"])
        print("Mandate       ", mandate["id"] if matches else t("primo utilizzo", "first use"))
        print(t("ADMIT consente di presentare il piano. Nessun permesso concesso. Invio per rifiutare.",
                "ADMIT allows this plan to be presented. No access granted. Return to refuse."))
        choice = input("ADMIT / UNBOUND > ").strip()
        if choice == "UNBOUND":
            raise ReviewError("delegation_required", UNBOUND)
        if choice != "ADMIT":
            self.refused.add(key)
            raise ReviewError("admission_refused", "The Authority declined this presentation. Do not retry.")
        binding = Binding(self, mandate, bool(matches), request)
        binding.check(require_admission=False)
        return binding

    def deny(self, request):
        method = request["integration"]["method"]
        key = (request["service"], method["parameters"]["account"], request["phase"])
        self.denied.update((key, right["resource"], right["action"]) for right in method["requires"])


def main():
    parser = argparse.ArgumentParser(prog="./oasi trust")
    commands = parser.add_subparsers(dest="action", required=True)
    test = commands.add_parser("test", help="Use the local Rust broker and a test operator")
    test.add_argument("--postgres", action="store_true", help="Also test real ACLs in disposable local PostgreSQL")
    commands.add_parser("list", help="List private local mandates and admission records")
    commands.add_parser("revoke", help="Withdraw a local mandate or admission").add_argument("id")
    args = parser.parse_args()
    if args.action == "test":
        exchange.build()
        tests = ["test_trust"]
        env = os.environ.copy()
        if args.postgres:
            tests.append("test_trust_postgres")
            env["OASI_TEST_DOCKER"] = "1"
        sys.exit(subprocess.call([sys.executable, "-B", "-m", "unittest", "-v", *tests],
                                 cwd=exchange.HERE, env=env))
    if args.action == "list":
        exchange.build()
        for kind in ("mandate", "admission"):
            for record in _records(kind):
                print(json.dumps(record, indent=2))
        return
    require(sys.stdin.isatty() and sys.stdout.isatty(), "Revoke access in the operator terminal.")
    path = _path(args.id)
    snapshot = _load(path)
    print(json.dumps(snapshot, indent=2))
    if input("Type REVOKE to withdraw this record > ") == "REVOKE":
        require(_encode(_load(path)) == _encode(snapshot), "The record changed. Check again.")
        path.unlink()
        print("Local trust withdrawn. Check cleanup in the Authority terminal and at the provider.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, KeyError, ValueError, TypeError, EOFError, KeyboardInterrupt) as error:
        sys.exit(f"Stopped. {error}")
