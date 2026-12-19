"""Transport and trusted callbacks for a single draft-01 negotiation.

The Rust broker checks the wire, decisions and exact permissions. The host
installs and observes the operation. Only the caller may later consume it.
"""
from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
import json
import math
import os
from pathlib import Path
import shutil
import subprocess
import time
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from trust import Binding

from grants import Lease

HERE = Path(__file__).resolve().parent
BROKER = HERE.parents[1] / "target/debug/examples/broker"
SUBJECT = "urn:oasi:trial:local-operator"


def require(condition, reason="Invalid trial request."):
    if not condition:
        raise ValueError(reason)


def _wire_float(token):
    # The broker sees the re-encoded value. Compare its decimal spelling
    # against the original before any permission or mandate can be rounded.
    number = float(token)
    try:
        if math.isfinite(number) and Decimal(token) == Decimal(str(number)):
            return number
    except InvalidOperation:
        pass
    raise ValueError("JSON number cannot be preserved exactly.")


def parse(text):
    def unique(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs), "Duplicate JSON member.")
        return obj
    value = json.loads(text, object_pairs_hook=unique, parse_float=_wire_float)
    require(isinstance(value, dict))
    json.dumps(value, allow_nan=False, ensure_ascii=False).encode()
    return value


def show(text):
    # Never render control characters, terminal sequences or bidi overrides.
    print("\n".join("".join(c if c.isprintable() else ascii(c)[1:-1] for c in line)
                    for line in text.split("\n")))


def build():
    env = os.environ.copy()
    if not shutil.which("cargo"):
        cache = Path.home() / "Library/Caches/codex-protocol-rust"
        env.update(CARGO_HOME=str(cache / "cargo"), RUSTUP_HOME=str(cache / "rustup"),
                   PATH=f"{cache}/cargo/bin:" + env["PATH"])
    subprocess.run(["cargo", "build", "--quiet", "--locked", "-p", "oasi-cli", "--example", "broker",
                    "--target-dir", str(HERE.parents[1] / "target")],
                   cwd=HERE.parents[1], env=env, check=True)


@dataclass(frozen=True)
class Installation:
    observe: Callable
    execute: Callable
    cleanup: Callable
    before_use: Callable | None = None
    expires_at: int | None = None
    # The service shows no effective access. The trusted host ran the approved probes instead.
    tested: bool = False


@dataclass(frozen=True)
class ProviderPlan:
    install: Callable
    provisioner: str
    ttl_seconds: int
    approved: bool
    binding: "Binding"


@dataclass(frozen=True)
class RecurringPlan:
    """Trusted adapter's policy for an explicitly reviewed recurring grant."""
    install: Callable
    interval_seconds: int
    ttl_seconds: int
    max_uses: int | None


def negotiate(request, config, review, decisions, *, binding_subject=None):
    """Preflight, then return the decision and any unconsumed lease.

    review validates the profile and displays its exact scope. It returns an
    installer, invoked only after approval. No application operation runs here.
    """
    authority = config.authority
    if "subject" in request:
        # The host authenticates the consumer. A build lease belongs to its
        # discovery channel, a use lease to the isolated integration.
        require(binding_subject and ((binding_subject == request["subject"]) ==
                                     (request.get("phase") == "use")),
                "Incorrect grant recipient for this phase.")
    else:
        require(binding_subject is None, "Missing request subject.")
    require(authority["interface"] == "terminal" and authority["policy"] == "ask-every-time")
    # Nothing goes to the decision engine until the request is valid and routed.
    wire = json.dumps(request, allow_nan=False, separators=(",", ":")).encode()
    require(len(wire) <= 262144 and request.get("revision") == 1
            and subprocess.run([BROKER, "--validate"], input=wire + b"\n",
                               stderr=subprocess.DEVNULL).returncode == 0,
            "Invalid draft-01 request.")
    try:
        plan = review(request)
    except ValueError as exc:
        # Input and registration errors belong to the host, never to the Authority.
        return "rejected", exc
    provisioner = plan.provisioner if isinstance(plan, ProviderPlan) else authority["provisioner"]
    binding = plan.binding if isinstance(plan, ProviderPlan) else None
    cmd = ([BROKER, "--admitted", *binding.args] if binding else
           [BROKER, authority["authority"], provisioner])
    with ExitStack() as cleanup, ExitStack() as processes:
        if binding and plan.approved:
            cleanup.callback(binding.close)
            binding.check()
        proc = processes.enter_context(subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                       stderr=subprocess.DEVNULL, start_new_session=True))
        def send(obj):
            wire = json.dumps(obj, allow_nan=False, separators=(",", ":")).encode()
            require(len(wire) <= 262144)
            proc.stdin.write(wire + b"\n")
            proc.stdin.flush()

        def receive(*expected):
            wire = proc.stdout.readline(262146)
            require(wire.endswith(b"\n"), "Rust broker rejected the message.")
            d = parse(wire)
            require(d["status"] in expected and d["id"] == request["id"]
                    and d.get("subject") == request.get("subject")
                    and d["authority"] == authority["authority"]
                    and d["service"] == request["service"] and d["revision"] == 1
                    and d.get("provisioner", provisioner) == provisioner)
            if binding:
                # The broker has a snapshot. Recheck local withdrawals before
                # recording or forwarding a decision, including a late grant.
                binding.check(require_admission=plan.approved and d["status"] != "failed")
            decisions.append(d)
            if config.wire:
                print(json.dumps(d))
            else:
                print("  OASI  " + d["status"])
            return d

        if binding:
            for record in (binding.mandate, binding.admission):
                if config.wire:
                    print(json.dumps(record))
                send(record)
        if config.wire:
            print(json.dumps(request))
        send(request)
        receive("pending")
        approval = {"action": "approve"}
        limits = {}
        if isinstance(plan, ProviderPlan):
            install = plan.install
        elif isinstance(plan, RecurringPlan):
            install = plan.install
            approval["ttl_seconds"] = plan.ttl_seconds
            limits = dict(interval_seconds=plan.interval_seconds, max_uses=plan.max_uses)
            print(f"Recurring     At most once every {plan.interval_seconds}s for "
                  f"{plan.ttl_seconds}s after issuance or until the host exits.")
            if plan.max_uses is not None:
                print("Maximum uses ", plan.max_uses)
        else:
            install = plan
        accepted = (plan.approved if isinstance(plan, ProviderPlan) else
                    input("Type APPROVE for this operation, or Return to deny > ") == "APPROVE")
        if not accepted:
            send({"action": "deny"})
            receive("denied")
            return "denied", None
        if isinstance(plan, ProviderPlan):
            binding.check()
            approval["expires_at"] = min(int(time.time()) + plan.ttl_seconds, binding.expires_at)
        send(approval)
        receive("approved")
        receive("provisioning")
        try:
            if isinstance(plan, ProviderPlan):
                binding.check()
                require(time.time() < approval["expires_at"], "Provider approval expired.")
                installed = install(approval["expires_at"])
            else:
                installed = install()
            cleanup.callback(installed.cleanup)
            observed = installed.observe()
            if isinstance(plan, ProviderPlan):
                binding.check()
                require(json.dumps(observed, sort_keys=True) ==
                        json.dumps(request["integration"]["method"]["requires"], sort_keys=True),
                        "Effective permissions differ from the approved proposal.")
        except (ValueError, OSError, EOFError) as e:
            if binding:
                # A live Authority can report a failed installation after an
                # admission is withdrawn. Loss of its mandate is a local abort.
                binding.check(require_admission=False)
            send({"action": "fail"})
            receive("failed")
            show(str(e))
            return "failed", None
        report = {"action": "verify", "permissions": observed}
        if isinstance(plan, ProviderPlan):
            if installed.tested:
                report = {"action": "verify", "tested": True}
            report["expires_at"] = installed.expires_at
        send(report)
        if receive("verified", "failed")["status"] == "failed":
            return "failed", None
        final = receive("granted", "failed")
        if final["status"] == "failed":
            return "failed", None
        require(proc.wait(timeout=3) == 0, "Invalid broker exit.")
        # Transfer ownership to the session. The lease rechecks the installation
        # before accepting the handle and on any later application use.
        owner = cleanup.pop_all()
        lease = Lease(request, final["grant"], subject=binding_subject or SUBJECT,
                      observe=installed.observe, execute=installed.execute,
                      check_trust=binding.check if binding else None,
                      cleanup=owner.close, before_use=installed.before_use, **limits)
        return "granted", lease
