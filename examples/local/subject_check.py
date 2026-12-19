"""Probe a disposable subject with a fixed script and a data-only manifest."""
import hashlib
import json
import re

if __package__:
    from . import isolated, provider
else:
    import isolated
    import provider


_SCRIPT = r"""
const fs = require("node:fs");
const input = fs.readFileSync(0);
const manifest = JSON.parse(input.toString("utf8"));
const status = fs.readFileSync("/proc/self/status", "utf8");
const mounts = fs.readFileSync("/proc/self/mountinfo", "utf8").trim().split("\n")
    .map(line => line.split(" "));
const allowed = new Set(["/", "/etc/hosts", "/etc/hostname", "/etc/resolv.conf"]);
const virtual = new Set(["proc", "sysfs", "tmpfs", "devpts", "mqueue", "cgroup", "cgroup2"]);
const networks = Object.keys(require("node:os").networkInterfaces());
const sockets = ["/var/run/docker.sock", "/run/docker.sock", "/run/host-services/ssh-auth.sock",
                 "/run/ssh-agent.sock", "/ssh-agent"];
process.stdout.write(JSON.stringify({
    id: manifest.id,
    grant_ids: manifest.grants.map(g => g.id),
    digest: require("node:crypto").createHash("sha256").update(input).digest("hex"),
    empty_env: Object.keys(process.env).length === 0,
    no_user_mounts: mounts.every(row => allowed.has(row[4]) ||
        (/^\/(proc|sys|dev)(\/|$)/.test(row[4]) && virtual.has(row[row.indexOf("-") + 1]))),
    no_agent_sockets: sockets.every(path => !fs.existsSync(path)),
    loopback_only: networks.length === 1 && networks[0] === "lo",
    read_only: mounts.some(row => row[4] === "/" && row[5].split(",").includes("ro")),
    unprivileged: process.getuid() === 65534 && process.getgid() === 65534 &&
        /^NoNewPrivs:\s+1$/m.test(status) &&
        ["CapEff", "CapPrm", "CapBnd", "CapAmb"].every(k => new RegExp("^" + k + ":\\s+0+$", "m").test(status))
}));
"""

_CHECKS = ("empty_env", "no_user_mounts", "no_agent_sockets", "loopback_only",
           "read_only", "unprivileged")
_REQUIRED = {"id", "service", "permissions", "expires_at"}
_PROVIDER = _REQUIRED | {"account", "principal", "authentication"}


def _identifier(value):
    return type(value) is str and value.isprintable() and value.strip() == value and bool(value)


def _uri(value):
    return _identifier(value) and re.fullmatch(r"[a-zA-Z][a-zA-Z0-9+.-]*:\S+", value)


def _validate(manifest):
    if (type(manifest) is not dict or set(manifest) != {"id", "grants"}
            or not _uri(manifest["id"]) or type(manifest["grants"]) is not list):
        raise ValueError("Invalid subject manifest.")
    ids = []
    for grant in manifest["grants"]:
        if (type(grant) is not dict or grant.keys() not in (_REQUIRED, _PROVIDER)
                or not _uri(grant["service"]) or not _identifier(grant["id"])
                or type(grant["expires_at"]) is not int or grant["expires_at"] <= 0
                or type(grant["permissions"]) is not list
                or not all(type(p) is dict for p in grant["permissions"])
                or not all(_identifier(grant[k]) for k in ("account", "principal") if k in grant)):
            raise ValueError("Invalid grant in subject manifest.")
        if "authentication" in grant:
            provider.authentication_label(grant["authentication"])
        ids.append(grant["id"])
    if len(set(ids)) != len(ids):
        raise ValueError("Duplicate grant ID.")
    return ids


def check(manifest: dict) -> dict:
    """Check isolation and byte-for-byte delivery, without exercising any grant."""
    ids = _validate(manifest)
    try:
        # Match isolated.run_script's exact stdin encoding. Hash the entire payload
        # without sending resource names or private constraints back over stdout.
        data = json.dumps(manifest, separators=(",", ":"), allow_nan=False).encode()
    except (TypeError, ValueError, RecursionError):
        raise ValueError("Invalid subject manifest data.") from None
    expected = dict(id=manifest["id"], grant_ids=ids, digest=hashlib.sha256(data).hexdigest())
    output = isolated.run_script(_SCRIPT, manifest)
    try:
        result = json.loads(output)
    except (ValueError, TypeError, RecursionError):
        raise ValueError("Invalid diagnostic response.") from None
    if (type(result) is not dict or set(result) != expected.keys() | set(_CHECKS)
            or any(result[k] != value for k, value in expected.items())):
        raise ValueError("Subject manifest integrity check failed.")
    for key in _CHECKS:
        if result[key] is not True:
            raise ValueError(f"Subject isolation check failed ({key}).")
    del result["digest"]
    return dict(result, manifest_intact=True)
