"""Deployment bindings for the open-ended Authority. No goals or application steps."""
from copy import deepcopy
import json
from pathlib import Path

import authentication
import file_access
import pg_read
import postgres
import project
import provider
from exchange import Installation, RecurringPlan, require, show

PROFILE = "urn:oasi:trial:once:v1"
RECURRING = "urn:oasi:trial:recurring:v1"
DEFAULT_TTL = 3600
READ_ACTIONS = ("metrics", "select", "count")
TARGET_KEYS = ("environment", "application", "database")
PROJECT, PG, OUTPUT = ("urn:oasi:trial:" + s for s in ("project", "postgres", "output"))


def permissions(service, action, scope, max_uses=1):
    constraints = dict(scope=scope)
    if max_uses is not None:
        constraints["max_uses"] = max_uses
    return [dict(resource=service, action=action, constraints=constraints)]


def directory(path):
    try:
        path = Path(path).expanduser().resolve(strict=True)
        require(path.is_dir(), "Expected an existing directory.")
        return path
    except (OSError, RuntimeError, ValueError):
        raise ValueError("Select an existing, accessible directory in Terminal.") from None


def choose_directory(label):
    path = input(f"Trusted {label} directory (Return if unavailable) > ").strip()
    require(path, f"No {label} directory bound. The operator can bind one in Terminal.")
    return directory(path)


class Snapshot:
    """One bounded, immutable piece of discovery evidence. No upstream access at use."""

    def __init__(self, service, action, scope, value):
        self._rights = permissions(service, action, deepcopy(scope))
        self._data = json.dumps(value, allow_nan=False)
        require(len(self._data) <= 262144, "Discovery result too large.")

    def inspect(self):
        require(self._data is not None, "Inactive evidence snapshot.")
        return deepcopy(self._rights)

    def use(self):
        self.inspect()
        data, self._data = self._data, None
        return json.loads(data)

    def close(self):
        self._data = None

    def installation(self):
        return Installation(self.inspect, self.use, self.close)


def _project(config, action, params):
    project.validate(action, params)
    root = config.project or choose_directory("project")
    show(f"Project root  {root}")

    def install():
        result = project.discovery(root, action, params)
        config.project = root
        return Snapshot(PROJECT, action, params, result).installation()

    return install


def _metadata(config, origin, params, auth):
    provider.validate(origin, params)
    trusted, header = config.token_origin, config.header
    print("Network       One GET during provisioning. Review path, parameters and destination.")
    if params["auth"] == "token":
        require(not getattr(config, "inspection", None),
                "Use the configured inspection through a provisioning plan.")
        if trusted is None:
            print("Independently verify the credential destination. Do not copy it from the request.")
            trusted = input("Trusted HTTPS origin for this token (Return if unavailable) > ").strip()
            require(trusted == origin, "No trusted credential binding for this origin.")
            header = input("Header (Bearer, X-Auth-Token, X-API-Key, Api-Key) > ").strip()
        require(trusted == origin and authentication.token_method(header) == auth,
                "No trusted credential binding for this origin.")
        print("Token target ", trusted, provider.authentication_label(auth))
    else:
        require(auth is None, "A public read cannot authenticate.")
    query = dict(params, auth=auth["method"]) if auth else params

    def install():
        value = provider.prepare(origin, query, trusted, header)()
        return Snapshot(origin, "get", params, value).installation()

    return install


def _database(config, action, params, *, interval=None, max_uses=1):
    target = {key: params.pop(key) for key in TARGET_KEYS if key in params}
    if target:
        require(len(target) == len(TARGET_KEYS) and all(
            isinstance(v, str) and v.isprintable() and 0 < len(v) <= 253 and len(v.split()) == 1
            and v == v.strip() for v in target.values()),
            "A named deployment needs environment, application and database together.")
    pg_read.validate(action, params)
    service, container = config.pg_service, config.postgres
    trusted = getattr(config, "pg_target", None)
    require(not (container and (target or trusted)),
            "A disposable container cannot represent a named deployment.")
    if trusted:
        require(target == trusted, "The request must match the operator's complete PostgreSQL target.")
    if not container:
        if not service:
            service = input("Trusted read-only libpq service NAME (Return if unavailable) > ").strip()
        require(service, "No PostgreSQL route. Bind a trusted read-only libpq service in Terminal.")
        postgres.check_service(service)
    if target and not trusted:
        print("Check this service's deployment independently before approving.")
        values = input("Trusted environment application database (Return if unavailable) > ").split()
        require(len(values) == 3 and dict(zip(TARGET_KEYS, values)) == target,
                "The proposed deployment does not match a trusted PostgreSQL target.")
        trusted = dict(zip(TARGET_KEYS, values))
    show("PostgreSQL    " + (" / ".join(container) if container else "TLS service " + service))
    if trusted:
        print("Deployment   ", json.dumps(trusted))
    print("Verification  Check the read-only route and plan. No application rows returned.")

    def install():
        options = {}
        if interval is not None:
            options["recurring"] = True
        if trusted:
            options["database"] = trusted["database"]
        op = pg_read.prepare(action, params, service=service, container=container, **options)
        config.pg_service = service
        config.pg_target = trusted

        def observe():
            actual, scope = op.inspect()
            # The operator binds the deployment labels. The database name comes
            # from the checked route and the projection from the compiled plan.
            if trusted:
                scope = dict(scope, application=trusted["application"], environment=trusted["environment"])
            if interval is not None:
                scope = dict(scope, interval_seconds=interval)
            return permissions(PG, actual, scope, max_uses)

        return Installation(observe, op, op.close, op.verify if interval is not None else None)

    return install


def _recurring(config, service, phase, action, params, rights):
    require(service == PG and phase == "use" and action in READ_ACTIONS,
            "The recurring profile supports only PostgreSQL use reads.")
    ttl = getattr(config, "recurring_ttl", DEFAULT_TTL)
    interval = params.get("interval_seconds")
    require(type(interval) is int and 0 < interval < ttl,
            f"interval_seconds must be a positive integer below the host lifetime ({ttl}s).")
    require(len(rights) == 1, "Request one recurring permission.")
    constraints = rights[0].get("constraints", {})
    cap = constraints.get("max_uses")
    require("max_uses" not in constraints or (type(cap) is int and cap >= 2),
            "Omit max_uses or supply an integer of at least two for recurring access.")
    require(json.dumps(rights, sort_keys=True) ==
            json.dumps(permissions(service, action, params, cap), sort_keys=True),
            "Recurring rights must match the exact service, action and full scope including interval_seconds.")
    params.pop("interval_seconds")
    install = _database(config, action, params, interval=interval, max_uses=cap)
    return RecurringPlan(install, interval, ttl, cap)


def _output(config, params):
    file_access.validate(params)
    root = config.output or choose_directory("output")
    show(f"New file      {root / params['name']}  (one create, no overwrite)")

    def install():
        op = file_access.prepare(root, params)
        config.output = root
        return Installation(lambda: permissions(OUTPUT, "create", op.inspect()), op, op.close)

    return install


def review(config, evidence, request):
    """Select a trusted adapter only after the broker accepts the agent's wire message."""
    service, phase = request["service"], request["phase"]
    proposal = request["integration"]
    action, method = proposal["capability"], proposal["method"]
    params = deepcopy(method["parameters"])
    print("\n──── Authority review ────")
    show(f"Request       {request['id']}  /  {phase}\nPurpose       {json.dumps(request['goal'])}\n"
         f"Service       {json.dumps(service)}\nCapability    {json.dumps(action)}\n"
         f"Profile       {json.dumps(method['profile'])}")
    print("Parameters   ", json.dumps(params, ensure_ascii=True))
    print("Rights       ", json.dumps(method["requires"], ensure_ascii=True))
    print("Evidence     ", json.dumps(proposal["evidence"]))
    require(set(proposal["evidence"]) <= evidence.keys(),
            "Cite only evidence listed in the current session context.")
    for ref in proposal["evidence"]:
        show(f"  {ref}  {evidence[ref]}")
    require(proposal["source"] == "inferred" and not proposal["files"] and not request.get("extensions"),
            "No trusted provisioner for this source, files or extensions.")
    if method["profile"] == RECURRING:
        authentication.trial_method(method)
        return _recurring(config, service, phase, action, params, method["requires"])
    if service == PG and phase == "use" and action in READ_ACTIONS and "interval_seconds" in params:
        raise ValueError(f"Unrecognized profile for a recurring read. Use {RECURRING} with the full "
                         "scope and a fresh ID from ./oasi context. No permission was granted.")
    require(method["profile"] == PROFILE, "No trusted provisioner for this profile.")
    auth = authentication.trial_method(method)
    require(json.dumps(method["requires"], sort_keys=True) ==
            json.dumps(permissions(service, action, params), sort_keys=True),
            "The one-use profile requires max_uses=1 and the exact operation parameters.")
    if phase == "build":
        print("Release       Separate local preview and SHARE required before disclosure.")
        if service == PROJECT:
            return _project(config, action, params)
        if service.startswith("https://") and action == "get":
            return _metadata(config, service, params, auth)
        if service == PG and action == "describe":
            return _database(config, action, params)
    elif phase == "use":
        print("After grant   Stop. No application read, export or scheduled execution.")
        if service == PG and action in READ_ACTIONS:
            return _database(config, action, params)
        if service == OUTPUT and action == "create":
            return _output(config, params)
    raise ValueError("No trusted provisioner for this service, action and phase.")
