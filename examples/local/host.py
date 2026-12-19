"""Deployment adapters used by the reporting application."""
from dataclasses import dataclass
import json
import os
import re

import authentication
import postgres
import project
import provider
from exchange import BROKER, Installation, parse, require, show

PROFILE = "urn:oasi:trial:once:v1"
PROJECT, PG, OUTPUT = ("urn:oasi:trial:" + s for s in ("project", "postgres", "output"))


def evidence_name(name):
    return isinstance(name, str) and 0 < len(name) <= 512 and name.isprintable()


@dataclass(frozen=True)
class Binding:
    service: str
    action: str
    params: dict
    target: str
    install: object

    def permissions(self):
        return [dict(resource=self.service, action=self.action,
                     constraints=dict(max_uses=1, scope=self.params))]


def create(folder, name, content):
    # A single new regular file, mode 0600. Neither overwrite nor follow links.
    folder.mkdir(mode=0o700, exist_ok=True)
    root = os.open(folder, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        fd = os.open(name, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW,
                     0o600, dir_fd=root)
        with os.fdopen(fd, "wb") as stream:
            stream.write(content.encode())
    finally:
        os.close(root)
    return {"created": name}


def deployment_evidence(params, references, evidence):
    # The citation is a checkable claim. The operator judges relevance and target identity.
    name = params.get("deployment")
    require(evidence_name(name) and len(name.strip()) >= 3 and name == name.strip(), "Identify the evidenced deployment.")
    literal = re.compile(r"(?<![\w-])" + re.escape(name) + r"(?![\w-])", re.I)
    require(any(literal.search(evidence.get(key, "")) for key in references),
            "Cite a shared project excerpt containing the exact deployment name.")


def bind(request, config, scripts, evidence):
    i = request["integration"]
    m = i["method"]
    auth = authentication.trial_method(m)
    action, p, service = i["capability"], m["parameters"], request["service"]
    phase = request["phase"]
    require(i["source"] == "inferred" and m["profile"] == PROFILE and not i["files"]
            and set(i["evidence"]) <= evidence.keys() and request["revision"] == 1
            and not request.get("extensions") and evidence_name(request["goal"]))
    if service == PROJECT:
        require(config.project and phase == "build", "No project bound for discovery.")
        project.validate(action, p)
        binding = Binding(PROJECT, action, p, str(config.project),
                          lambda: lambda: project.discovery(config.project, action, p))
    elif service == PG:
        require(phase == "use" and action == "count", "Only a single filtered count is supported.")
        if config.project:
            deployment_evidence(p, i["evidence"], evidence)
        query = {k: v for k, v in p.items() if k != "deployment"}
        postgres.check_query(query)
        if config.postgres:
            binding = Binding(PG, "count", p, "local container / database / role = " +
                              " / ".join(config.postgres), lambda: postgres.prepare(*config.postgres, query))
        else:
            profile = config.pg_service
            if not profile:
                print("No database bound. A named TLS service can be selected for this request.")
                show(request["goal"])
                print("Proposed scope", json.dumps(p, indent=2))
                profile = input("Trusted libpq service NAME only (Return if unavailable) > ").strip()
                require(profile, "No trusted database route. Stop and report the missing binding.")
            postgres.check_service(profile)
            binding = Binding(PG, "count", p, "TLS PostgreSQL / libpq service " + profile,
                              lambda: postgres.prepare_remote(profile, query))
    elif action == "get" and service.startswith("https://"):
        require(phase == "build", "Provider metadata is a build operation.")
        deployment_evidence(p, i["evidence"], evidence)
        args = {k: v for k, v in p.items() if k != "deployment"}
        provider.validate(service, args)
        if config.lab:
            provider.fixture_route(service, args, config.lab)
        trusted, header = config.token_origin, config.header
        if auth:
            require(trusted == service and authentication.token_method(header) == auth,
                    "No trusted credential binding for this origin. Never ask for a key in chat.")
            args["auth"] = auth["method"]
        binding = Binding(service, "get", p, service + args["path"],
                          lambda: provider.prepare(service, args, trusted, header, config.lab))
    elif service == OUTPUT:
        require(phase == "use" and action == "create" and set(p) == {"script", "part", "name"})
        name, part, key = p["name"], p["part"], p["script"]
        require(part in ("source", "stdout") and isinstance(key, str) and key in scripts)
        ext = "cjs" if part == "source" else "(?:txt|json|md|csv|log)"
        require(isinstance(name, str) and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,80}\." + ext, name),
                "Expected a new simple filename with a supported extension.")
        content = scripts[key][part]
        require(content.strip(), "No content to export.")
        binding = Binding(OUTPUT, "create", p, str(config.output / name) + "\nContent\n" + content,
                          lambda: lambda: create(config.output, name, content))
    else:
        raise ValueError("No verified connector for this operation. Manual results are not accepted.")

    # Exact types matter too (Python considers True equal to 1).
    require(json.dumps(m["requires"], sort_keys=True) ==
            json.dumps(binding.permissions(), sort_keys=True),
            "Permission must bind one use and the exact operation parameters.")
    return binding


def reviewer(config, scripts, evidence):
    def review(request):
        binding = bind(request, config, scripts, evidence)
        print("\n──── Authority review ────")
        show(f"Request  {request['id']}  /  {request['phase']}  /  one use\n"
             f"Purpose  {request['goal']}\nService  {binding.service}\n"
             f"Action   {binding.action}\nTarget   {binding.target}")
        print("Scope   ", json.dumps(binding.params, indent=2))
        print("Evidence", json.dumps(request["integration"]["evidence"]))
        if binding.action == "get":
            print("One live GET during provisioning. Check the URL and all outgoing parameters.")
            if binding.params["auth"] == "token":
                print("Credential destination", config.token_origin, "/", config.header)
                print("Authentication", provider.authentication_label(request["integration"]["method"]["authentication"]))
        if binding.action in ("count", "get"):
            for key in request["integration"]["evidence"]:
                matches = [line for line in evidence[key].splitlines()
                           if binding.params.get("deployment", "").casefold() in line.casefold()]
                if matches:
                    show(f"  {key}  {matches[0][:240]}")
        if binding.service == PROJECT or binding.action == "get":
            print("You will preview the result before sending it to Codex.")
        elif binding.service == PG:
            print("Only the count will go to Codex.")

        def install():
            operation = binding.install()
            return Installation(binding.permissions, operation, getattr(operation, "close", lambda: None))

        return install

    return review
