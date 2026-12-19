"""Negotiate access for a goal supplied by the caller. Never start the application."""
import argparse
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
import secrets
import subprocess
import sys

import authentication
import bindings
import channel
import exchange
from exchange import require, show
from instruction_bundle import compose
import manual
import planner
import postgres
import provider
import provisioning
import trust

LOCAL_FORMAT = (exchange.HERE / "requesting.txt").read_text()
LOCAL_RULES = (exchange.HERE / "local_bindings.txt").read_text()
EXISTING_ACCESS = """Use your ordinary tools to read relevant documentation and source you are
already permitted to read. project_root is an optional location hint. It grants no
new rights. Do not request OASI access to search, index or read the local project.
Keep credentials, private content and file contents out of the request. Cite
"local" only for permitted sources you consulted. Identify them briefly in goal.
If you lack access to a required local source, report that gap to the user."""
REVIEWED_ACCESS = """Read project evidence only through reviewed build requests.
* urn:oasi:trial:project, build. search {"text":"literal"} returns paths and lines,
  excerpt {"path":"relative/file","start":1,"lines":40} reads up to 160 lines,
  index {} lists eligible sources. Prefer focused discovery when possible.
A shared index or search can include limits beside result. These mark bounds
reached or files skipped. Even an empty result cannot establish absence.
Use a relevant excerpt to verify a lead. Never infer live state from source.
For project reads use the full draft-01 request below. Copy the exact action
and parameters into the permission. The operator selects the directory.
{"version":"draft-01","kind":"request","id":"<next>","revision":1,
 "subject":"<subject.id>","service":"urn:oasi:trial:project","phase":"build",
 "goal":"<missing fact>","integration":{"source":"inferred","capability":"<action>",
 "evidence":["goal"],"files":[],"method":{"profile":"urn:oasi:trial:once:v1",
 "parameters":<parameters>,"requires":[{"resource":"urn:oasi:trial:project",
 "action":"<action>","constraints":{"max_uses":1,"scope":<parameters>}}]}}}"""
CHAT = """For a known service and account, you may look up a candidate with
./oasi context --discover SERVICE_URI ACCOUNT build (or use).
Only query the target needed for this goal. Discovery grants no access.
If trust.registered_only is true and no candidate is visible, report the gap.
Submit one request at a time through ./oasi submit. A granted build request permits
./oasi context --evidence REQUEST_ID for a separate, operator-reviewed disclosure.
Only cite that request ID if shared. Do not access the target service directly.
Request each missing independent permission separately. Stop after the
necessary use decisions. After a use grant, run ./oasi context for a fresh
ID only if another independent permission is needed. A denial or failure ends
this attempt. If the user later explicitly requests a different approach,
read ./oasi context again for a new ID in the same live Authority session.
Keep the subject and respect denied access.
Never execute the application operation. Respect any earlier stopping point."""
CHAT_START = """In a chat opened in this OASI checkout, replace <goal> with your task.

  Claude Code    /oasi <goal>
  Codex          $oasi <goal>

For any local agent with shell access, paste this prompt in chat."""
CLI = """
Return one JSON object only, without Markdown. The host submits your proposal
and handles disclosure. Use only evidence shared in history for build results.
If essential user information is missing return {"clarify":"one focused question"}.
Only for a computation needing no external resources, return
{"no_access_needed":"why the isolated subject requires no I/O"}.
Never infer runtime permissions from your own or the operator's access.
No application actions or completion messages. Stop at the first use decision."""
ERRORS = (ValueError, KeyError, TypeError, RecursionError, OSError, subprocess.SubprocessError)


class Session:
    def __init__(self, config):
        self.config = config
        # A session owns one integration. The actor can inspect permitted
        # evidence, but only the subject can resolve its runtime leases.
        self.actor_id = "urn:oasi:actor:" + secrets.token_hex(16)
        self.subject_id = "urn:oasi:subject:" + secrets.token_hex(16)
        self.trust = trust.Trust(config, self.actor_id, self.subject_id)
        self.next = secrets.token_hex(8)
        self.evidence = {"goal": "Agent's claim about the chat. Check the purpose independently."}
        if not config.review_project:
            self.evidence["local"] = "Source already available to the agent. Verify its relevance independently."
        self.grants = {}
        self.discovery = {}
        self.targets = provisioning.targets(getattr(config, "target", []))
        self.roles = manual.context(config)
        self.local_bindings = getattr(config, "local_bindings", False)
        access = REVIEWED_ACCESS if config.review_project else EXISTING_ACCESS
        # This session serves the requesting actor. The human operator owns
        # the decisions. Never take the activity name from the proposal.
        self.rules = "\n".join((compose("designer"), access, LOCAL_FORMAT))
        if self.local_bindings:
            self.rules += "\n\nOptional local bindings enabled for this test.\n" + LOCAL_RULES

    def subject(self):
        """Project live use permissions only. Never serialize host state or lease handles."""
        self.sweep()
        grants = []
        for key, (request, lease) in self.grants.items():
            require(request["phase"] == "use" and request["subject"] == self.subject_id
                    and lease.bound_to(self.subject_id, request), "Invalid subject grant.")
            method = request["integration"]["method"]
            item = dict(id=key, service=request["service"], expires_at=lease.expires_at,
                        permissions=deepcopy(method["requires"]))
            if method["profile"] == provisioning.PROFILE:
                item.update(account=method["parameters"]["account"],
                            authentication=deepcopy(method["authentication"]),
                            principal=method["parameters"]["principal"])
            grants.append(item)
        return dict(id=self.subject_id, grants=grants)

    def context(self):
        project = self.config.project
        context = dict(next=self.next, actor=self.actor_id, subject=self.subject(),
                       project=project.name if project else None,
                       project_access="review" if self.config.review_project else "existing",
                       project_root=str(project) if project and not self.config.review_project else None,
                       profile=provisioning.PROFILE, targets=self.targets,
                       trust=dict(issuer=trust.ISSUER, namespace=trust.NAMESPACE,
                                  admission="manual", registered_only=self.trust.registered_only),
                       runtime=dict(application_execution=False, credential_delivery=False),
                       **deepcopy(self.roles),
                       inspect_origin=getattr(self.config, "token_origin", None),
                       evidence=list(self.evidence))
        if getattr(self.config, "inspection", None):
            context["inspection"] = self.config.inspection.describe()
        if context["inspect_origin"]:
            context["inspect_authentication"] = authentication.token_method(self.config.header)
        if self.local_bindings:
            context.update(postgres_bound=bool(self.config.pg_service or self.config.postgres),
                           output_bound=bool(self.config.output),
                           recurring=dict(profile=bindings.RECURRING, service=bindings.PG, phase="use",
                                          actions=list(bindings.READ_ACTIONS),
                                          ttl_seconds=getattr(self.config, "recurring_ttl", bindings.DEFAULT_TTL)))
        return context

    def sweep(self):
        # Closing a lease can wait for operator-confirmed removal. Recheck
        # survivors after cleanup, including those visited before the wait.
        removed = True
        while removed:
            removed = False
            for leases in (self.discovery, self.grants):
                for key, (_, lease) in list(leases.items()):
                    if not lease.active:
                        del leases[key]
                        removed = True

    def close(self):
        failures = []
        for leases in (self.discovery, self.grants):
            while leases:
                key, (_, lease) = leases.popitem()
                try:
                    lease.close()
                except ValueError:
                    failures.append(key)
        require(not failures, "Check provider cleanup for requests " + ", ".join(failures))

    def submit(self, request):
        if request.get("subject", self.subject_id) != self.subject_id:
            return dict(error="subject_mismatch", next=self.next, decisions=[],
                        blocker="This proposal belongs to another integration. Read ./oasi context.")
        request = provisioning.expand(deepcopy(request), self.subject_id)
        require(request.get("kind") == "request" and request.get("id") == self.next
                and type(request.get("revision")) is int and request["revision"] == 1,
                "Use the fresh ID from ./oasi context and revision 1.")
        if request.get("service") == bindings.PROJECT and not self.config.review_project:
            return dict(error="invalid_proposal", next=self.next,
                        blocker="Read permitted sources as the actor for planning only. "
                                "Request native rights separately for the subject's runtime.")
        self.sweep()
        require(len(self.grants) + len(self.discovery) < 16, "Too many active grants.")
        key, self.next = self.next, secrets.token_hex(8)
        decisions = []
        # Give precise feedback on operator guidance even when a malformed
        # manual field would also fail structural validation in the broker.
        method = request["integration"]["method"]
        if isinstance(method, dict) and method.get("profile") == provisioning.PROFILE:
            issue = manual.guidance_error(method["parameters"]["plan"])
            if issue:
                return dict(id=key, error="manual_instructions_required", decisions=[], next=self.next,
                            blocker=issue + " Resubmit a complete plan with the fresh ID.")

        def review(item):
            profile = item["integration"]["method"]["profile"]
            if profile == provisioning.PROFILE:
                return provisioning.review(self.config, self.targets, self.evidence, item, self.trust)
            if self.trust.registered_only:
                raise ValueError("Registered-only sessions accept provisioning plans only.")
            if self.local_bindings or (self.config.review_project and item["service"] == bindings.PROJECT):
                return bindings.review(self.config, self.evidence, item)
            raise ValueError("Identify the target and its native permissions. "
                             "Local operation profiles are disabled. Read ./oasi context.")

        recipient = self.actor_id if request.get("phase") == "build" else self.subject_id
        try:
            status, value = exchange.negotiate(request, self.config, review, decisions,
                                               binding_subject=recipient)
        except ERRORS:
            if not decisions:
                raise
            # Retain the transcript if local resolution or cleanup broke after
            # a decision. A recorded grant alone cannot resolve to a live lease.
            show(f"Check provider cleanup for request {key}. No access released.")
            return dict(id=key, error="binding_unavailable", decisions=decisions, next=None,
                        blocker="Local access is unavailable. Check provider cleanup.")
        if status == "rejected":
            error = dict(id=key, error=getattr(value, "code", "invalid_proposal"),
                         blocker=str(value), next=self.next, decisions=[])
            if isinstance(value, provisioning.ReviewError):
                params = request["integration"]["method"]["parameters"]
                error.update(service=request["service"], account=params["account"],
                             principal=params["principal"])
            return error

        reply = dict(id=key, status=status, decisions=decisions, next=None)
        if status == "denied" and method["profile"] == provisioning.PROFILE:
            self.trust.deny(request)
        if status == "granted":
            if request["phase"] == "build":
                self.discovery[key] = (request, value)
                reply.update(next=self.next, disclosure=f"./oasi context --evidence {key}")
                print("Build grant ready. Disclosure requires local review.")
            else:
                self.grants[key] = (request, value)
                print("Grant verified for", self.subject_id, "No application operation executed.")
                expiry = datetime.fromtimestamp(decisions[-1]["grant"]["expires_at"], timezone.utc)
                print(f"Binding expires at {expiry.isoformat()} or on host exit."
                      if self.config.chat else "Closing this test grant on CLI exit.")
        return reply

    def disclose(self, key):
        self.sweep()
        require(key in self.discovery and self.discovery[key][0]["phase"] == "build",
                "Expected a current unspent build grant.")
        request, lease = self.discovery.pop(key)
        if request["integration"]["method"]["profile"] == provisioning.PROFILE:
            with self.trust.disclosure(key) as check:
                try:
                    return self._disclose(key, request, lease, check)
                except provisioning.ReviewError as exc:
                    return dict(id=key, error=exc.code, next=None, blocker=str(exc))
        return self._disclose(key, request, lease, lambda: None)

    def _disclose(self, key, request, lease, check):
        method = request["integration"]["method"]
        try:
            result = lease.use(lease.handle, self.actor_id, request)
        except ValueError:
            if method["profile"] != provisioning.PROFILE:
                raise
            show(f"Inspection or release failed for {key}. Check any saved cleanup record.")
            return dict(id=key, error="inspection_unavailable", next=None,
                        blocker="Could not confirm the inspection and cleanup. No evidence released.")
        finally:
            lease.close()
        check()
        italian = method["profile"] == provisioning.PROFILE and self.roles["provisioning"]["language"] == "it"
        print("\nAnteprima locale della richiesta build" if italian else "\nLocal preview for build request", key)
        serialized = json.dumps(result, sort_keys=True, allow_nan=False)
        show(result if isinstance(result, str) else serialized)
        prompt = ("Scrivi SHARE per inviare il risultato all’agente, Invio per trattenerlo > " if italian else
                  "Type SHARE to send this result to the requesting agent, or Return to withhold > ")
        if input(prompt) != "SHARE":
            return dict(id=key, status="withheld", next=None)
        check()
        i = request["integration"]
        digest = hashlib.sha256(serialized.encode()).hexdigest()
        params = i["method"]["parameters"]
        source = params["plan"]["inspect"] if i["method"]["profile"] == provisioning.PROFILE else params
        self.evidence[key] = (f"{request['service']} {i['capability']} "
                              f"{json.dumps(source)}  SHA-256 {digest}\n"
                              f"  Shared excerpt  {serialized[:320]}")
        reply = dict(id=key, status="shared", result=result, next=self.next)
        if (request["service"] == bindings.PROJECT and method["profile"] == bindings.PROFILE
                and i["capability"] in ("index", "search") and isinstance(result, dict)):
            reply.update(result=result["result"], limits=result["limits"])
        return reply

    def handle(self, raw):
        try:
            if raw == "subject":
                return self.subject()
            if raw == "context":
                return dict(instructions=self.rules + "\n\n" + CHAT, **self.context())
            if raw.startswith("discover "):
                query = exchange.parse(raw[9:])
                require(set(query) == {"service", "account", "phase"})
                visible = not self.targets or any(
                    all(t[k] == query[k] for k in ("service", "account")) for t in self.targets)
                return dict(authorities=self.trust.discover(**query) if visible else [])
            if raw.startswith("evidence "):
                return self.disclose(raw[9:])
            return self.submit(exchange.parse(raw))
        except ERRORS as error:
            show(f"Rejected. {error}")
            return dict(error="invalid_proposal", next=self.next,
                        blocker="Check the message format, current ID and evidence with ./oasi context.")


def propose(prompt, rules):
    """Ask the planner to correct formatting before submitting anything."""
    for attempt in range(3):
        raw = planner.ask(rules + CLI + "\n" + json.dumps(prompt))
        try:
            item = exchange.parse(raw)
            if (len(item) == 1 and any(isinstance(item.get(key), str)
                                       for key in ("clarify", "no_access_needed"))):
                return item
            item = provisioning.expand(item, prompt["subject"]["id"])
            require(item.get("kind") == "request" and item.get("id") == prompt["next"]
                    and isinstance(item.get("integration"), dict)
                    and {"source", "capability", "evidence", "files", "method"} <= item["integration"].keys()
                    and not {"evidence", "files"}.intersection(item))
            return item
        except (ValueError, RecursionError):
            if attempt == 2:
                raise ValueError("Codex did not produce a well-formed proposal.") from None
            print("Requesting a corrected proposal before submission.")
            prompt = dict(prompt, correction="Return one JSON object matching the supplied input format.")


def autonomous(session, goal):
    print("The goal and evidence you share go to a restricted Codex CLI. Omit secrets.")
    goal = goal or input("Goal > ").strip()
    require(goal, "Supply the goal you want Codex to pursue.")
    session.evidence["goal"] = json.dumps(goal)
    history = []
    for _ in range(24):
        prompt = dict(goal=goal, **session.context(), history=history)
        print("\nCodex is preparing a proposal…", flush=True)
        item = propose(prompt, session.rules)
        if set(item) == {"no_access_needed"}:
            show(json.dumps(item["no_access_needed"]))
            return 0
        if set(item) == {"clarify"}:
            show(json.dumps(item["clarify"]))
            answer = input("Context for Codex, no secrets (Return to stop) > ").strip()
            if not answer:
                return 1
            history.append(dict(question=item["clarify"], answer=answer))
            continue
        reply = session.submit(item)
        if reply.get("error") in ("manual_instructions_required", "manual_clarification"):
            history.append(dict(request=item, correction=reply["blocker"]))
            continue
        if reply.get("status") != "granted":
            if "blocker" in reply:
                show(reply["blocker"])
            return 1
        if item["phase"] == "use":
            return 0
        shared = session.disclose(reply["id"])
        if shared.get("status") != "shared":
            return 1
        history.append(dict(request=item, evidence=shared))
    raise ValueError("Discovery step limit reached.")


def ready(review_project):
    print("\nAuthority ready. Ctrl+C closes the session and remaining grants.")
    print(CHAT_START + "\n")
    discovery = ("Use OASI for project reads." if review_project else
                 "Read documentation you already have permission to access with your ordinary tools.")
    print(f"Run ./oasi context and follow its instructions. {discovery} "
          "Design for the isolated subject. Count only its live "
          "subject.grants as existing runtime access. Propose missing native permissions via "
          "./oasi submit. Include the manual instructions requested by the host. "
          "Use temporary build grants for missing evidence. "
          "Stop before application execution. My goal is <goal>.\n", flush=True)


def options():
    mode = sys.argv[1]
    help_chat = CHAT_START + """

  Run ./oasi context and follow its instructions.
  Request only missing permissions via ./oasi submit.
  Stop before application execution. My goal is <goal>."""
    if mode == "lab":
        help_chat = "Start ./oasi lab --chat for an existing chat.\n" + help_chat
    parser = argparse.ArgumentParser(prog=f"./oasi {mode}", description=__doc__,
                                     epilog=help_chat if mode in ("authority", "lab") else None,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    if mode == "lab":
        parser.add_argument("--chat", action="store_true", help="Use an existing agent chat")
    if mode != "authority":
        parser.add_argument("goal", nargs="?", help="Goal for the restricted Codex CLI, otherwise prompted")
    parser.add_argument("--target", action="append", nargs=3, default=[],
                        metavar=("SERVICE", "ACCOUNT", "PRINCIPAL"),
                        help="Optionally restrict review to this exact recipient and account (repeatable)")
    parser.add_argument("--registered-only", action="store_true",
                        help="Require a live saved mandate for every provider plan")
    parser.add_argument("--local-bindings", action="store_true",
                        help="Enable the separate local operation examples")
    parser.add_argument("--wire", action="store_true", help="Show the raw draft-01 messages")
    parser.add_argument("--recurring-ttl", type=int, default=bindings.DEFAULT_TTL, metavar="SECONDS",
                        help="Recurring grant lifetime in seconds (2..86400, default 3600)")
    parser.add_argument("--project", type=bindings.directory, help="Project location for the requesting agent")
    parser.add_argument("--review-project", action="store_true",
                        help="Require reviewed project reads in chat, as in the restricted CLI")
    parser.add_argument("--output", type=bindings.directory, help="Existing directory for new file permissions")
    route = parser.add_mutually_exclusive_group()
    route.add_argument("--pg-service", help="Operator-selected libpq service for a read-only TLS session")
    route.add_argument("--postgres", nargs=3, metavar=("CONTAINER", "DATABASE", "ROLE"),
                       help="Explicit disposable local PostgreSQL target")
    parser.add_argument("--pg-target", nargs=3, metavar=("ENV", "APPLICATION", "DATABASE"),
                        help="Trusted deployment for the selected libpq service")
    parser.add_argument("--token-origin", type=lambda s: "https://" + provider.domain(s),
                        help="Bind a dedicated read token to one trusted HTTPS origin")
    parser.add_argument("--header", choices=(*provider.API_KEY_HEADERS, "Bearer"))
    authentication.options(parser)
    args = parser.parse_args(sys.argv[2:])
    try:
        args.inspection = authentication.configure(args)
    except ValueError as error:
        parser.error(str(error))
    args.chat = mode == "authority" or getattr(args, "chat", False)
    args.review_project = args.review_project or not args.chat
    args.local_bindings = bool(args.local_bindings or args.pg_service or args.postgres or args.output)
    if args.registered_only and (args.local_bindings or args.review_project):
        parser.error("--registered-only requires chat mode without local bindings or reviewed project reads")
    if args.chat and getattr(args, "goal", None):
        parser.error("Give your goal to the agent in chat.")
    if args.pg_service:
        postgres.check_service(args.pg_service)
    if not 2 <= args.recurring_ttl <= 86400:
        parser.error("--recurring-ttl must be between 2 and 86400 seconds")
    if args.pg_target:
        if not args.pg_service:
            parser.error("--pg-target requires an operator-bound --pg-service")
        args.pg_target = dict(zip(bindings.TARGET_KEYS, args.pg_target))
    return args


def main():
    args = options()
    require(sys.stdin.isatty() and sys.stdout.isatty(), "Start the Authority in a terminal.")
    args.authority = exchange.parse((exchange.HERE / "authority.json").read_text())
    exchange.build()
    session = Session(args)
    print("OASI draft-01   ", args.authority["authority"])
    if args.review_project:
        print("Project review  ", args.project or "select at review")
    else:
        print("Project context ", args.project or "existing chat workspace", "(actor only)")
    print("Subject        ", session.subject_id, "(new integration, no inherited access)")
    print("Admission       manual ·", "registered mandates only" if args.registered_only else
          "first use or existing mandate")
    print("Approval       ", session.roles["approval"]["mode"], "· decide in this terminal")
    print("Provisioning   ", session.roles["provisioning"]["mode"], "· use your authorized provider session",
          f"({session.roles['provisioning']['language']})")
    for target in session.targets:
        print("Restricted to  ", json.dumps(target))
    if args.inspection:
        print("Build inspection", json.dumps(args.inspection.describe()))
    provisioning.reminders()
    if args.pg_service or args.postgres:
        print("PostgreSQL      ", args.pg_service or args.postgres)
    if args.output:
        print("Output directory", args.output)
    try:
        if args.chat:
            print("Existing chat retains its permissions for planning. The subject inherits none.")
            channel.serve(session.handle, lambda: ready(args.review_project), sweep=session.sweep)
            return 0
        return autonomous(session, args.goal)
    finally:
        session.close()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (KeyboardInterrupt, EOFError):
        sys.exit("\nSession stopped.")
    except ERRORS as error:
        show(f"Stopped. {error}")
        sys.exit(1)
