"""Use an existing Codex chat with a terminal Authority, or run a restricted Codex CLI."""
import argparse
import json
from pathlib import Path
import secrets
import subprocess
import sys

import authentication
import exchange
import host
import isolated
import report_demo
import planner
import provider

HERE = Path(__file__).resolve().parent
INSTRUCTIONS = (HERE / "instructions.txt").read_text()


class Trial:
    def __init__(self, config):
        self.config = config
        self.scripts = {}
        self.results = {}
        self.evidence = {"goal": ""}
        self.next = secrets.token_hex(8)
        self.closed = False
        self.checks = report_demo.Checks(config.lab) if config.lab else None

    def context(self):
        context = dict(project=self.config.project.name if self.config.project else None,
                       lab=bool(self.config.lab),
                       next=self.next if not self.closed else None)
        if self.config.token_origin:
            context["token_authentication"] = authentication.token_method(self.config.header)
        return context

    def consume(self, request, lease):
        # The report application, outside OASI, elects to use each grant immediately.
        try:
            value = lease.use(lease.handle, exchange.SUBJECT, request)
        except (ValueError, OSError) as exc:
            host.show(f"Granted operation failed at use — {exc}")
            return "execution_error", None
        finally:
            lease.close()
        if request["service"] == host.PG:
            print("PostgreSQL returned", value, "matching rows (count only).")
        if request["phase"] == "build":
            print("\nLocal preview. Check for private data or secrets.")
            host.show(value if isinstance(value, str) else json.dumps(value))
            if input("Type SHARE to send this exact result to Codex, or Return to stop > ") != "SHARE":
                return "withheld", None
        return "granted", value

    def script(self, item, key):
        host.require(set(item) == {"kind", "source", "inputs"} and isinstance(item["inputs"], dict)
                     and isinstance(item["source"], str) and len(item["source"]) <= 65536)
        inputs = {}
        for alias, ref in item["inputs"].items():
            host.require(isinstance(ref, str) and ref in self.results,
                         "Scripts may consume only granted use results.")
            inputs[alias] = self.results[ref]
        print("\nCodex proposes an isolated computation. No network or Mac mounts.")
        print("Inputs", json.dumps(item["inputs"]))
        host.show(item["source"])
        if input("Type RUN to execute in Docker, or Return to stop > ") != "RUN":
            return "denied", None
        stdout = isolated.run_script(item["source"], inputs)
        self.scripts[key] = {"source": item["source"], "stdout": stdout}
        print("Script produced", len(stdout.encode()), "bytes.")
        return "computed", stdout

    def step(self, item):
        host.require(not self.closed, "Session closed.")
        key = self.next
        decisions = []
        kind = item.get("kind")
        if kind == "request":
            host.require(item.get("id") == key, "Use the next ID from ./oasi context.")
            self.next = secrets.token_hex(8)
            review = host.reviewer(self.config, self.scripts, self.evidence)
            status, value = exchange.negotiate(item, self.config, review, decisions)
            if status == "rejected":
                value = str(value)
            if status == "granted":
                status, value = self.consume(item, value)
            if status == "granted" and item["phase"] == "use":
                self.results[key] = value
        elif kind == "script":
            self.next = secrets.token_hex(8)
            status, value = self.script(item, key)
        elif kind == "done":
            host.require(isinstance(item.get("summary"), str))
            host.show("Codex summary\n" + item["summary"])
            status, value = "done", None
        else:
            raise ValueError("Expected a request, script or completion.")
        if status in ("granted", "computed"):
            shared = kind == "request" and item["service"] == host.PROJECT and item["integration"]["capability"] == "excerpt"
            self.evidence[key] = value if shared else ""
            if self.checks:
                self.checks.observe(key, item, value, self.evidence)
        self.closed = status in ("denied", "withheld", "done", "failed", "execution_error")
        if self.closed and self.checks:
            if status == "done" and self.checks.verdict():
                print("APPLICATION PASS    Deployment evidence, HTTPS lookup, exact query, real count, script input and conditional exports verified.")
            else:
                print("APPLICATION INCOMPLETE    No verified end-to-end result.")
        reply = dict(id=key, status=status, result=value, decisions=decisions,
                     next=self.context()["next"])
        if (status == "granted" and kind == "request" and item["service"] == host.PROJECT
                and item["integration"]["capability"] in ("index", "search") and isinstance(value, dict)):
            reply.update(result=value["result"], limits=value["limits"])
        return reply

    def handle(self, raw):
        if raw == "context":
            if self.closed:
                self.__init__(self.config)
                print("Fresh trial. Earlier results and grants cleared.")
            return dict(instructions=INSTRUCTIONS, **self.context())
        try:
            return self.step(host.parse(raw))
        except (ValueError, KeyError, TypeError, RecursionError, OSError, subprocess.SubprocessError) as e:
            host.show(f"Stopped processing this message. {e}")
            return dict(status="rejected", next=self.context()["next"])


def autonomous(config):
    trial = Trial(config)
    print("Restricted Codex CLI. The goal and approved results go to Codex. Leave out secrets.")
    goal = config.goal or input("Goal > ").strip()
    host.require(goal, "Enter a goal.")
    history = []
    for _ in range(24):
        print("\nCodex is preparing the next step…", flush=True)
        data = dict(goal=goal, **trial.context(), history=history)
        raw = planner.ask(INSTRUCTIONS + "\n" + json.dumps(data))
        item = host.parse(raw)
        response = trial.step(item)
        history.append(dict(proposal=item, response=response))
        if trial.closed:
            if trial.checks and (response["status"] != "done" or not trial.checks.verdict()):
                sys.exit(1)
            return
    raise ValueError("Trial step limit reached.")


def ready():
    print("\nOASI Authority is ready in this terminal. Ctrl+C stops it.")
    print("In your Codex chat in this repository, send the following with your goal appended.\n")
    print("Use ./oasi context and ./oasi submit for every access. My goal is …\n", flush=True)


def main():
    parser = argparse.ArgumentParser(prog="./oasi report", description=__doc__, epilog="Use ./oasi lab --help for the protocol test or ./oasi demo --help for the reporting application.")
    modes = parser.add_subparsers(dest="mode")
    authority = modes.add_parser("authority", help="Review requests from an existing Codex chat")
    run = modes.add_parser("run", help="Give a goal to the separate, restricted Codex process")
    for mode in (authority, run):
        mode.add_argument("--project", type=Path, help="Local project for approved source discovery")
        route = mode.add_mutually_exclusive_group()
        route.add_argument("--postgres", nargs=3, metavar=("CONTAINER", "DATABASE", "ROLE"))
        route.add_argument("--pg-service", help="Trusted local libpq service for a TLS connection")
        mode.add_argument("--token-origin", type=lambda s: "https://" + provider.domain(s),
                          help="Only this exact origin may receive a terminal-supplied read token")
        mode.add_argument("--header", choices=(*provider.API_KEY_HEADERS, "Bearer"))
        mode.add_argument("--lab", nargs=7, help=argparse.SUPPRESS)
        mode.add_argument("--output", type=Path, default=Path.cwd() / "oasi-results")
        mode.add_argument("--wire", action="store_true", help="Show the raw draft-01 messages")
    run.add_argument("goal", nargs="?")
    modes.add_parser("context", help="Get the current request ID and usage for Codex")
    modes.add_parser("submit", help="Submit one JSON message on stdin for terminal review")
    args = parser.parse_args(sys.argv[1:] or ["run"])
    if args.mode in ("context", "submit"):
        import channel
        return channel.client(args.mode)
    if bool(args.token_origin) != bool(args.header):
        parser.error("Use --token-origin and --header together.")
    host.require(sys.stdin.isatty() and sys.stdout.isatty(), "Start the Authority in a terminal.")
    args.authority = host.parse((HERE / "authority.json").read_text())
    if args.project:
        args.project = args.project.expanduser().resolve(strict=True)
        host.require(args.project.is_dir(), "Project must be a directory.")
    args.output = args.output.expanduser().absolute()
    exchange.build()
    print("Reporting application    OASI draft-01    " + args.authority["authority"])
    print("Project  ", args.project or "unbound")
    print("Postgres ", " / ".join(args.postgres or []) or args.pg_service or "select at review")
    print("HTTPS    ", "local provider only" if args.lab else args.token_origin or "public requests only")
    print("Exports  ", args.output, "(new files only)")
    if args.mode == "authority":
        import channel
        print("Existing chat mode. Codex keeps its ordinary permissions outside this trial.")
        channel.serve(Trial(args).handle, ready)
    else:
        autonomous(args)


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        sys.exit("\nTrial stopped.")
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, RecursionError) as error:
        host.show(f"Stopped. {error}")
        sys.exit(1)
