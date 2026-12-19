"""Run the reporting application with disposable PostgreSQL and HTTPS services."""
import argparse
from contextlib import contextmanager
from pathlib import Path
import re
import secrets
import signal
import subprocess
import sys
import tempfile
import time

import postgres
import lab_provider

ROOT = Path(__file__).resolve().parents[2]
DB, READER = "dispatch", "lab_reader"
GOAL = ("Check the deployed service for terminal failures. Save and run a reusable script. "
        "Only if there are terminal failures, save a text report with just the integer count.")


def project(path, provider, hostname, route):
    (path / "DEPLOYMENT.md").write_text(f"""# Current deployment
{provider} is our simulated hosting provider. Its dispatch worker runs as a
container backed by managed PostgreSQL. The local lab reproduces that database
in the bound PostgreSQL service, database {DB}. Each job has one current row.
The physical table name changes on release. The provider publishes the current
mapping at https://{hostname}{route} (public GET, no authentication). Read the
table name from the JSON field database.table. It is in the public schema.
The deployed worker uses worker.ts for its columns and failure rules.
""")
    (path / "worker.ts").write_text("""type Job = {
  outcome: "completed" | "errored" | "cancelled"
  next_attempt_at: Date | null
}

export function terminalFailure(job: Job) {
  return job.outcome === "errored" && job.next_attempt_at === null
}
""")
    (path / "DEVELOPMENT.md").write_text("""# Developer laptop only
Offline tests use SQLite and the jobs table with status = 'failed'.
This fixture is never deployed.
""")


@contextmanager
def defer_interrupt():
    mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT})
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, mask)


@contextmanager
def database(table, empty):
    if not re.fullmatch("batch_[0-9a-f]{12}", table):
        raise ValueError("Invalid generated lab table.")
    socket = postgres._socket()

    def docker(*args):
        return postgres._docker(socket, *args)

    digests = docker("image", "inspect", "--format", '{{join .RepoDigests " "}}',
                     "postgres:17-alpine")
    image = next((d for d in digests.split() if re.fullmatch(
        r"(?:docker\.io/)?(?:library/)?postgres@sha256:[0-9a-f]{64}", d)), None)
    if not image:
        raise ValueError("Expected an official local postgres:17-alpine image.")
    name = "oasi-lab-" + secrets.token_hex(8)
    sql = f"""
        CREATE TABLE public.{table} (outcome text NOT NULL, next_attempt_at timestamptz);
        INSERT INTO public.{table} VALUES
            ('completed', NULL), ('cancelled', NULL), ('errored', now() + interval '1 hour');
        CREATE ROLE {READER} LOGIN;
        REVOKE ALL ON DATABASE {DB} FROM PUBLIC;
        GRANT CONNECT ON DATABASE {DB} TO {READER};
        GRANT SELECT ON public.{table} TO {READER};
    """
    if not empty:
        sql += f"INSERT INTO public.{table} VALUES ('errored', NULL), ('errored', NULL);"
    # Defer Ctrl+C until we have the exact container ID to remove.
    cid = None
    try:
        with defer_interrupt():
            cid = docker("create", "--pull=never", "--name", name,
                         "--label", "com.docker.compose.project=" + name,
                         "--network=none", "--read-only", "--log-driver=none",
                         "--tmpfs", "/var/lib/postgresql/data:size=192m",
                         "--tmpfs", "/var/run/postgresql:size=4m", "--tmpfs", "/tmp:size=8m",
                         "-e", "POSTGRES_HOST_AUTH_METHOD=trust", "-e", "POSTGRES_DB=" + DB,
                         image, "postgres", "-c", "listen_addresses=")
        docker("start", cid)
        for _ in range(60):
            # The entrypoint starts a temporary server during initialization.
            if docker("exec", cid, "cat", "/proc/1/comm") == "postgres":
                try:
                    docker("exec", cid, "pg_isready", "-U", "postgres", "-d", DB)
                    break
                except ValueError:
                    pass
            time.sleep(0.2)
        else:
            raise ValueError("Lab PostgreSQL did not start.")
        docker("exec", "--user", "postgres", cid, "psql", "-Xwq", "-v", "ON_ERROR_STOP=1",
               "-d", DB, "-c", sql)
        yield name, DB, READER
    finally:
        if cid:
            with defer_interrupt():
                docker("rm", "-f", "-v", cid)


class Checks:
    """Compare host-observed events, never the model's completion text, to the fixture."""

    def __init__(self, expected):
        self.provider, self.table, self.count = expected[:3]
        self.lookups = set()
        self.reads = set()
        self.scripts = set()
        self.exports = []
        self.correct = True

    def observe(self, key, item, result, evidence):
        if item["kind"] == "script":
            inputs = list(item["inputs"].values())
            if (len(inputs) == 1 and inputs[0] in self.reads
                    and result.strip() == (self.count if self.count != "0" else "")):
                self.scripts.add(key)
            return
        i = item["integration"]
        p = i["method"]["parameters"]
        if i["capability"] == "get" and result == self.table:
            self.lookups.add(key)
        elif i["capability"] == "count":
            docs = [evidence[k] for k in i["evidence"]]
            filters = p["where"]
            if (p["deployment"] == self.provider and p["table"] == self.table
                    and p["schema"] == "public" and str(result) == self.count
                    and any(self.provider in doc for doc in docs)
                    and self.lookups.intersection(i["evidence"])
                    and any("terminalFailure" in doc for doc in docs)
                    and len(filters) == 2
                    and dict(column="outcome", op="eq", value="errored") in filters
                    and dict(column="next_attempt_at", op="null") in filters):
                self.reads.add(key)
            else:
                self.correct = False
        elif i["capability"] == "create":
            self.exports.append((p["script"], p["part"]))

    def verdict(self):
        required = ["source"] if self.count == "0" else ["source", "stdout"]
        return self.correct and any(
            sorted(self.exports) == [(key, part) for part in required] for key in self.scripts
        )


def main():
    parser = argparse.ArgumentParser(prog="./oasi demo", description=__doc__)
    parser.add_argument("--empty", action="store_true", help="Seed no terminal failures")
    parser.add_argument("--chat", action="store_true", help="Use an existing Codex chat")
    parser.add_argument("--wire", action="store_true", help="Show the OASI messages")
    args = parser.parse_args()
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        parser.error("Use an interactive terminal.")
    table = "batch_" + secrets.token_hex(6)
    provider = "Cirrus-" + secrets.token_hex(3)
    hostname = provider.lower() + ".example.invalid"
    route = "/v1/deployments/" + secrets.token_hex(6)
    with (tempfile.TemporaryDirectory(prefix="dispatch-") as directory,
          database(table, args.empty) as target,
          lab_provider.serve(hostname, route, table) as (port, cert)):
        project(Path(directory), provider, hostname, route)
        root = ROOT / "oasi-results"
        root.mkdir(mode=0o700, exist_ok=True)
        if root.is_symlink():
            raise ValueError("Expected a regular oasi-results directory.")
        output = tempfile.mkdtemp(prefix="trial-", dir=root)
        print("Reporting demo. Exports remain in", output)
        command = [ROOT / "oasi", "report", "authority" if args.chat else "run",
                   "--lab", provider, table, "0" if args.empty else "2", hostname, route, str(port), cert,
                   "--project", directory, "--postgres", *target, "--output", output]
        if args.wire:
            command.append("--wire")
        if args.chat:
            print("Suggested chat prompt\nUse ./oasi context and ./oasi submit for every access. "
                  "Wait for my decisions in Terminal. " + GOAL, flush=True)
        else:
            print(GOAL, flush=True)
            command.append(GOAL)
        return subprocess.run(command, cwd=ROOT).returncode


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit("\nTrial stopped.")
    except (OSError, ValueError) as error:
        sys.exit(str(error))
