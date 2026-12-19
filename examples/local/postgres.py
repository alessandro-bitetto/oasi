"""One fixed aggregate for trusted Compose or operator-bound PostgreSQL.

The operator picks the target and role. The planner can describe a count
using simple filters, never a connection string or an executable SQL statement.
"""

from collections.abc import Callable
import os
from pathlib import Path
import re
import subprocess


def _identifier(name):
    if not isinstance(name, str) or not re.fullmatch(r"[a-zA-Z_][a-zA-Z_0-9]{0,62}", name):
        raise ValueError("Expected a simple PostgreSQL identifier.")
    return f'"{name}"'


def _predicate(item):
    if not isinstance(item, dict):
        raise ValueError("Expected a filter object.")
    column = _identifier(item.get("column"))
    op = item.get("op")
    if set(item) == {"column", "op"} and op in ("null", "not_null"):
        return column + (" IS NULL" if op == "null" else " IS NOT NULL")
    if set(item) == {"column", "op", "value"}:
        value = item["value"]
        if op == "within_hours" and type(value) is int and 1 <= value <= 8760:
            return f"{column} >= CURRENT_TIMESTAMP - INTERVAL '{value} hours'"
        if op in ("eq", "distinct") and isinstance(value, str) and re.fullmatch(
                r"[a-zA-Z0-9_ .:@+-]{1,64}", value):
            comparison = "=" if op == "eq" else "IS DISTINCT FROM"
            return f"{column} {comparison} '{value}'"
    raise ValueError("Unsupported filter or value.")


def _statement(query):
    if not isinstance(query, dict) or set(query) != {"schema", "table", "where"}:
        raise ValueError("Expected schema, table and where.")
    table = _identifier(query["schema"]) + "." + _identifier(query["table"])
    filters = query["where"]
    if not isinstance(filters, list) or len(filters) > 8:
        raise ValueError("Expected an array of at most eight filters.")
    conditions = " AND ".join(map(_predicate, filters))
    return f"SELECT count(*) FROM {table}" + (" WHERE " + conditions if conditions else "")


def check_query(query: dict) -> None:
    _statement(query)


def check_service(name: str) -> None:
    if not isinstance(name, str) or not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,62}", name):
        raise ValueError("Expected a simple libpq service name.")


class _RemoteCount:
    """Keep the same read-only transaction until consumption or an aborted grant."""

    def __init__(self, connection, statement):
        self._connection = connection
        self._statement = statement

    def close(self):
        connection, self._connection = self._connection, None
        if connection is not None:
            try:
                # Disconnect rolls back the transaction, even after a failed query.
                connection.close()
            except Exception:
                raise ValueError("Could not close the PostgreSQL connection.") from None

    def __call__(self) -> int:
        if self._connection is None:
            raise ValueError("Count already consumed or closed.")
        try:
            rows = self._connection.execute(self._statement).fetchmany(2)
            if (len(rows) != 1 or len(rows[0]) != 1 or type(rows[0][0]) is not int
                    or rows[0][0] < 0):
                raise ValueError()
            return rows[0][0]
        except Exception:
            raise ValueError("Could not read one PostgreSQL count.") from None
        finally:
            self.close()


def prepare_remote(service: str, query: dict) -> _RemoteCount:
    """After approval, verify an operator-selected libpq profile and a fixed count."""
    check_service(service)
    statement = _statement(query)
    try:
        import psycopg
    except ImportError:
        raise ValueError("Remote PostgreSQL needs the optional psycopg[binary] package.") from None

    count = None
    ready = False
    try:
        connection = psycopg.connect(
            service=service, sslmode="verify-full", gssencmode="disable",
            connect_timeout=5, autocommit=True,
            options="-c default_transaction_read_only=on -c search_path=pg_catalog"
                    " -c statement_timeout=3000 -c lock_timeout=500"
                    " -c idle_in_transaction_session_timeout=60000",
        )
        count = _RemoteCount(connection, statement)
        connection.execute("BEGIN READ ONLY")
        # libpq ignores sslmode on Unix sockets. Require a TLS session as well.
        check = connection.execute(
            "SELECT ssl, current_setting('transaction_read_only') FROM pg_catalog.pg_stat_ssl "
            "WHERE pid = pg_backend_pid()"
        ).fetchone()
        if check != (True, "on"):
            raise ValueError()
        # EXPLAIN without ANALYZE plans and checks access without performing the count.
        connection.execute("EXPLAIN (COSTS OFF) " + statement)
        ready = True
        return count
    except Exception:
        raise ValueError("Could not verify the PostgreSQL service and read permission.") from None
    finally:
        if count is not None and not ready:
            count.close()


def _socket():
    for path in (Path("/var/run/docker.sock"), Path.home() / ".docker/run/docker.sock"):
        if path.is_socket():
            return "unix://" + str(path)
    raise ValueError("Local Docker socket unavailable.")


def _docker(socket, *args):
    try:
        # Keep DOCKER_HOST, DOCKER_CONTEXT and credentials out of the invocation.
        result = subprocess.run(
            ["docker", "--host", socket, *args], env={"PATH": os.getenv("PATH", os.defpath)},
            timeout=8, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, check=True,
        )
        return result.stdout.decode("ascii").strip()
    except (OSError, UnicodeError, subprocess.SubprocessError):
        raise ValueError("Local Docker or PostgreSQL operation failed.") from None


def prepare(container: str, database: str, role: str, query: dict) -> Callable[[], int]:
    """Bind the approved plan. The one-use callable runs the query after grant."""
    if not isinstance(container, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", container):
        raise ValueError("Expected an exact local container name.")
    _identifier(database)
    _identifier(role)
    statement = _statement(query)
    socket = _socket()
    # Restrict inspection to identity and Compose metadata. Never dump Config.Env.
    fields = ('{{.Id}} {{.Name}} {{.State.Running}} {{.Image}} {{.Config.Image}} '
              '{{if index .Config.Labels "com.docker.compose.project"}}compose{{end}}')
    info = _docker(socket, "container", "inspect", "--format", fields, container).split()
    if (len(info) != 6 or not re.fullmatch("[0-9a-f]{64}", info[0])
            or info[1:3] != ["/" + container, "true"] or info[5] != "compose"
            or not re.fullmatch("sha256:[0-9a-f]{64}", info[3])
            or not re.fullmatch(r"(?:docker\.io/)?(?:library/)?postgres(?::[\w.-]+)?"
                                r"(?:@sha256:[0-9a-f]{64})?", info[4])):
        raise ValueError("Expected a running local Compose postgres container.")
    digests = _docker(socket, "image", "inspect", "--format", "{{join .RepoDigests \" \"}}", info[3])
    if not any(re.fullmatch(r"(?:docker\.io/)?(?:library/)?postgres@sha256:[0-9a-f]{64}", d)
               for d in digests.split()):
        raise ValueError("Expected the official postgres image with a repository digest.")

    used = False

    def count():
        nonlocal used
        if used:
            raise ValueError("Count already consumed.")
        used = True
        value = _docker(
            socket, "exec", "--user", "postgres", info[0],
            "/usr/bin/env", "-i", "PATH=/usr/local/bin:/usr/bin:/bin",
            "PGPASSFILE=/dev/null", "PGCONNECT_TIMEOUT=2",
            "PGOPTIONS=-c default_transaction_read_only=on -c search_path=pg_catalog"
            " -c statement_timeout=3000 -c lock_timeout=500",
            "psql", "-XwqAt", "-v", "ON_ERROR_STOP=1",
            "-h", "/var/run/postgresql", "-p", "5432", "-U", role, "-d", database,
            "-c", statement,
        )
        if not re.fullmatch(r"[0-9]{1,19}", value):
            raise ValueError("Expected a single row count.")
        return int(value)

    return count
