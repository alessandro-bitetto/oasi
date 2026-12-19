"""Bounded reads on one trusted PostgreSQL session or pinned local container."""
from dataclasses import dataclass
import json
import re

import postgres

MAX_BYTES = 65536
METRICS = frozenset({"numbackends", "xact_commit", "xact_rollback", "blks_read", "blks_hit", "deadlocks"})
OPTIONS = ("-c default_transaction_read_only=on -c search_path=pg_catalog"
           " -c statement_timeout=3000 -c lock_timeout=500"
           " -c idle_in_transaction_session_timeout=60000")


@dataclass(frozen=True)
class _Plan:
    schema: str
    table: str
    columns: tuple = ()
    limit: int = 0
    order: tuple = ()
    filters: tuple | None = None

    @property
    def relation(self):
        return f'"{self.schema}"."{self.table}"'

    def scope(self):
        if self.schema == "pg_catalog":
            return "metrics", {"columns": list(self.columns)}
        params = dict(schema=self.schema, table=self.table)
        if self.filters is not None:
            return "count", dict(params, where=[dict(item) for item in self.filters])
        if not self.columns:
            return "describe", params
        params.update(columns=list(self.columns), limit=self.limit)
        if self.order:
            params["order_by"] = dict(column=self.order[0], direction=self.order[1])
        return "select", params

    def query(self):
        if self.filters is not None:
            return postgres._statement(self.scope()[1])
        if not self.columns:
            return ("SELECT column_name AS name, data_type AS type FROM information_schema.columns "
                    f"WHERE table_schema='{self.schema}' AND table_name='{self.table}' "
                    "ORDER BY ordinal_position")
        columns = ", ".join(f'r."{name}"' for name in self.columns)
        if self.schema == "pg_catalog":
            return (f"SELECT {columns} FROM {self.relation} AS r "
                    "WHERE r.datname = pg_catalog.current_database() LIMIT 1")
        order = f' ORDER BY r."{self.order[0]}" {self.order[1].upper()}' if self.order else ""
        return f"SELECT {columns} FROM {self.relation} AS r{order} LIMIT {self.limit}"

    def statement(self):
        # Bound the wire result before it reaches either client. The Docker
        # helper accepts ASCII, so transport the UTF-8 bytes as hexadecimal.
        return (f"SELECT CASE WHEN octet_length(doc) <= {MAX_BYTES} THEN encode(doc, 'hex') END "
                "FROM (SELECT convert_to(coalesce(json_agg(result.*), '[]')::text, 'UTF8') AS doc "
                f"FROM ({self.query()}) AS result) AS payload")


def _columns(columns):
    if not isinstance(columns, list) or not columns:
        raise ValueError("Select one or more named columns.")
    for column in columns:
        postgres._identifier(column)
    if len(set(columns)) != len(columns):
        raise ValueError("Columns must be distinct.")
    return tuple(columns)


def _plan(action, params):
    if action == "metrics":
        if not isinstance(params, dict) or set(params) != {"columns"}:
            raise ValueError("Expected only the requested counter names.")
        columns = _columns(params["columns"])
        if not METRICS.issuperset(columns):
            raise ValueError("Unknown database counter.")
        return _Plan("pg_catalog", "pg_stat_database", columns, 1)
    base = {"schema", "table"}
    if not isinstance(params, dict) or not base <= set(params):
        raise ValueError("Expected a schema and table.")
    schema, table = params["schema"], params["table"]
    postgres._identifier(schema)
    postgres._identifier(table)
    if schema.startswith("pg_") or schema == "information_schema":
        raise ValueError("Expected an application schema.")
    if action == "count":
        postgres.check_query(params)
        return _Plan(schema, table, filters=tuple(tuple(item.items()) for item in params["where"]))
    if action == "describe" and set(params) == base:
        return _Plan(schema, table)
    keys = base | {"columns", "limit"}
    if action != "select" or set(params) not in (keys, keys | {"order_by"}):
        raise ValueError("Unsupported read or parameters.")
    columns, limit = _columns(params["columns"]), params["limit"]
    if type(limit) is not int or not 1 <= limit <= 100:
        raise ValueError("Select a limit of 1 to 100.")
    order = ()
    if "order_by" in params:
        spec = params["order_by"]
        if (not isinstance(spec, dict) or set(spec) != {"column", "direction"}
                or spec["direction"] not in ("asc", "desc")):
            raise ValueError("Expected one order column and asc or desc.")
        postgres._identifier(spec["column"])
        order = spec["column"], spec["direction"]
    return _Plan(schema, table, columns, limit, order)


def validate(action, params):
    _plan(action, params)


class _Local:
    def __init__(self, target):
        if not isinstance(target, (tuple, list)) or len(target) != 3:
            raise ValueError("Expected container, database and role.")
        name, db, role = target
        if not isinstance(name, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", name):
            raise ValueError("Expected an exact container name.")
        postgres._identifier(db)
        postgres._identifier(role)
        self.socket = postgres._socket()
        # Bind the ID, not a mutable name. Require a disposable local lab
        # container started by report_demo.database() from an official digest.
        fmt = ('{{.Id}} {{.Name}} {{.State.Running}} {{.Config.Image}} '
               '{{.HostConfig.NetworkMode}} {{index .Config.Labels "com.docker.compose.project"}}')
        info = postgres._docker(self.socket, "container", "inspect", "--format", fmt, name).split()
        if (len(info) != 6 or not re.fullmatch("[0-9a-f]{64}", info[0])
                or info[1:3] != ["/" + name, "true"] or info[4:] != ["none", name]
                or not re.fullmatch(r"(?:docker\.io/)?(?:library/)?postgres@sha256:[0-9a-f]{64}", info[3])):
            raise ValueError("Expected a running isolated PostgreSQL lab container.")
        self.command = (
            "exec", "--user", "postgres", info[0], "/usr/bin/env", "-i",
            "PATH=/usr/local/bin:/usr/bin:/bin", "PGPASSFILE=/dev/null", "PGCONNECT_TIMEOUT=2",
            "PGOPTIONS=" + OPTIONS, "psql", "-XwqAt", "-v", "ON_ERROR_STOP=1",
            "-h", "/var/run/postgresql", "-p", "5432", "-U", role, "-d", db, "-c",
        )

    def execute(self, sql):
        return postgres._docker(self.socket, *self.command, "BEGIN READ ONLY; " + sql + "; ROLLBACK")

    def verify(self):
        # execute() starts a new read-only transaction on every invocation.
        pass

    def finish(self):
        # Each psql invocation closes its own transaction.
        pass

    def close(self):
        pass


class _Remote:
    def __init__(self, service):
        postgres.check_service(service)
        try:
            import psycopg
        except ImportError:
            raise ValueError("This service needs the optional psycopg[binary] package.") from None
        try:
            self.connection = psycopg.connect(
                service=service, sslmode="verify-full", gssencmode="disable",
                connect_timeout=5, autocommit=True, options=OPTIONS,
            )
        except Exception:
            raise ValueError("Could not open the trusted PostgreSQL service.") from None

    def verify(self):
        self.connection.execute("BEGIN READ ONLY")
        status = self.connection.execute(
            "SELECT ssl, current_setting('transaction_read_only') FROM pg_catalog.pg_stat_ssl "
            "WHERE pid = pg_backend_pid()"
        ).fetchone()
        if status != (True, "on"):
            raise ValueError("Expected a TLS read-only session.")

    def execute(self, sql):
        return self.connection.execute(sql).fetchone()[0]

    def finish(self):
        self.connection.execute("ROLLBACK")

    def close(self):
        try:
            self.connection.close()
        except Exception:
            raise ValueError("Could not close the PostgreSQL connection.") from None


class _Read:
    def __init__(self, route, plan, recurring, database):
        self._route = route
        self._plan = plan
        self._recurring = recurring
        self._database = database
        self._ready = False

    def verify(self):
        self._route.verify()
        if self._database is not None:
            actual = self._route.execute("SELECT pg_catalog.current_database()")
            if actual != self._database:
                raise ValueError("Database identity mismatch.")
        if self._plan.scope()[0] == "describe":
            # Metadata access alone cannot prove this table exists and is readable.
            if not self._route.execute("EXPLAIN (COSTS OFF) SELECT 1 FROM " + self._plan.relation):
                raise ValueError()
        if not self._route.execute("EXPLAIN (COSTS OFF) " + self._plan.statement()):
            raise ValueError()
        self._ready = True

    def finish(self):
        self._ready = False
        self._route.finish()

    def inspect(self):
        if self._route is None:
            raise ValueError("Read consumed or closed.")
        action, params = self._plan.scope()
        if self._database is not None:
            params["database"] = self._database
        return action, params

    def close(self):
        route, self._route = self._route, None
        if route is not None:
            route.close()

    def __call__(self):
        if self._route is None:
            raise ValueError("Read consumed or closed.")
        try:
            if not self._ready:
                raise ValueError("The live read must be verified before use.")
            raw = self._route.execute(self._plan.statement())
            if self._recurring:
                self.finish()
            if not raw or len(raw) > MAX_BYTES * 2:
                raise ValueError()
            rows = json.loads(bytes.fromhex(raw))
            if self._plan.filters is not None:
                if (not isinstance(rows, list) or len(rows) != 1 or set(rows[0]) != {"count"}
                        or type(rows[0]["count"]) is not int or rows[0]["count"] < 0):
                    raise ValueError()
                return rows[0]["count"]
            keys = set(self._plan.columns or ("name", "type"))
            if (not isinstance(rows, list) or len(rows) > (self._plan.limit or 1600)
                    or any(not isinstance(row, dict) or set(row) != keys for row in rows)):
                raise ValueError()
            if self._plan.schema == "pg_catalog":
                if len(rows) != 1 or any(type(v) is not int or v < 0 for v in rows[0].values()):
                    raise ValueError()
                return rows[0]
            json.dumps(rows, allow_nan=False)
            return rows
        except Exception:
            self.close()
            raise ValueError("PostgreSQL read failed or exceeded its result limit.") from None
        finally:
            if not self._recurring:
                self.close()


def prepare(action, params, *, service=None, container=None, recurring=False, database=None):
    plan = _plan(action, params)
    if recurring and action not in ("metrics", "select", "count"):
        raise ValueError("Only application reads support recurring access.")
    if (service is None) == (container is None):
        raise ValueError("Choose exactly one trusted PostgreSQL route.")
    route = _Remote(service) if service is not None else _Local(container)
    op = _Read(route, plan, recurring, database)
    ready = False
    try:
        op.verify()
        if recurring:
            # Keep the authenticated route but never hold a transaction between samples.
            op.finish()
        ready = True
        return op
    except Exception:
        raise ValueError("Could not verify the PostgreSQL target and read plan.") from None
    finally:
        if not ready:
            route.close()
