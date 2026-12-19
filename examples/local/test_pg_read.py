"""Use OASI_TEST_DOCKER=1 to include the disposable database trial."""
from copy import deepcopy
import json
import os
import secrets
import unittest
from unittest.mock import Mock, patch

import pg_read
import postgres

TABLE = dict(schema="public", table="events")
QUERY = dict(TABLE, columns=["outcome"], limit=2, order_by={"column": "id", "direction": "desc"})


class Parameters(unittest.TestCase):
    def test_exact_inputs(self):
        pg_read.validate("describe", TABLE)
        pg_read.validate("count", dict(TABLE, where=[]))
        pg_read.validate("metrics", {"columns": ["numbackends"]})
        pg_read.validate("select", dict(TABLE, columns=["id"], limit=100))
        for action, params in [
            ("describe", QUERY), ("describe", dict(TABLE, table="a.b")),
            ("describe", dict(TABLE, schema="pg_catalog")), ("raw", TABLE),
            ("count", dict(TABLE, where=[{"sql": "arbitrary"}])),
            ("metrics", {"columns": ["numbackends"], "database": "other"}),
            ("metrics", {"columns": ["datname"]}),
            ("metrics", {"columns": ["deadlocks", "deadlocks"]}),
            ("metrics", {"columns": []}),
            ("select", dict(QUERY, schema="pg_catalog", table="pg_stat_database")),
            ("select", dict(QUERY, sql="untrusted")),
            *(("select", dict(QUERY, limit=n)) for n in (False, 1.0, 0, 101, "2")),
            *(("select", dict(QUERY, columns=c)) for c in ([], ["*"], ["id", "id"], ["x;"], [1])),
            *(("select", dict(QUERY, order_by=o)) for o in (
                None, {}, {"column": "id", "direction": "asc, extra"},
                {"column": "id;--", "direction": "asc"})),
        ]:
            with self.subTest(params=params), self.assertRaises(ValueError):
                pg_read.validate(action, params)

    @patch.object(postgres, "_socket", side_effect=AssertionError)
    def test_unbound_and_ambiguous_routes(self, _):
        for routes in ({}, {"service": "host=example"}, {"service": "svc", "container": []},
                       {"container": ("name", "db", "-p")}, {"container": "abc"}):
            with self.assertRaises(ValueError):
                pg_read.prepare("select", QUERY, **routes)


class Remote(unittest.TestCase):
    def setUp(self):
        self.driver = Mock()
        module = patch.dict("sys.modules", {"psycopg": self.driver})
        module.start()
        self.addCleanup(module.stop)
        self.connection = self.driver.connect.return_value
        self.row = self.connection.execute.return_value.fetchone
        self.row.return_value = (True, "on")

    def test_plan_and_consume_once(self):
        params = deepcopy(QUERY)
        read = pg_read.prepare("select", params, service="example")
        self.assertEqual(self.driver.connect.call_args.kwargs["sslmode"], "verify-full")
        commands = [call.args[0] for call in self.connection.execute.call_args_list]
        self.assertEqual(commands[0], "BEGIN READ ONLY")
        self.assertIn("pg_stat_ssl", commands[1])
        self.assertEqual(len(commands), 3)
        self.assertTrue(commands[2].startswith("EXPLAIN (COSTS OFF) "))
        self.assertIn('SELECT r."outcome" FROM "public"."events" AS r ORDER BY r."id" DESC LIMIT 2',
                      commands[2])
        params["columns"].append("hidden")
        read.inspect()[1]["order_by"]["column"] = "elsewhere"
        self.assertEqual(read.inspect(), ("select", QUERY))
        expected = [{"outcome": "réussi"}, {"outcome": None}]
        self.row.return_value = (json.dumps(expected, ensure_ascii=False).encode().hex(),)
        self.assertEqual(read(), expected)
        self.assertEqual(self.connection.execute.call_args.args[0],
                         commands[2].removeprefix("EXPLAIN (COSTS OFF) "))
        for operation in (read.inspect, read):
            with self.assertRaises(ValueError):
                operation()
        read.close()
        self.connection.close.assert_called_once()

    def test_failed_or_aborted_plan_releases_connection(self):
        self.row.return_value = (False, "on")
        with self.assertRaises(ValueError):
            pg_read.prepare("select", QUERY, service="demo")
        self.connection.close.assert_called_once()
        self.row.return_value = (True, "on")
        self.connection.reset_mock()
        read = pg_read.prepare("select", QUERY, service="demo")
        read.close()
        with self.assertRaises(ValueError):
            read()
        self.assertEqual(self.connection.execute.call_count, 3)
        self.connection.close.assert_called_once()

    def test_metrics_never_include_other_database_rows_or_names(self):
        params = dict(columns=["numbackends"])
        metrics = pg_read.prepare("metrics", params, service="demo")
        sql = self.connection.execute.call_args.args[0]
        self.assertIn('SELECT r."numbackends" FROM "pg_catalog"."pg_stat_database" AS r '
                      'WHERE r.datname = pg_catalog.current_database() LIMIT 1', sql)
        self.row.return_value = (b'[{"numbackends": 1, "datname": "other"}]'.hex(),)
        with self.assertRaises(ValueError):
            metrics()

    def test_no_raw_result_or_error_on_failure(self):
        for value in (None, "aa" * (pg_read.MAX_BYTES + 1), b'[{"private": 1}]'.hex(),
                      json.dumps([{"outcome": 1}] * 3).encode().hex()):
            self.row.return_value = (True, "on")
            read = pg_read.prepare("select", QUERY, service="demo")
            self.row.return_value = (value,)
            with self.assertRaisesRegex(ValueError, "^PostgreSQL read failed"):
                read()
            with self.assertRaises(ValueError):
                read()


@unittest.skipUnless(os.environ.get("OASI_TEST_DOCKER") == "1", "local Docker opt-in")
class Local(unittest.TestCase):
    def test_disposable_route(self):
        from report_demo import database

        table = "batch_" + secrets.token_hex(6)
        params = dict(TABLE, table=table)
        with database(table, False) as target:
            counters = {"columns": sorted(pg_read.METRICS)}
            metrics = pg_read.prepare("metrics", counters, container=target)
            self.assertEqual(metrics.inspect(), ("metrics", counters))
            result = metrics()
            self.assertEqual(set(result), pg_read.METRICS)
            self.assertTrue(all(type(v) is int and v >= 0 for v in result.values()))
            with self.assertRaises(ValueError):
                pg_read.prepare("describe", TABLE, container=target)
            describe = pg_read.prepare("describe", params, container=target)
            self.assertEqual(describe.inspect(), ("describe", params))
            self.assertEqual(describe(), [{"name": "outcome", "type": "text"},
                                          {"name": "next_attempt_at", "type": "timestamp with time zone"}])
            query = dict(params, columns=["outcome"], limit=2,
                         order_by=dict(column="outcome", direction="asc"))
            with self.assertRaises(ValueError):
                pg_read.prepare("select", dict(query, columns=["unknown"]), container=target)
            select = pg_read.prepare("select", query, container=target)
            self.assertEqual(select.inspect(), ("select", query))
            self.assertEqual(select(), [{"outcome": "cancelled"}, {"outcome": "completed"}])
            with self.assertRaises(ValueError):
                select()
            spec = dict(params, where=[dict(column="outcome", op="eq", value="errored"),
                                       dict(column="next_attempt_at", op="null")])
            count = pg_read.prepare("count", spec, container=target)
            snapshot = deepcopy(spec)
            spec["where"].clear()
            self.assertEqual(count.inspect(), ("count", snapshot))
            self.assertEqual(count(), 2)


if __name__ == "__main__":
    unittest.main()
