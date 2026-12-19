"""Offline provisioner checks. No Docker daemon or database needed."""

import subprocess
import unittest
from unittest.mock import Mock, patch

import postgres


CID = "a" * 64
IMAGE = "sha256:" + "b" * 64
META = f"{CID} /demo-db-1 true {IMAGE} postgres:17-alpine compose"
DIGEST = "postgres@sha256:" + "c" * 64
QUERY = {"schema": "public", "table": "events", "where": []}


class PostgresTests(unittest.TestCase):
    def setUp(self):
        for target in ("_socket", "_docker"):
            mock = patch.object(postgres, target)
            self.addCleanup(mock.stop)
            setattr(self, target, mock.start())
        self._socket.return_value = "unix:///var/run/docker.sock"

    def prepare(self, query=QUERY):
        return postgres.prepare("demo-db-1", "demo", "reader", query)

    def test_exact_single_count_after_inspection(self):
        query = dict(QUERY, where=[
            dict(column="a", op="null"), dict(column="b", op="not_null"),
            dict(column="c", op="eq", value="yes"),
            dict(column="d", op="distinct", value="ignore"),
            dict(column="e", op="within_hours", value=24),
        ])
        self._docker.side_effect = [META, DIGEST, "2"]
        count = self.prepare(query)
        self.assertEqual(self._docker.call_count, 2)
        query["where"].clear()
        self.assertEqual(count(), 2)
        args = self._docker.call_args.args
        self.assertIn(CID, args)
        self.assertNotIn("demo-db-1", args)
        self.assertIn("default_transaction_read_only=on", " ".join(args))
        self.assertIn("-h /var/run/postgresql -p 5432 -U reader -d demo", " ".join(args))
        self.assertEqual(args[-1], """SELECT count(*) FROM "public"."events" WHERE "a" IS NULL AND "b" IS NOT NULL AND "c" = 'yes' AND "d" IS DISTINCT FROM 'ignore' AND "e" >= CURRENT_TIMESTAMP - INTERVAL '24 hours'""")
        with self.assertRaises(ValueError):
            count()
        self.assertEqual(self._docker.call_count, 3)

    def test_reject_invalid_queries_and_targets_before_inspection(self):
        for field in ({"table": "x.y"}, {"schema": " x"}, {"sql": "SELECT 1"},
                      {"where": [dict(column="a", op="not_null")] * 9}):
            with self.assertRaises(ValueError):
                self.prepare(dict(QUERY, **field))
        for predicate in (dict(column="x", op="raw"), dict(column=";", op="null"),
                          dict(column="x", op="eq", value="a'b"),
                          dict(column="x", op="not_null", value=1),
                          *(dict(column="x", op="within_hours", value=n)
                            for n in (False, 0, -1, 8761, 1.5))):
            with self.assertRaises(ValueError):
                postgres.check_query(dict(QUERY, where=[predicate]))
        for target in (("-a", "db", "role"), ("db", "host=example", "role"), ("db", "db", "")):
            with self.assertRaises(ValueError):
                postgres.prepare(*target, QUERY)
        self._socket.assert_not_called()
        self._docker.assert_not_called()

    def test_reject_mismatch_or_untrusted_image(self):
        for before, after in (("true", "false"), ("compose", ""), ("demo-db-1", "other"),
                              ("postgres:", "custom/postgres:")):
            self._docker.return_value = META.replace(before, after)
            with self.assertRaises(ValueError):
                self.prepare()
        self._docker.side_effect = [META, "custom/" + DIGEST]
        with self.assertRaises(ValueError):
            self.prepare()

    def test_unexpected_output_is_never_returned(self):
        self._docker.side_effect = [META, DIGEST, "1\nprivate"]
        with self.assertRaisesRegex(ValueError, "^Expected a single row count[.]$"):
            self.prepare()()


class DockerTests(unittest.TestCase):
    @patch("postgres.subprocess.run")
    def test_process_errors_are_generic(self, run):
        run.side_effect = subprocess.TimeoutExpired("private", 8)
        with self.assertRaisesRegex(ValueError, "^Local Docker or PostgreSQL operation failed[.]$"):
            postgres._docker("unix:///mock", "inspect", "test")
        args, kwargs = run.call_args
        self.assertEqual(args[0][:3], ["docker", "--host", "unix:///mock"])
        self.assertNotIn("DOCKER_CONTEXT", kwargs["env"])
        self.assertIs(kwargs["stderr"], subprocess.DEVNULL)


class RemoteTests(unittest.TestCase):
    def setUp(self):
        self.driver = Mock()
        module = patch.dict("sys.modules", {"psycopg": self.driver})
        module.start()
        self.addCleanup(module.stop)
        self.conn = self.driver.connect.return_value
        self.conn.execute.return_value.fetchone.return_value = (True, "on")

    def test_validate_name_and_query_before_connection(self):
        for name in ("", "host=db", "postgres://db", "svc\n", 42, "a" * 64):
            with self.assertRaises(ValueError):
                postgres.prepare_remote(name, QUERY)
        with self.assertRaises(ValueError):
            postgres.prepare_remote("demo", dict(QUERY, sql="anything"))
        self.driver.connect.assert_not_called()

    def test_bound_plan_then_one_count_on_the_same_connection(self):
        query = dict(QUERY)
        count = postgres.prepare_remote("demo-read", query)
        query["table"] = "elsewhere"
        self.driver.connect.assert_called_once()
        kwargs = self.driver.connect.call_args.kwargs
        self.assertEqual(kwargs["service"], "demo-read")
        self.assertEqual(kwargs["sslmode"], "verify-full")
        self.assertIn("statement_timeout=3000", kwargs["options"])
        commands = [call.args[0] for call in self.conn.execute.call_args_list]
        self.assertEqual(commands[0], "BEGIN READ ONLY")
        self.assertIn("pg_stat_ssl", commands[1])
        sql = 'SELECT count(*) FROM "public"."events"'
        self.assertEqual(commands[2:], ["EXPLAIN (COSTS OFF) " + sql])
        self.conn.close.assert_not_called()
        self.conn.execute.return_value.fetchmany.return_value = [(0,)]
        self.assertEqual(count(), 0)
        self.conn.execute.assert_called_with(sql)
        with self.assertRaises(ValueError):
            count()
        count.close()
        self.conn.close.assert_called_once()
        self.assertEqual(self.conn.execute.call_count, 4)

    def test_abort_before_grant_does_not_count(self):
        count = postgres.prepare_remote("demo", QUERY)
        count.close()
        self.conn.close.assert_called_once()
        with self.assertRaises(ValueError):
            count()
        self.assertEqual(self.conn.execute.call_count, 3)

    def test_transport_read_only_or_permission_failure_closes(self):
        for check in ((False, "on"), (True, "off"), None):
            self.conn.execute.return_value.fetchone.return_value = check
            with self.assertRaises(ValueError):
                postgres.prepare_remote("demo", QUERY)
            self.conn.close.assert_called_once()
            self.conn.reset_mock()
        self.conn.execute.side_effect = [
            None, Mock(**{"fetchone.return_value": (True, "on")}),
            RuntimeError("private query"),
        ]
        with self.assertRaisesRegex(ValueError, "^Could not verify .*permission[.]$"):
            postgres.prepare_remote("demo", QUERY)
        self.conn.close.assert_called_once()

    def test_unexpected_result_or_failure_never_escapes(self):
        for rows in ([], [(1,), (2,)], [("private",)], [(True,)], [(-1,)]):
            count = postgres.prepare_remote("demo", QUERY)
            self.conn.execute.return_value.fetchmany.return_value = rows
            with self.assertRaisesRegex(ValueError, "^Could not read one PostgreSQL count[.]$"):
                count()
            self.conn.close.assert_called_once()
            self.conn.reset_mock()
        self.driver.connect.side_effect = RuntimeError("private profile data")
        with self.assertRaisesRegex(ValueError, "^Could not verify .*permission[.]$"):
            postgres.prepare_remote("demo", QUERY)


if __name__ == "__main__":
    unittest.main()
