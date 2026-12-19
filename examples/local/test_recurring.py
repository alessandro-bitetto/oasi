"""Integration checks for the local recurring profile using the real draft-01 broker."""
from copy import deepcopy
import json
import os
import secrets
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import authority
import bindings
import exchange
import pg_read


@unittest.skipUnless(exchange.BROKER.is_file(), "Build the broker example first")
class RecurringAccess(unittest.TestCase):
    def setUp(self):
        self.target = dict(application="workspace.example.org", environment="production", database="reports")
        self.config = SimpleNamespace(
            chat=True, local_bindings=True, review_project=False, project=None, output=None, wire=False,
            postgres=None, pg_service="private_reader", pg_target=self.target,
            recurring_ttl=3600,
            authority=exchange.parse((exchange.HERE / "authority.json").read_text()))
        self.session = authority.Session(self.config)
        self.addCleanup(self.session.close)
        printer = patch("builtins.print")
        self.output = printer.start()
        self.addCleanup(printer.stop)

    def request(self, action="metrics", interval=60, cap=None, target=True, **query):
        params = dict(query or {"columns": sorted(pg_read.METRICS)}, interval_seconds=interval)
        if target:
            params.update(self.target)
        constraints = {"scope": deepcopy(params)}
        if cap is not None:
            constraints["max_uses"] = cap
        rights = [dict(resource=bindings.PG, action=action, constraints=constraints)]
        method = dict(profile="urn:oasi:trial:recurring:v1", parameters=params, requires=rights)
        return dict(version="draft-01", kind="request", id=self.session.next, revision=1,
                    service=bindings.PG, phase="use", goal="Periodic bounded read",
                    integration=dict(source="inferred", capability=action, files=[],
                                     evidence=["goal", "local"], method=method))

    def submit(self, item, *responses):
        with patch("builtins.input", side_effect=responses) as prompt:
            reply = self.session.handle(json.dumps(item))
        self.assertEqual(prompt.call_count, len(responses))
        return reply

    def fake_tls(self, database="reports"):
        # Simulate the transport only. Validation, SQL planning and scope checks are real.
        driver = Mock()
        connection = driver.connect.return_value
        row = connection.execute.return_value.fetchone

        def execute(sql):
            if "FROM pg_catalog.pg_stat_ssl" in sql:
                row.return_value = (True, "on")
            elif sql == "SELECT pg_catalog.current_database()":
                row.return_value = (database,)
            elif sql.startswith("EXPLAIN"):
                row.return_value = ("verified plan",)
            elif sql.startswith("SELECT CASE"):
                row.return_value = (b'[{"deadlocks": 3}]'.hex(),)
            elif sql not in ("BEGIN READ ONLY", "ROLLBACK"):
                raise AssertionError("Unexpected SQL")
            return connection.execute.return_value

        connection.execute.side_effect = execute
        module = patch.dict("sys.modules", {"psycopg": driver})
        module.start()
        self.addCleanup(module.stop)
        return connection

    def test_named_target_grant_checks_plan_without_sampling(self):
        context = self.session.handle("context")
        self.assertEqual(context["recurring"]["ttl_seconds"], 3600)
        self.assertEqual(context["recurring"]["profile"], "urn:oasi:trial:recurring:v1")
        self.assertIn(context["recurring"]["profile"], context["instructions"])
        self.assertNotIn(self.config.pg_service, json.dumps(context))
        conn = self.fake_tls()
        item = self.request()
        start = int(time.time())
        reply = self.submit(item, "APPROVE")
        self.assertEqual([d["status"] for d in reply["decisions"]],
                         ["pending", "approved", "provisioning", "verified", "granted"])
        grant = reply["decisions"][-1]["grant"]
        self.assertEqual(grant["permissions"], item["integration"]["method"]["requires"])
        self.assertLessEqual(start + 3600, grant["expires_at"])
        self.assertLessEqual(grant["expires_at"], int(time.time()) + 3600)
        self.assertNotIn("result", reply)
        self.assertIsNone(reply["next"])
        self.assertNotEqual(self.session.context()["next"], item["id"])
        self.assertEqual(self.session.handle("evidence " + item["id"])["error"], "invalid_proposal")
        self.assertEqual(self.submit(item)["error"], "invalid_proposal")
        commands = [c.args[0] for c in conn.execute.call_args_list]
        self.assertIn("SELECT pg_catalog.current_database()", commands)
        self.assertTrue(commands[-2].startswith("EXPLAIN"))
        self.assertEqual(commands[-1], "ROLLBACK")
        self.assertFalse(any(c.startswith("SELECT CASE") for c in commands))
        self.session.close()
        conn.close.assert_called_once()

    def test_custom_profile_has_a_concrete_recovery_without_grant(self):
        item = self.request()
        item["integration"]["method"]["profile"] = "urn:example:proposed:recurring:v1"
        item["integration"]["method"]["authentication"] = dict(method="http.bearer")
        with patch("pg_read.prepare", side_effect=AssertionError):
            result = self.submit(item)
        self.assertEqual(result["error"], "invalid_proposal")
        self.assertIn(bindings.RECURRING, result["blocker"])
        self.assertFalse(result["decisions"])
        self.assertFalse(self.session.grants)

    def test_interval_scope_limits_and_action_fail_before_approval(self):
        cases = [self.request(interval=v) for v in (0, -1, True, 1.5, 3600, "60")]
        cases.extend(self.request(cap=v) for v in (0, 1, True, 2.0))
        cases.extend([self.request(action="describe", schema="public", table="records"),
                      self.request(target=False), self.request(columns=["forbidden"])])
        cases.append(dict(self.request(), phase="build"))
        cases.append(self.request())
        cases[-1]["integration"]["method"]["requires"][0]["constraints"]["scope"]["interval_seconds"] = 1
        cases.append(self.request())
        cases[-1]["integration"]["method"]["profile"] = bindings.PROFILE
        with patch("pg_read.prepare", side_effect=AssertionError):
            for item in cases:
                item["id"] = self.session.next
                with self.subTest(method=item["integration"]["method"]):
                    self.assertEqual(self.submit(item)["error"], "invalid_proposal")
        self.assertFalse(self.session.grants)

    def test_denial_and_operator_target_mismatch_contact_no_service(self):
        with patch("pg_read.prepare", side_effect=AssertionError):
            self.assertEqual(self.submit(self.request(), "")["status"], "denied")
            self.config.pg_target = dict(self.target, environment="staging")
            self.assertEqual(self.submit(self.request())["error"], "invalid_proposal")
            self.config.pg_target = None
            self.assertEqual(self.submit(self.request(), "staging workspace.example.org reports")["error"],
                             "invalid_proposal")
            self.config.postgres, self.config.pg_service = ("test", "reports", "reader"), None
            self.assertEqual(self.submit(self.request())["error"], "invalid_proposal")

    def test_wrong_live_database_never_grants(self):
        conn = self.fake_tls("another")
        reply = self.submit(self.request(), "APPROVE")
        self.assertEqual(reply["status"], "failed")
        self.assertTrue(all("grant" not in d for d in reply["decisions"]))
        conn.close.assert_called_once()
        self.assertFalse(self.session.grants)

    def test_live_target_checked_on_every_use_and_early_calls_do_nothing(self):
        conn = self.fake_tls()
        item = self.request(columns=["deadlocks"])
        reply = self.submit(item, "APPROVE")
        request, lease = self.session.grants[reply["id"]]
        self.assertEqual(lease.use(lease.handle, self.session.subject_id, request), {"deadlocks": 3})
        before = conn.execute.call_count
        with self.assertRaisesRegex(ValueError, "interval"):
            lease.use(lease.handle, self.session.subject_id, request)
        self.assertEqual(conn.execute.call_count, before)
        statements = [c.args[0] for c in conn.execute.call_args_list]
        self.assertEqual(statements.count("SELECT pg_catalog.current_database()"), 2)
        self.assertEqual(statements.count("ROLLBACK"), 2)

    @unittest.skipUnless(os.getenv("OASI_TEST_DOCKER") == "1", "Disposable database only")
    def test_two_postgres_reads_on_one_verified_binding_then_cap(self):
        import report_demo
        with report_demo.database("batch_" + secrets.token_hex(6), False) as container:
            self.config.pg_service = self.config.pg_target = None
            self.config.postgres = container
            item = self.request(target=False, interval=1, cap=2, columns=["numbackends"])
            reply = self.submit(item, "APPROVE")
            self.assertEqual(reply["status"], "granted")
            request, lease = self.session.grants[reply["id"]]
            args = (lease.handle, self.session.subject_id, request)
            for i in range(2):
                if i:
                    time.sleep(1.05)
                result = lease.use(*args)
                self.assertEqual(list(result), ["numbackends"])
                self.assertIs(type(result["numbackends"]), int)
            self.assertFalse(lease.active)
            with self.assertRaises(ValueError):
                lease.use(*args)
