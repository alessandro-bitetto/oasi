"""Measure the real effect of one confirmed grant and withdrawal, without a network.

The test operator owns the only transaction that can assume the temporary role.
SQL comes solely from this test. The broker and agent never receive a SQL executor.
"""
import json
import os
import secrets
import subprocess
import unittest
from unittest.mock import patch

import postgres
import report_demo
import test_trust
import trust


@unittest.skipUnless(os.getenv("OASI_TEST_DOCKER") == "1", "Disposable local PostgreSQL only")
class PostgresAdmission(test_trust.LocalHost):
    def test_one_column_granted_and_revoked_in_an_isolated_transaction(self):
        table = "batch_" + secrets.token_hex(6)
        with report_demo.database(table, empty=False) as (name, db, _):
            command = ["docker", "--host", postgres._socket(), "exec", "-i", "--user", "postgres",
                       name, "psql", "-XwqAt", "-v", "ON_ERROR_STOP=1", "-d", db]
            with subprocess.Popen(command, env={"PATH": os.environ["PATH"]}, text=True,
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE) as psql:
                try:
                    self.exercise(table, name, db, psql)
                finally:
                    psql.stdin.close()
                    psql.wait(timeout=5)
                self.assertEqual(psql.returncode, 0)

    def exercise(self, table, name, db, psql):
        def query(sql):
            psql.stdin.write(sql + ";\n")
            psql.stdin.flush()
            line = psql.stdout.readline()
            self.assertTrue(line, "PostgreSQL closed the session before verification")
            return line.strip()

        role = "oasi_" + secrets.token_hex(8)
        relation = f"public.{table}"
        scope = (f"SELECT has_column_privilege('{role}', '{relation}', 'outcome', 'SELECT'), "
                 f"has_column_privilege('{role}', '{relation}', 'next_attempt_at', 'SELECT'), "
                 f"has_table_privilege('{role}', '{relation}', 'SELECT'), "
                 f"has_any_column_privilege('{role}', '{relation}', 'UPDATE')")
        # No login, committed change, or provider credential. A disconnected
        # operator or the database transaction deadline rolls back everything.
        self.assertEqual(query(f"SET transaction_timeout='45s'; BEGIN; CREATE ROLE {role} NOLOGIN; "
                               + scope), "f|f|f|f")
        request = self.plan()
        request.update(service=f"urn:postgresql:{name}", goal="Read only the outcome column.")
        method = request["integration"]["method"]
        method["requires"] = [dict(resource=f"urn:postgresql:{name}:{db}:{relation}:outcome",
                                   action="SELECT")]
        params = method["parameters"]
        params.update(account=db, principal=role)
        for stage, operation, instruction, expected in (
                ("review", "has_column_privilege", "Check both columns and the transaction deadline.",
                 "Neither column is readable. Transaction timeout is 45 seconds."),
                ("apply", "GRANT", "Grant SELECT on outcome only inside this transaction.", "GRANT"),
                ("verify", "has_column_privilege", "Check both columns, table SELECT and UPDATE.",
                 "Only outcome is readable."),
                ("revoke", "REVOKE", "Revoke SELECT on outcome and recheck both columns.",
                 "Neither column is readable.")):
            params["plan"][stage] = [dict(operation=operation, reference="PostgreSQL 17",
                parameters=dict(role=role, relation=relation, column="outcome"),
                manual=dict(where=f"psql in {name}, database {db}, {relation}, role {role}",
                            instruction=instruction, expected=expected))]

        def respond(prompt):
            if "ADMIT" in prompt:
                self.assertEqual(query(scope), "f|f|f|f")
                return "ADMIT"
            if "APPROVE" in prompt:
                self.assertEqual(query(scope), "f|f|f|f")
                return "APPROVE"
            if "ID della modifica" in prompt:
                return query(f"GRANT SELECT (outcome) ON {relation} TO {role}; SELECT txid_current()")
            if "Numeri dei permessi" in prompt:
                self.assertEqual(query(scope), "t|f|f|f")
                return "1"
            if "Metodo di autenticazione" in prompt:
                # The provider auth observation is synthetic. Only the column ACL is exercised here.
                return "http.bearer"
            if "Scadenza effettiva" in prompt:
                return query("SELECT floor(extract(epoch from transaction_timestamp() "
                             "+ current_setting('transaction_timeout')::interval))::bigint")
            if "REMOVED" in prompt:
                self.assertEqual(query(f"REVOKE SELECT (outcome) ON {relation} FROM {role}; "
                                       + scope), "f|f|f|f")
                return "REMOVED"
            self.fail(f"Unexpected operator prompt {prompt}")

        with patch("builtins.input", side_effect=respond):
            reply = self.session.handle(json.dumps(request))
            self.assertEqual(reply.get("status"), "granted", reply)
            self.assertEqual(self.session.subject()["grants"][0]["permissions"], method["requires"])
            self.assertEqual(query(scope), "t|f|f|f")
            identifier = trust._load(self.record("admission"))["id"]
            with (patch("sys.argv", ["trust", "revoke", identifier]),
                  patch("sys.stdin.isatty", return_value=True),
                  patch("sys.stdout.isatty", return_value=True),
                  patch("builtins.input", return_value="REVOKE")):
                trust.main()
            self.assertFalse(self.session.subject()["grants"])
        self.assertEqual(query(scope), "f|f|f|f")
        self.assertEqual(query(f"ROLLBACK; SELECT count(*) FROM pg_roles WHERE rolname='{role}'"), "0")
        self.assertFalse(list(self.directory.glob("*.json")))
