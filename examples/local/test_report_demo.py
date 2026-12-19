"""No database fixture or planner needed for the evaluator's negative controls."""
import unittest
import shutil
from unittest.mock import patch
import lab_provider
import provider
from report_demo import Checks


def fixture(count="2", provider="Host-AB", filters=None, inputs=None):
    checks = Checks(["Host-AB", "work_42", count])
    evidence = {"deployment": "Deployed on Host-AB", "code": "terminalFailure", "api": ""}
    checks.observe("api", dict(kind="request", integration=dict(capability="get",
                   method=dict(parameters={}))), "work_42", evidence)
    params = dict(schema="public", table="work_42", deployment=provider,
                  where=filters if filters is not None else [
                      dict(column="next_attempt_at", op="null"),
                      dict(column="outcome", op="eq", value="errored")])
    query = dict(kind="request", integration=dict(capability="count", evidence=list(evidence),
                                                  method=dict(parameters=params)))
    checks.observe("result", query, int(count), evidence)
    checks.observe("program", dict(kind="script", inputs=inputs or {"n": "result"}),
                   count + "\n" if count != "0" else "", evidence)
    return checks


def export(checks, part, script="program"):
    params = dict(script=script, part=part)
    item = dict(kind="request", integration=dict(capability="create", method=dict(parameters=params)))
    checks.observe("export", item, {}, {})


class ChecksTest(unittest.TestCase):
    def test_requires_query_and_both_exports(self):
        check = fixture()
        self.assertFalse(check.verdict())
        export(check, "source")
        self.assertFalse(check.verdict())
        export(check, "stdout")
        self.assertTrue(check.verdict())

    def test_empty_database_never_needs_a_report(self):
        check = fixture(count="0")
        export(check, "source")
        self.assertTrue(check.verdict())
        export(check, "stdout")
        self.assertFalse(check.verdict())

    def test_correct_number_alone_cannot_pass(self):
        for check in (fixture(filters=[]), fixture(provider="wrong"), fixture(inputs={"n": "made-up"})):
            export(check, "source")
            export(check, "stdout")
            self.assertFalse(check.verdict())
        check = fixture()
        export(check, "source")
        export(check, "stdout", script="different")
        self.assertFalse(check.verdict())


@unittest.skipUnless(shutil.which("openssl"), "Needs openssl")
class LabProviderTest(unittest.TestCase):
    def test_only_the_authorized_field_on_the_pinned_endpoint(self):
        name = "test.example.invalid"
        origin = "https://" + name
        route = "/v1/deployments/test"
        query = dict(path=route, select=["database", "table"], auth="public")
        with lab_provider.serve(name, route, "hidden_table") as (port, cert), \
                patch("provider._connect", side_effect=AssertionError("external network")):
            fixture = ["test", "hidden_table", "0", name, route, port, cert]
            release = provider.prepare(origin, query, None, "Bearer", fixture)
            self.assertEqual(release(), "hidden_table")
            for change in (dict(path="/other"), dict(select=["database", "ignored"]), dict(auth="token")):
                with self.assertRaises(ValueError):
                    provider.prepare(origin, dict(query, **change), None, "Bearer", fixture)


if __name__ == "__main__":
    unittest.main()
