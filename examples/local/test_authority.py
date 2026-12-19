"""Open-ended requests with the Rust broker. No network or personal data needed."""
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import authority
import bindings
import channel
import exchange
import pg_read

PROJECT, PG, OUTPUT = bindings.PROJECT, bindings.PG, bindings.OUTPUT


class WireNumbers(unittest.TestCase):
    def test_lossy_constraints_are_rejected_before_forwarding(self):
        for token in ("1.0000000000000001", "9007199254740993.0", "1e-500",
                      "1e500", "1e-9999999999999999999999", "NaN", "Infinity"):
            with self.subTest(token=token), self.assertRaises(ValueError):
                exchange.parse('{"requires":[{"constraints":{"limit":' + token + '}}]}')

    def test_round_trip_preserves_integer_and_float_types(self):
        doc = exchange.parse('{"values":[1,1.0,1e-1,"1.0000000000000001"]}')
        self.assertEqual(doc["values"], [1, 1.0, 0.1, "1.0000000000000001"])
        self.assertIs(type(doc["values"][0]), int)
        self.assertIs(type(doc["values"][1]), float)


@unittest.skipUnless(exchange.BROKER.is_file(), "Build the broker example first")
class OpenAuthority(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.config = SimpleNamespace(
            chat=True, local_bindings=True, review_project=True, project=None, postgres=None, pg_service=None, output=None,
            token_origin=None, header="Bearer", wire=False,
            authority=exchange.parse((exchange.HERE / "authority.json").read_text()))
        self.session = authority.Session(self.config)
        self.addCleanup(self.session.close)
        printer = patch("builtins.print")
        self.output = printer.start()
        self.addCleanup(printer.stop)

    def request(self, service, action, params, phase="build", evidence=None, goal="Use only this scope"):
        rights = [{"resource": service, "action": action,
                   "constraints": {"max_uses": 1, "scope": params}}]
        method = dict(profile="urn:oasi:trial:once:v1", parameters=params, requires=rights)
        return dict(version="draft-01", kind="request", id=self.session.next, revision=1,
                    service=service, phase=phase, goal=goal, integration=dict(
                        capability=action, source="inferred", evidence=evidence or ["goal"],
                        files=[], method=method))

    def submit(self, item, *answers):
        with patch("builtins.input", side_effect=answers) as prompt:
            reply = self.session.handle(json.dumps(item))
        self.assertEqual(prompt.call_count, len(answers))
        return reply

    def test_chat_starts_without_a_scenario(self):
        context = self.session.handle("context")
        self.assertNotIn("goal", context)
        self.assertNotIn("weather", json.dumps(context))
        self.assertNotIn("service.openapi.json", context)
        self.assertIsNone(context["project"])
        self.assertFalse(context["postgres_bound"])
        self.assertIn("evidence", context["instructions"])
        self.assertEqual(context["next"], self.session.handle("context")["next"])

    def test_existing_chat_uses_local_context_without_an_exchange(self):
        for mode in (["authority"], ["lab", "--chat"]):
            with self.subTest(mode=mode), patch("sys.argv", ["./oasi", *mode, "--project", str(self.root)]):
                config = authority.options()
                config.authority = self.config.authority
                session = authority.Session(config)
                self.addCleanup(session.close)
                self.output.reset_mock()
                with patch("channel.send", side_effect=session.handle), \
                        patch("project.read", side_effect=AssertionError), \
                        patch("exchange.negotiate", side_effect=AssertionError), \
                        patch("builtins.input", side_effect=AssertionError):
                    channel.client("context")
                    displayed = "\n".join(call.args[0] for call in self.output.call_args_list)
                    context = json.loads(displayed.splitlines()[-1])
                    self.assertEqual(context["project_access"], "existing")
                    self.assertEqual(context["project_root"], str(self.root))
                    self.assertIn("local", context["evidence"])
                    self.assertIn("ordinary tools", displayed)
                    self.assertNotIn("Do not read project files", displayed)
                    self.assertNotIn(PROJECT, displayed)
                    stale = self.request(PROJECT, "search", {"text": "database"})
                    stale["id"] = context["next"]
                    reply = session.submit(stale)
                    self.assertEqual(reply["error"], "invalid_proposal")
                    self.assertEqual(reply["next"], context["next"])
                    self.assertNotIn("decisions", reply)
                    self.assertFalse(session.grants)

                config.output = self.root
                session.local_bindings = True
                first = self.request(OUTPUT, "create", {"name": "sample.txt"}, "use", ["goal", "local"])
                first["id"] = context["next"]
                with patch("builtins.input", return_value="APPROVE") as prompt:
                    result = session.submit(first)
                prompt.assert_called_once()
                self.assertEqual(result["status"], "granted")
                self.assertIsNone(result["next"])
                self.assertFalse((self.root / "sample.txt").exists())

    def test_isolated_and_opt_in_review_keep_local_files_private(self):
        for mode in (["authority", "--review-project"], ["run"], ["lab"]):
            with self.subTest(mode=mode), patch("sys.argv", ["./oasi", *mode, "--project", str(self.root)]):
                config = authority.options()
                session = authority.Session(config)
                context = session.context()
                self.assertEqual(context["project_access"], "review")
                self.assertIsNone(context["project_root"])
                self.assertNotIn("local", context["evidence"])
                self.assertIn(PROJECT, session.handle("context")["instructions"])

    def test_no_missing_access_does_not_trigger_a_proposal(self):
        with patch("planner.ask", return_value='{"no_access_needed":"Already available"}'), \
                patch("exchange.negotiate", side_effect=AssertionError):
            self.assertEqual(authority.autonomous(self.session, "Use supplied context only"), 0)
        self.assertFalse(self.session.grants)

    def test_operator_binds_project_after_request_then_discloses_separately(self):
        original = "Log location " + secrets.token_hex(5)
        path = self.root / "DEPLOYMENT.md"
        path.write_text(original)
        item = self.request(PROJECT, "excerpt", dict(path=path.name, start=1, lines=10),
                            goal="Find out where to get service logs")
        reply = self.submit(item, str(self.root), "APPROVE")
        self.assertEqual(reply["status"], "granted")
        key = item["id"]
        self.assertNotIn(original, json.dumps(reply))
        self.assertNotIn(key, self.session.context()["evidence"])
        self.assertEqual(self.session.context()["project"], self.root.name)
        path.write_text("changed after approval")
        with patch("builtins.input", return_value="SHARE") as prompt:
            shared = self.session.handle("evidence " + key)
        self.assertNotIn("Codex", prompt.call_args.args[0])
        self.assertEqual(shared["result"], original)
        self.assertIn(original, self.session.evidence[key])
        self.assertNotIn(original, json.dumps(self.session.context()))
        self.assertEqual(self.session.handle("evidence " + key)["error"], "invalid_proposal")
        self.assertEqual(self.submit(item)["error"], "invalid_proposal")
        self.assertIn(key, self.session.context()["evidence"])

    def test_search_limits_are_shared_with_the_original_snapshot_only(self):
        self.config.project = self.root
        (self.root / "a.md").write_text("1234")
        (self.root / "z.md").write_text("target")
        for choice in ("", "SHARE"):
            request = self.request(PROJECT, "search", {"text": "target"})
            with patch("project._MAX_SEARCH", 4):
                reply = self.submit(request, "APPROVE")
            self.assertEqual(reply["status"], "granted")
            key = request["id"]
            self.assertNotIn("search_bytes", json.dumps(reply))
            self.output.reset_mock()
            with patch("builtins.input", return_value=choice):
                shared = self.session.disclose(key)
            self.assertIn("search_bytes", str(self.output.call_args_list))
            self.assertNotIn("search_bytes", json.dumps(self.session.context()))
            if choice:
                self.assertEqual(shared["status"], "shared")
                self.assertEqual(shared["result"], "")
                self.assertEqual(shared["limits"], ["search_bytes"])
                self.assertIn("search_bytes", self.session.evidence[key])
                self.assertNotIn("z.md", json.dumps(shared))
            else:
                self.assertEqual(shared["status"], "withheld")
                self.assertNotIn("limits", shared)
                self.assertNotIn(key, self.session.context()["evidence"])

    def test_planner_receives_limited_search_before_requesting_an_excerpt(self):
        self.config.project = self.root
        self.config.chat = False
        (self.root / "reference.md").write_text("needle example\n" * 51)
        goal = "Check the documented behavior."
        def answer(prompt):
            history = json.loads(prompt.splitlines()[-1])["history"]
            if not history:
                return json.dumps(self.request(PROJECT, "search", {"text": "needle"}))
            if len(history) == 1:
                found = history[0]["evidence"]
                self.assertEqual(found["limits"], ["match_count"])
                self.assertTrue(found["result"].startswith("reference.md:1"))
                self.assertNotIn("needle example", prompt)
                return json.dumps(self.request(
                    PROJECT, "excerpt", {"path": "reference.md", "start": 1, "lines": 1},
                    evidence=[found["id"]]))
            self.assertEqual(history[1]["evidence"]["result"], "needle example\n")
            self.assertNotIn("limits", history[1]["evidence"])
            return json.dumps({"no_access_needed": "Documentation check complete."})

        with patch("planner.ask", side_effect=answer) as ask, \
                patch("builtins.input", side_effect=["APPROVE", "SHARE"] * 2):
            self.assertEqual(authority.autonomous(self.session, goal), 0)
        self.assertEqual(ask.call_count, 3)
        self.assertFalse(self.session.subject()["grants"])

    def test_discovery_can_start_with_an_unknown_public_service_and_no_project(self):
        origin = "https://new-" + secrets.token_hex(4) + ".example.org"
        params = dict(path="/docs", auth="public", select=[])
        item = self.request(origin, "get", params)
        with patch("provider.prepare", return_value=lambda: "A new API") as prepare:
            grant = self.submit(item, "APPROVE")
            prepare.assert_called_once_with(origin, params, None, "Bearer")
        self.assertNotIn("A new API", json.dumps(grant))
        with patch("builtins.input", return_value=""):
            self.assertEqual(self.session.disclose(item["id"])["status"], "withheld")
        request = self.request(PG, "metrics", {"columns": ["deadlocks"]},
                               "use", [item["id"]])
        self.assertEqual(self.submit(request)["error"], "invalid_proposal")

    def test_mismatched_trusted_origin_never_transmits_a_token(self):
        self.config.token_origin = "https://trusted.example.org"
        item = self.request("https://another.example.org", "get",
                            dict(path="/metadata", auth="token", select=["name"]))
        item["integration"]["method"]["authentication"] = dict(method="http.bearer")
        with patch("provider.prepare", side_effect=AssertionError):
            self.assertEqual(self.submit(item)["error"], "invalid_proposal")

    def test_authenticated_trial_requires_token_read_and_exact_header(self):
        origin = self.config.token_origin = "https://trusted.example.org"
        self.config.header = "X-API-Key"
        expected = dict(method="http.api_key", header="X-API-Key")
        with patch("provider.prepare", return_value=lambda: 1) as fetch:
            for mode, declaration in (("public", expected), ("token", None),
                                      ("token", dict(method="http.basic")),
                                      ("token", dict(method="http.bearer")),
                                      ("token", dict(method="http.api_key", header="X-Auth-Token"))):
                item = self.request(origin, "get", dict(path="/info", auth=mode, select=["id"]))
                if declaration:
                    item["integration"]["method"]["authentication"] = declaration
                self.assertEqual(self.submit(item)["error"], "invalid_proposal")
            fetch.assert_not_called()
            item = self.request(origin, "get", dict(path="/info", auth="token", select=["id"]))
            item["integration"]["method"]["authentication"] = expected
            self.assertEqual(self.submit(item, "APPROVE")["status"], "granted")
            fetch.assert_called_once_with(origin, dict(path="/info", auth="http.api_key", select=["id"]),
                                          origin, "X-API-Key")

    def test_operator_denial_and_malformed_commands_never_provision(self):
        with patch("project.read", side_effect=AssertionError):
            req = self.request(PROJECT, "index", {})
            for packet in ('{"kind":"script"}', '{"action":"approve"}',
                           '{"kind":"done"}', '{"kind":"decision","status":"granted"}',
                           json.dumps(req) + '\n{"action":"approve"}'):
                self.assertEqual(self.session.handle(packet)["error"], "invalid_proposal")
            response = self.submit(req, str(self.root), "")
        self.assertEqual([d["status"] for d in response["decisions"]], ["pending", "denied"])
        self.assertIsNone(self.config.project)
        self.assertFalse(self.session.grants)

    def test_no_route_is_a_real_blocker(self):
        item = self.request(PG, "metrics", {"columns": ["numbackends"]}, "use")
        with patch("pg_read.prepare", side_effect=AssertionError):
            reply = self.submit(item, "")
        self.assertEqual(reply["error"], "invalid_proposal")
        self.assertIn("libpq", reply["blocker"])
        self.assertEqual(reply["decisions"], [])
        self.assertEqual(reply["next"], self.session.next)

    def test_arbitrary_goal_and_unavailable_method_are_reported_unchanged(self):
        req = self.request("https://calendar.example.org", "availability", {"day": "Monday"},
                           "use", goal="Find a meeting time")
        req["integration"]["method"]["profile"] = "urn:example:calendar:v1"
        req["integration"]["method"]["authentication"] = dict(method="http.bearer")
        result = self.submit(req)
        self.assertEqual(result["error"], "invalid_proposal")
        self.assertEqual(result["decisions"], [])
        self.assertIn("provisioner", result["blocker"])
        self.assertFalse(self.session.grants)

    def test_scope_and_phase_must_match_no_silent_downgrade(self):
        params = {"columns": ["numbackends"]}
        wrong_phase = self.request(PG, "metrics", params)
        self.assertEqual(self.submit(wrong_phase)["error"], "invalid_proposal")
        for value in (True, 2):
            req = self.request(PG, "metrics", params, "use")
            req["integration"]["method"]["requires"][0]["constraints"]["max_uses"] = value
            self.assertEqual(self.submit(req)["error"], "invalid_proposal")
        bad = self.request(PROJECT, "index", {}, evidence=["another-session"])
        self.assertEqual(self.submit(bad)["error"], "invalid_proposal")

    def test_extra_installed_column_fails_and_is_closed(self):
        op = Mock()
        op.inspect.return_value = ("metrics", dict(columns=["numbackends", "deadlocks"]))
        item = self.request(PG, "metrics", {"columns": ["numbackends"]}, "use")
        with patch("pg_read.prepare", return_value=op):
            reply = self.submit(item, "read_only", "APPROVE")
        self.assertEqual([d["status"] for d in reply["decisions"]],
                         ["pending", "approved", "provisioning", "failed"])
        op.close.assert_called_once()
        op.assert_not_called()
        self.assertFalse(self.session.grants)

    def test_use_grant_cannot_be_read_through_chat(self):
        params = dict(schema="public", table="activity", columns=["time", "level"],
                      order_by={"column": "time", "direction": "desc"}, limit=10)
        op = Mock()
        op.inspect.return_value = ("select", params)
        item = self.request(PG, "select", params, "use", goal="Inspect the latest 10 events")
        with patch("pg_read.prepare", return_value=op) as prepare:
            reply = self.submit(item, "private_service", "APPROVE")
            prepare.assert_called_once_with("select", params, service="private_service", container=None)
        self.assertEqual(reply["status"], "granted")
        self.assertNotIn("private_service", json.dumps(reply))
        self.assertNotIn("result", reply)
        self.assertIsNone(reply["next"])
        self.assertEqual(self.session.handle("evidence " + item["id"])["error"], "invalid_proposal")
        op.assert_not_called()
        self.session.close()
        op.close.assert_called_once()

    def test_output_is_a_live_separate_binding_without_precreated_file(self):
        item = self.request(OUTPUT, "create", {"name": "events.log"}, "use")
        result = self.submit(item, str(self.root), "APPROVE")
        out = self.root / "events.log"
        self.assertEqual(result["status"], "granted")
        self.assertFalse(out.exists())
        request, lease = self.session.grants[item["id"]]
        lease.use(lease.handle, self.session.subject_id, request, "external application")
        self.assertEqual(out.read_text(), "external application")
        self.session.sweep()
        self.assertFalse(self.session.grants)

    def test_cli_goal_is_external_and_bad_envelope_is_corrected_before_approval(self):
        self.config.output = self.root
        self.config.chat = False
        goal = "Ask for a new file permission in my local directory."
        req = self.request(OUTPUT, "create", {"name": "trial.csv"}, "use")
        with patch("planner.ask", side_effect=['{"kind":"request"}', json.dumps(req)]) as ask, \
                patch("builtins.input", return_value="APPROVE") as prompt:
            self.assertEqual(authority.autonomous(self.session, goal), 0)
        self.assertIn(goal, ask.call_args_list[0].args[0])
        self.assertEqual(ask.call_count, 2)
        prompt.assert_called_once()
        self.assertFalse((self.root / "trial.csv").exists())

    def test_chat_client_can_only_redeem_build_evidence_separately(self):
        executable = exchange.HERE.parents[1] / "oasi"
        self.config.project = self.root
        (self.root / "storage.md").write_text("A storage contract")
        ready, stop = threading.Event(), threading.Event()
        with tempfile.TemporaryDirectory(dir="/tmp") as home, patch.dict(os.environ, HOME=home), \
                patch("builtins.input", side_effect=["APPROVE", "SHARE"]):
            server = threading.Thread(target=channel.serve, args=(self.session.handle, ready.set),
                                      kwargs=dict(finished=stop.is_set, sweep=self.session.sweep),
                                      daemon=True)
            server.start()
            try:
                self.assertTrue(ready.wait(5))

                def call(*args, raw=""):
                    return subprocess.run([executable, *args], input=raw, text=True, timeout=5,
                                          capture_output=True)

                output = call("context")
                self.assertEqual(output.returncode, 0)
                self.assertNotIn("weather", output.stdout)
                context = json.loads(output.stdout.splitlines()[-1])
                item = self.request(PROJECT, "excerpt", dict(path="storage.md", start=1, lines=1))
                self.assertEqual(item["id"], context["next"])
                self.assertEqual(json.loads(call("subject").stdout), context["subject"])
                reply = json.loads(call("submit", raw=json.dumps(item)).stdout)
                self.assertEqual(reply["status"], "granted")
                self.assertNotIn("result", reply)
                self.assertNotEqual(call("submit", raw="evidence " + reply["id"]).returncode, 0)
                data = json.loads(call("context", "--evidence", reply["id"]).stdout)
                self.assertEqual(data["result"], "A storage contract")
                self.assertEqual(json.loads(call("subject").stdout), context["subject"])
            finally:
                stop.set()
                server.join(3)
                self.assertFalse(server.is_alive())

    @unittest.skipUnless(os.getenv("OASI_TEST_DOCKER") == "1", "Disposable Docker test")
    def test_project_to_grant_with_live_postgres_and_no_application_read(self):
        import report_demo
        table = "batch_" + secrets.token_hex(6)
        (self.root / "service.md").write_text("Dispatch logs in public." + table)
        with report_demo.database(table, empty=False) as route:
            self.config.project = self.root
            self.config.postgres = route
            item = self.request(PROJECT, "excerpt", dict(path="service.md", start=1, lines=2))
            key = self.submit(item, "APPROVE")["id"]
            with patch("builtins.input", return_value="SHARE"):
                shared = self.session.disclose(key)
            params = dict(schema="public", table=shared["result"].split(".")[-1],
                          columns=["outcome"], limit=10)
            access = self.request(PG, "select", params, "use", [key])
            with patch.object(pg_read._Read, "__call__", side_effect=AssertionError):
                reply = self.submit(access, "APPROVE")
                self.assertEqual(reply["status"], "granted")
                self.assertNotIn("result", reply)
            self.session.close()


class Commands(unittest.TestCase):
    def assert_chat_instructions(self, text):
        for phrase in ("Claude Code", "/oasi <goal>", "Codex", "$oasi <goal>",
                       "./oasi context", "./oasi submit", "Stop before application execution"):
            self.assertIn(phrase, text)

    def test_default_and_lab_chat_are_open_ended(self):
        root = exchange.HERE.parents[1]
        for options in ([], ["authority"], ["lab", "--chat"], ["run"]):
            result = subprocess.run([root / "oasi", *options, "--help"], cwd=root,
                                    text=True, capture_output=True, check=True)
            if options:
                self.assertIn("--project", result.stdout)
            self.assertNotIn("--case", result.stdout)
            if options == ["run"]:
                self.assertIn("restricted Codex CLI", result.stdout)
                self.assertNotIn("/oasi <goal>", result.stdout)
            else:
                self.assert_chat_instructions(result.stdout)

    def test_chat_prompt_respects_project_policy(self):
        for review in (False, True):
            with patch("builtins.print") as output:
                authority.ready(review)
            text = "\n".join(call.args[0] for call in output.call_args_list)
            self.assert_chat_instructions(text)
            self.assertIn("subject.grants", text)
            self.assertEqual("Use OASI for project reads." in text, review)
            self.assertEqual("ordinary tools" in text, not review)
