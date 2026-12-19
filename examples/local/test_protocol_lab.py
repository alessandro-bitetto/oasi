"""One protocol exchange with the real Rust broker and an independent local service."""
import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import exchange
import probe
import protocol_lab


@unittest.skipUnless(exchange.BROKER.is_file(), "Build the broker example first")
class ProtocolLab(unittest.TestCase):
    def setUp(self):
        printer = patch("builtins.print")
        self.output = printer.start()
        self.addCleanup(printer.stop)

    def start(self, case="grant", use_probe=False):
        trial = protocol_lab.Trial(SimpleNamespace(
            authority=exchange.parse((exchange.HERE / "authority.json").read_text()),
            case=case, wire=True, probe=use_probe))
        self.addCleanup(trial.close)
        return trial

    def request(self, trial):
        # Resolve solely from what the chat client receives.
        ctx = trial.handle("context")
        self.assertEqual(set(ctx), {"next", "goal", "service.openapi.json", "instructions"})
        doc = ctx["service.openapi.json"]
        origin = doc["servers"][0]["url"]
        candidates = []
        for path, operation in doc["paths"].items():
            get = operation["get"]
            if get["summary"].split(" at ")[1] in ctx["goal"]:
                schema = get["responses"]["200"]["content"]["application/json"]["schema"]
                for field, info in schema["properties"].items():
                    if info["description"] in ctx["goal"]:
                        candidates.append((path, field))
        [(path, field)] = candidates
        requires = [dict(resource=origin + path, action="read", constraints=dict(field=field, max_uses=1))]
        method = dict(profile="urn:oasi:example:local-scalar:v1", requires=requires,
                      parameters=dict(verb="GET", path=path, field=field))
        return dict(version="draft-01", kind="request", id=ctx["next"], revision=1,
                    service=origin, goal=ctx["goal"], phase="use",
                    integration=dict(source="inferred", capability="read-field", files=[],
                                     evidence=["service.openapi.json"], method=method))

    def submit(self, trial, choice="APPROVE"):
        with patch("builtins.input", return_value=choice) as prompt:
            reply = trial.handle(json.dumps(self.request(trial)))
        prompt.assert_called_once()
        self.assertIsNone(reply["next"])
        self.assertNotIn("result", reply)
        return reply

    def test_return_unspent_grant_and_stop_without_application_or_completion(self):
        t = self.start()
        request = self.request(t)
        with patch.object(t.service, "use", side_effect=AssertionError):
            result = self.submit(t)
            self.assertEqual([d["status"] for d in result["decisions"]],
                             ["pending", "approved", "provisioning", "verified", "granted"])
            grant = result["decisions"][-1]["grant"]
            self.assertEqual(grant["permissions"], request["integration"]["method"]["requires"])
            self.assertEqual(grant["handle"], t.lease.handle)
            self.assertTrue(t.lease.active and t.passed)
            self.assertEqual((t.service.active, t.service.uses), (1, 0))
            self.assertEqual(t.handle(json.dumps(request))["status"], "rejected")
            self.assertIsNone(t.handle("context")["next"])
            t.close()
            self.assertEqual(t.service.active, 0)

    def test_denial_never_installs_or_probes(self):
        t = self.start("deny")
        with patch.object(t.service, "install", side_effect=AssertionError):
            result = self.submit(t, "")
        self.assertEqual([d["status"] for d in result["decisions"]], ["pending", "denied"])
        self.assertTrue(t.passed)
        self.assertEqual((t.service.active, t.service.uses), (0, 0))

    def test_negative_case_needs_actual_excess_then_removal(self):
        t = self.start("excess")
        result = self.submit(t)
        self.assertEqual([d["status"] for d in result["decisions"]],
                         ["pending", "approved", "provisioning", "failed"])
        self.assertTrue(t.passed)
        self.assertEqual(len(t.observed), 2)
        self.assertFalse(any("grant" in d for d in result["decisions"]))
        self.assertEqual((t.service.active, t.service.uses), (0, 0))
        t = self.start("excess")
        with patch.object(t.service, "inspect", side_effect=ValueError("unavailable")):
            self.assertEqual(self.submit(t)["status"], "failed")
        self.assertFalse(t.passed)
        self.assertEqual((t.service.active, t.service.uses), (0, 0))

    def test_cannot_inject_application_steps_decisions_or_prior_requests(self):
        old = self.request(self.start())
        t = self.start()
        with patch("builtins.input", side_effect=AssertionError):
            for raw in ('{"kind":"script"}', '{"kind":"done"}', '{"action":"approve"}',
                        '{"kind":"decision","status":"granted"}', json.dumps(old)):
                self.assertEqual(t.handle(raw), {"status": "rejected", "next": t.key})
        self.assertFalse(t.closed)
        self.assertEqual(t.service.active, 0)

    def test_changed_goal_phase_target_or_rights_never_reach_approval(self):
        for part in ("goal", "phase", "path", "field", "evidence", "extra", "type", "authentication"):
            with self.subTest(part=part), patch("builtins.input", side_effect=AssertionError):
                t = self.start()
                req = self.request(t)
                integration = req["integration"]
                method = integration["method"]
                if part in ("goal", "phase"):
                    req[part] = "build"
                elif part in ("path", "field"):
                    method["parameters"][part] = "/other"
                elif part == "evidence":
                    integration["evidence"] = ["other"]
                elif part == "extra":
                    method["requires"][0]["constraints"]["extra"] = True
                elif part == "authentication":
                    method["authentication"] = {"method": "http.bearer"}
                else:
                    method["requires"][0]["constraints"]["max_uses"] = True
                self.assertEqual(t.handle(json.dumps(req))["status"], "rejected")
                self.assertFalse(t.passed)
                self.assertEqual((t.service.active, t.service.uses), (0, 0))

    def test_probe_consumes_only_after_the_verdict(self):
        t = self.start(use_probe=True)
        self.assertEqual(self.submit(t)["status"], "granted")
        self.assertTrue(t.passed)
        self.assertEqual(t.service.uses, 0)
        self.assertTrue(probe.check_read(t.lease, exchange.SUBJECT, t.request, t.service))
        self.assertEqual((t.service.active, t.service.uses), (0, 1))

    def test_probe_failure_cannot_change_grant_decision(self):
        t = self.start(use_probe=True)
        with patch.object(t.service, "use", return_value={t.scenario.field: {"extra": 1}}):
            reply = self.submit(t)
            self.assertFalse(probe.check_read(t.lease, exchange.SUBJECT, t.request, t.service))
        self.assertTrue(t.passed)
        self.assertEqual(reply["decisions"][-1]["status"], "granted")
        self.assertEqual(t.service.active, 0)
