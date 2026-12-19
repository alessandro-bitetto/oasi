"""Private host and client, using the real Rust broker with a test operator."""
from copy import deepcopy
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import authority
import channel
import exchange
import trust

ROOT = exchange.HERE.parents[1]


@unittest.skipUnless(exchange.BROKER.is_file(), "Build the broker example first")
class LocalHost(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        home = patch.dict(os.environ, HOME=temp.name)
        home.start()
        self.addCleanup(home.stop)
        self.directory = Path(temp.name) / ".oasi"
        printer = patch("builtins.print")
        self.output = printer.start()
        self.addCleanup(printer.stop)
        self.expiry = str(int(time.time()) + 50)
        self.start()

    def start(self, *args):
        with patch("sys.argv", ["./oasi", "authority", *args]):
            config = authority.options()
        config.authority = exchange.parse((exchange.HERE / "authority.json").read_text())
        self.session = authority.Session(config)
        self.addCleanup(self.session.close)

    def plan(self, phase="use"):
        request = exchange.parse((ROOT / "conformance" / f"plan-{phase}.json").read_text())
        request.update(subject=self.session.subject_id, id=self.session.next)
        request["integration"]["evidence"] = ["goal"]
        request["integration"]["method"]["parameters"]["ttl_seconds"] = 60
        return request

    def send(self, request, *answers):
        with patch("builtins.input", side_effect=answers) as prompt:
            reply = self.session.handle(json.dumps(request))
        self.assertEqual(prompt.call_count, len(answers))
        return reply

    def grant(self, *, save=True, phase="use"):
        reply = self.send(self.plan(phase), "ADMIT", "APPROVE+SAVE" if save else "APPROVE",
                          "provider-audit", "1", "http.bearer", self.expiry)
        self.assertEqual(reply.get("status"), "granted", reply)
        return reply

    def record(self, kind):
        [path] = self.directory.glob(kind + "-*.json")
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        return path

    def close(self):
        with patch("builtins.input", return_value="REMOVED"):
            self.session.close()

    def discover(self, account="a", phase="use"):
        return self.session.handle("discover " + json.dumps(dict(
            service="urn:example:service", account=account, phase=phase)))["authorities"]


class Admission(LocalHost):
    def test_refusal_precedes_disclosure_and_cannot_be_turned_into_approval(self):
        request = self.plan()
        reply = self.send(request, "APPROVE")
        self.assertEqual(reply["error"], "admission_refused")
        self.assertEqual(reply["decisions"], [])
        self.assertNotIn(request["goal"], str(self.output.call_args_list))
        self.assertFalse(list(self.directory.glob("*.json")))
        self.assertEqual(self.send(self.plan())["error"], "refused")

    def test_new_id_principal_goal_or_constraints_cannot_bypass_denial(self):
        self.assertEqual(self.send(self.plan(), "ADMIT", "")["status"], "denied")
        retry = self.plan()
        retry["goal"] = "Different label"
        retry["integration"]["method"]["parameters"]["principal"] = "copy"
        retry["integration"]["method"]["requires"][0]["constraints"] = {}
        self.assertEqual(self.send(retry)["error"], "refused")
        self.assertFalse(self.session.subject()["grants"])

    def test_private_discovery_does_not_transfer_admission_or_grants(self):
        self.assertFalse(self.discover())
        previous = self.session.subject_id
        self.grant()
        self.close()
        self.assertFalse(list(self.directory.glob("admission-*")))
        self.start("--registered-only")
        self.assertNotEqual(previous, self.session.subject_id)
        [candidate] = self.discover()
        self.assertEqual(set(candidate), {"version", "kind", "authority", "phase", "service",
                                          "account", "approval", "provisioning"})
        self.assertFalse(self.discover(account="another"))
        self.assertFalse(self.discover(phase="build"))
        self.assertFalse(self.session.subject()["grants"])
        for field in ("authority", "mandate", "admission"):
            request = self.plan()
            request[field] = candidate
            self.assertEqual(self.send(request)["error"], "invalid_proposal")
        request = self.plan()
        request["integration"]["method"]["requires"][0]["constraints"] = {"admin": True}
        self.assertEqual(self.send(request)["error"], "delegation_required")
        self.assertEqual(self.send(self.plan(), "")["error"], "admission_refused")

    def test_missing_expired_or_ambiguous_mandate_fails_closed(self):
        self.grant()
        self.close()
        path = self.record("mandate")
        current = trust._load(path)
        other = dict(current, id=trust._id("mandate"))
        trust._save(other)
        self.start("--registered-only")
        self.assertEqual(self.send(self.plan())["error"], "ambiguous_mandate")
        trust._path(other["id"]).unlink()
        path.unlink()
        trust._save(dict(current, expires_at=1))
        self.assertEqual(self.send(self.plan())["error"], "delegation_required")
        self.assertFalse(self.discover())
        path.unlink()
        self.assertEqual(self.send(self.plan())["error"], "delegation_required")

    def test_registered_only_cannot_route_around_review_through_a_local_example(self):
        for option in ("--review-project", "--local-bindings"):
            with patch("sys.stderr"), self.assertRaises(SystemExit):
                self.start("--registered-only", option)

    def test_large_valid_mandate_stays_readable_and_cannot_be_overwritten(self):
        request = self.plan()
        request["integration"]["method"]["requires"][0]["constraints"] = {"ids": list(range(22000))}
        reply = self.send(request, "ADMIT", "APPROVE+SAVE", "audit", "1", "http.bearer", self.expiry)
        self.assertEqual(reply["status"], "granted")
        self.close()
        mandate = trust._load(self.record("mandate"))
        with self.assertRaises(FileExistsError):
            trust._save(dict(mandate, expires_at=1))
        self.assertTrue(self.discover())

    def test_revocation_during_admission_or_review_does_not_reopen_first_use(self):
        for when in ("ADMIT", "APPROVE"):
            with self.subTest(when=when):
                self.start()
                self.grant()
                self.close()
                path = self.record("mandate")
                self.start()
                self.output.reset_mock()
                request = self.plan()

                def respond(prompt):
                    action = "ADMIT" if "ADMIT" in prompt else "APPROVE"
                    if action == when:
                        path.unlink()
                    return action

                with patch("builtins.input", side_effect=respond):
                    reply = self.session.handle(json.dumps(request))
                self.assertEqual(reply["error"], "trust_inactive")
                self.assertFalse(reply["decisions"])
                if when == "ADMIT":
                    self.assertNotIn(request["goal"], str(self.output.call_args_list))
                self.assertFalse(list(self.directory.glob("*.json")))

    def test_revoke_live_mandate_or_admission_retires_dependent_lease(self):
        for kind in ("admission", "mandate"):
            with self.subTest(kind=kind):
                self.start()
                reply = self.grant()
                request, lease = self.session.grants[reply["id"]]
                self.assertTrue(lease.active)
                identifier = trust._load(self.record(kind))["id"]
                with (patch("sys.argv", ["trust", "revoke", identifier]),
                      patch("sys.stdin.isatty", return_value=True),
                      patch("sys.stdout.isatty", return_value=True),
                      patch("builtins.input", side_effect=["REVOKE", "REMOVED"])):
                    trust.main()
                    self.assertFalse(self.session.subject()["grants"])
                self.assertFalse(lease.active)
                with self.assertRaises(ValueError):
                    lease.use(lease.handle, self.session.subject_id, request)
                self.assertEqual(bool(self.discover()), kind == "admission")
                self.assertFalse(list(self.directory.glob("revoke-*.json")))

    def test_withdrawing_one_admission_preserves_an_independent_live_grant(self):
        first = self.grant()["id"]
        second = self.grant(save=False)["id"]
        trust._path(self.session.trust.active[second].admission["id"]).unlink()
        with patch("builtins.input", return_value="REMOVED") as prompts:
            context = self.session.handle("context")
            [remaining] = context["subject"]["grants"]
            self.assertEqual(remaining["id"], first)
            self.assertEqual(list(self.session.trust.active), [first])
            prompts.assert_called_once()
            self.session.close()

    def test_cleanup_can_invalidate_an_earlier_grant_in_the_same_context_read(self):
        first = self.grant()["id"]
        second = self.grant(save=False)["id"]
        admissions = {key: trust._path(binding.admission["id"])
                      for key, binding in self.session.trust.active.items()}
        admissions[second].unlink()

        def cleanup(prompt):
            # While the operator removes the second grant, the first is withdrawn.
            admissions[first].unlink(missing_ok=True)
            return "REMOVED"

        with patch("builtins.input", side_effect=cleanup) as prompts:
            context = self.session.handle("context")
        self.assertEqual(context["subject"]["grants"], [])
        self.assertEqual(prompts.call_count, 2)
        self.assertFalse(self.session.trust.active)
        self.assertFalse(list(self.directory.glob("revoke-*.json")))
        self.assertTrue(self.discover())

    def test_withdrawal_during_provisioning_fails_and_cleans_up(self):
        steps = iter(["ADMIT", "APPROVE", "record", "REMOVED"])

        def respond(prompt):
            answer = next(steps)
            if answer == "record":
                self.record("admission").unlink()
            return answer

        with patch("builtins.input", side_effect=respond):
            reply = self.session.handle(json.dumps(self.plan()))
        self.assertEqual([d["status"] for d in reply["decisions"]],
                         ["pending", "approved", "provisioning", "failed"])
        self.assertFalse(list(self.directory.glob("*.json")))
        self.assertFalse(self.session.subject()["grants"])

    def test_withdrawn_mandate_cannot_issue_a_failure_during_provisioning(self):
        steps = iter(["ADMIT", "APPROVE+SAVE", "audit", "REMOVED"])

        def respond(prompt):
            answer = next(steps)
            if answer == "audit":
                self.record("mandate").unlink()
            return answer

        with patch("builtins.input", side_effect=respond):
            reply = self.session.handle(json.dumps(self.plan()))
        self.assertEqual([d["status"] for d in reply["decisions"]],
                         ["pending", "approved", "provisioning"])
        self.assertEqual(reply["error"], "binding_unavailable")
        self.assertIsNone(reply["next"])
        self.assertFalse(list(self.directory.glob("*.json")))
        self.assertFalse(self.session.trust.active)
        self.assertFalse(self.session.subject()["grants"])

    def test_withdrawal_before_grant_delivery_keeps_unconfirmed_recovery(self):
        parse = exchange.parse

        def withdraw_on_grant(wire):
            message = parse(wire)
            if message.get("status") == "granted":
                self.record("mandate").unlink()
            return message

        with patch("exchange.parse", side_effect=withdraw_on_grant):
            reply = self.send(self.plan(), "ADMIT", "APPROVE+SAVE", "audit", "1", "http.bearer", self.expiry, "")
        self.assertEqual([d["status"] for d in reply["decisions"]],
                         ["pending", "approved", "provisioning", "verified"])
        self.assertEqual(reply["error"], "binding_unavailable")
        self.assertNotIn("handle", json.dumps(reply))
        self.assertFalse(self.session.subject()["grants"])
        self.assertFalse(self.session.trust.active)
        self.assertFalse(list(self.directory.glob("admission-*.json")))
        recovery = json.loads(self.record("revoke").read_text())
        self.assertEqual((recovery["id"], recovery["change"]), (reply["id"], "audit"))

    def test_record_replacement_invalidates_manifest_and_build_redemption(self):
        reply = self.grant(phase="build")
        path = self.record("mandate")
        saved = trust._load(path)
        altered = deepcopy(saved)
        altered["permissions"][0]["action"] = "changed"
        path.unlink()
        trust._save(altered)
        with patch("builtins.input", side_effect=["REMOVED"]) as prompt:
            response = self.session.handle("evidence " + reply["id"])
        prompt.assert_called_once()
        self.assertNotIn("result", response)
        self.assertFalse(self.session.discovery)
        self.assertNotIn(reply["id"], self.session.evidence)

    def test_withdrawing_admission_during_preview_prevents_disclosure(self):
        reply = self.grant(phase="build", save=False)
        answers = iter(["1", "http.bearer", self.expiry, '{"field":42}', "REMOVED", "SHARE"])

        def respond(prompt):
            answer = next(answers)
            if answer == "SHARE":
                self.record("admission").unlink()
            return answer

        with patch("builtins.input", side_effect=respond):
            response = self.session.handle("evidence " + reply["id"])
        self.assertEqual(response["error"], "trust_inactive")
        self.assertNotIn("result", response)
        self.assertNotIn(reply["id"], self.session.evidence)
        self.assertFalse(self.session.trust.active)
        self.assertFalse(list(self.directory.glob("*.json")))

    def test_cli_mandate_discovery_and_fresh_admission_across_host_sessions(self):
        self.grant()
        self.close()
        self.start("--registered-only")
        ready, stop = threading.Event(), threading.Event()

        def run(*args, raw=""):
            proc = subprocess.run([ROOT / "oasi", *args], input=raw, capture_output=True,
                                  text=True, timeout=5, check=True)
            return json.loads(proc.stdout.strip().splitlines()[-1] if args == ("context",) else proc.stdout)

        server = threading.Thread(target=channel.serve, args=(self.session.handle, ready.set, stop.is_set),
                                  kwargs={"sweep": self.session.sweep})
        server.start()
        try:
            self.assertTrue(ready.wait(3))
            ctx = run("context")
            self.assertEqual(ctx["subject"]["grants"], [])
            self.assertTrue(ctx["trust"]["registered_only"])
            query = run("context", "--discover", "urn:example:service", "a", "use")
            self.assertEqual(query["authorities"], self.discover())
            request = self.plan()
            self.assertEqual(request["id"], ctx["next"])
            with patch("builtins.input", side_effect=["ADMIT", "APPROVE", "record", "1", "http.bearer", self.expiry]):
                reply = run("submit", raw=json.dumps(request))
            self.assertEqual(reply["status"], "granted")
            self.assertEqual(run("subject")["grants"][0]["id"], request["id"])
            self.assertNotIn("admission", json.dumps(reply))
            self.close()
        finally:
            stop.set()
            server.join(3)
            self.assertFalse(server.is_alive())
