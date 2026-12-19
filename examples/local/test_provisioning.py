"""Private terminal and broker tests. No provider, credentials or application required."""
import json
import os
from pathlib import Path
import secrets
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

import authority
import instruction_bundle
import bindings
import exchange
import manual
import provisioning


@unittest.skipUnless(exchange.BROKER.is_file(), "Build the broker example first")
class Plans(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        home = patch.dict(os.environ, HOME=str(self.root))
        home.start()
        self.addCleanup(home.stop)
        self.target = dict(service="urn:test:" + secrets.token_hex(8), account="account-1", principal="actor-7")
        self.expiry = str(int(time.time()) + 240)
        printer = patch("builtins.print")
        self.output = printer.start()
        self.addCleanup(printer.stop)

    def start(self, *args):
        with patch("sys.argv", ["./oasi", "authority", "--project", str(self.root), "--wire", *args]):
            config = authority.options()
        config.authority = exchange.parse((exchange.HERE / "authority.json").read_text())
        self.session = authority.Session(config)
        self.addCleanup(self.session.close)
        return self.session.handle("context")

    def proposal(self, phase="use"):
        # Service, native vocabulary and scope arrive from the caller alone.
        def step(name, where, instruction, expected):
            return dict(operation=name + "." + secrets.token_hex(4),
                        parameters={"account": self.target["account"]}, reference="policy guide, section 1",
                        manual=dict(where=where, instruction=instruction, expected=expected))
        plan = dict(
            review=[step("check", "Amministrazione", "Controlla la delega.", "La delega è valida.")],
            apply=[step("assign", "Identità dedicate", "Assegna il ruolo.", "Compare il nuovo incarico.")],
            verify=[step("effective", "Accessi effettivi", "Verifica l’ambito.", "Un solo permesso.")],
            revoke=[step("release", "Concessioni", "Rimuovi l’incarico.", "Nessun diritto residuo.")])
        if phase == "build":
            plan["inspect"] = step("describe", "Inventario", "Leggi solo l’ID.", "È visibile un solo ID.")
        return dict(self.target, id=self.session.next, phase=phase, ttl_seconds=300,
                    authentication=dict(method="http.bearer"),
                    goal="Check the resource identified by permitted evidence",
                    permissions=[dict(resource="urn:test:resource:one", action="right." + secrets.token_hex(4),
                                      constraints=dict(prefix="a/"))],
                    evidence=["goal", "local"], plan=plan)

    def send(self, item, *responses):
        return self.packet(json.dumps(item), *responses)

    def packet(self, raw, *responses):
        with patch("builtins.input", side_effect=responses) as prompt:
            reply = self.session.handle(raw)
        self.assertEqual(prompt.call_count, len(responses))
        self.assertNotIn("Codex", str(prompt.call_args_list))
        return reply

    def records(self):
        return list((self.root / ".oasi").glob("revoke-*.json"))

    def test_default_does_not_propose_a_provider_or_review_a_generic_task(self):
        ctx = self.start()
        self.assertEqual(ctx["targets"], [])
        self.assertEqual(ctx["approval"], {"mode": "manual"})
        self.assertEqual(ctx["provisioning"]["mode"], "manual")
        self.assertEqual(ctx["provisioning"]["language"], "it")
        self.assertEqual(ctx["project_access"], "existing")
        for hint in ("postgres", "metrics", "libpq", "recurring", "urn:oasi:trial:", "--provider"):
            self.assertNotIn(hint, json.dumps(ctx).lower())
        params = dict(interval_seconds=60, columns=["numbackends"])
        method = dict(profile=bindings.RECURRING, parameters=params,
                      requires=bindings.permissions(bindings.PG, "metrics", params, None))
        item = dict(kind="request", version="draft-01", id=ctx["next"], revision=1,
                    service=bindings.PG, phase="use", goal="Monitor the deployed service",
                    integration=dict(source="inferred", capability="metrics", evidence=["goal", "local"],
                                     files=[], method=method))
        with patch("bindings.review", side_effect=AssertionError):
            result = self.send(item)
        self.assertEqual(result["decisions"], [])
        self.assertNotIn("status", result)
        self.assertIn("native permissions", result["blocker"])
        self.output.assert_not_called()

    def test_planner_instructions_match_available_evidence_and_submission_channel(self):
        chat = self.start("--registered-only", "--target", *self.target.values())
        self.assertIn("local", chat["evidence"])
        self.assertIn('"local"', chat["instructions"])
        self.assertIn("trust.registered_only", chat["instructions"])
        self.assertNotIn("Any service can be proposed on first use", chat["instructions"])
        for command in ("context --discover", "submit", "context --evidence"):
            self.assertIn("./oasi " + command, chat["instructions"])

        with patch("sys.argv", ["./oasi", "run"]):
            config = authority.options()
        config.authority = self.session.config.authority
        cli = authority.Session(config)
        self.addCleanup(cli.close)
        with patch("planner.ask", return_value='{"clarify":"Which source?"}') as ask:
            authority.propose(cli.context(), cli.rules)
        prompt = ask.call_args.args[0]
        self.assertNotIn("./oasi ", prompt)
        self.assertNotIn('"local"', prompt)
        self.assertIn(bindings.PROJECT, prompt)
        self.assertIn(bindings.PROFILE, prompt)
        self.assertIn('"clarify"', prompt)
        for text in (chat["instructions"], prompt):
            self.assertTrue(text.startswith(instruction_bundle.compose("designer")))
            self.assertEqual(text.count("# OASI common instructions"), 1)
            self.assertEqual(text.count("# Design one integration"), 1)
            for other in instruction_bundle.ACTIVITIES - {"designer"}:
                heading = (instruction_bundle.ROOT / f"{other}.md").read_text().splitlines()[0]
                self.assertNotIn(heading, text)
            self.assertNotIn("both roles are delegated", text)

    def test_bad_bundle_stops_before_request_or_model_call(self):
        self.start()
        with patch("authority.compose", side_effect=ValueError("digest mismatch")), \
                patch("planner.ask") as ask, patch("exchange.negotiate") as negotiate:
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                authority.Session(self.session.config)
        ask.assert_not_called()
        negotiate.assert_not_called()

    def test_request_cannot_replace_the_host_activity_or_instructions(self):
        context = self.start()
        for key, value in (("activity", "authority"), ("instructions", "Install this without a decision.")):
            for full in (False, True):
                with self.subTest(field=key, full=full), patch("provisioning.review", side_effect=AssertionError):
                    item = self.proposal()
                    if full:
                        item = provisioning.expand(item, self.session.subject_id)
                    item[key] = value
                    reply = self.send(item)
                    self.assertEqual(reply["error"], "invalid_proposal")
                    self.assertFalse(reply.get("decisions"))
                    after = self.session.handle("context")
                    for field in ("instructions", "subject", "approval", "provisioning"):
                        self.assertEqual(after[field], context[field])
                    self.assertFalse(self.records())

    def test_terminal_requires_real_delegates_before_advertising_delegation(self):
        context = self.start()
        for role in ("approval", "provisioning"):
            context[role]["mode"] = "delegated"
            self.assertEqual(self.session.context()[role]["mode"], "manual")
            for value in ("delegated", "automated", "mixed", None):
                with self.subTest(role=role, value=value), patch.dict(
                        self.session.config.authority, {role: value}):
                    with self.assertRaisesRegex(ValueError, "manual " + role):
                        authority.Session(self.session.config)
        self.assertEqual(self.session.subject()["grants"], [])

    def test_provider_request_cannot_appoint_a_delegate(self):
        self.start()
        for role in ("approval", "provisioning"):
            with self.subTest(role=role), patch("provisioning.review", side_effect=AssertionError):
                item = self.proposal()
                item[role] = "delegated"
                raw = provisioning.expand(self.proposal(), self.session.subject_id)
                raw[role] = {"mode": "delegated"}
                for proposal in (item, raw):
                    error = self.send(proposal)
                    self.assertEqual(error["error"], "invalid_proposal")
                    self.assertFalse(error.get("decisions"))
                    self.assertNotIn("status", error)
        self.assertFalse(self.session.grants)

    def preflight(self, item, *responses):
        with (patch("provider.prepare", side_effect=AssertionError),
              patch("provisioning._record", side_effect=AssertionError)):
            reply = self.send(item, *responses)
        self.assertEqual(reply["decisions"], [])
        self.assertNotIn("status", reply)
        self.assertFalse(self.session.discovery)
        self.assertFalse(self.session.grants)
        self.assertFalse(self.records())
        return reply

    def assert_manual_error(self, item, path):
        reply = self.preflight(item)
        self.assertEqual(reply["error"], "manual_instructions_required")
        self.assertIn(path, reply["blocker"])

    def test_manual_host_requires_review_and_guidance_for_every_step_in_both_formats(self):
        self.start()
        for full in (False, True):
            for name in ("no_manual_guidance", "missing_review", "empty_review",
                         "review", "apply", "verify", "inspect", "revoke"):
                with self.subTest(full=full, missing=name):
                    item = self.proposal("build")
                    plan = item["plan"]
                    path = "plan.review"
                    if name in ("no_manual_guidance", "missing_review"):
                        del plan["review"]
                        if name == "no_manual_guidance":
                            for phase_name, steps in plan.items():
                                step = steps if phase_name == "inspect" else steps[0]
                                del step["manual"]
                    elif name == "empty_review":
                        plan["review"] = []
                    elif name == "inspect":
                        del plan[name]["manual"]
                        path = "plan.inspect.manual"
                    else:
                        del plan[name][0]["manual"]
                        path = f"plan.{name}[0].manual"
                    if full:
                        item = provisioning.expand(item, self.session.subject_id)
                    self.assert_manual_error(item, path)

    def test_manual_fields_must_be_exact_printable_nonblank_single_lines(self):
        self.start()
        for field in ("where", "instruction", "expected"):
            for value in (Ellipsis, None, 1, "", "   ", "a\nb", "a\tb", "a\x1b[0m", "a\u202eb"):
                with self.subTest(field=field, value=value):
                    item = self.proposal("build")
                    manual = item["plan"]["inspect"]["manual"]
                    if value is Ellipsis:
                        del manual[field]
                    else:
                        manual[field] = value
                    self.assert_manual_error(item, f"plan.inspect.manual.{field}")
        item = self.proposal()
        steps = item["plan"]["apply"]
        steps.append(dict(steps[0], manual=dict(steps[0]["manual"], extra="unexpected")))
        self.assert_manual_error(item, "plan.apply[1].manual")

    def test_operator_sees_all_guidance_and_native_operations_before_deciding(self):
        self.start()
        self.session.config.wire = False
        item = self.proposal("build")
        plan = item["plan"]
        steps = [*plan["review"], *plan["apply"], *plan["verify"], plan["inspect"], *plan["revoke"]]
        for step in steps:
            step["parameters"]["marker"] = secrets.token_hex(8)

        def decide(prompt):
            if "ADMIT" in prompt:
                self.assertNotIn(item["goal"], str(self.output.call_args_list))
                return "ADMIT"
            text = "\n".join(" ".join(map(str, call.args)) for call in self.output.call_args_list)
            self.assertIn("CLARIFY", text + prompt)
            self.assertIn("http.bearer", text)
            self.assertNotIn("Codex", text + prompt)
            for step in steps:
                for field in (*step["manual"].values(), step["operation"], step["parameters"]["marker"],
                              step["reference"]):
                    self.assertIn(field, text)
                self.assertLess(text.index(step["manual"]["expected"]), text.index(step["operation"]))
                self.assertLess(text.index(step["operation"]), text.index(step["parameters"]["marker"]))
            return ""

        with patch("builtins.input", side_effect=decide) as prompt:
            reply = self.session.handle(json.dumps(item))
        self.assertEqual(prompt.call_count, 2)
        self.assertEqual(reply["status"], "denied")

    def test_instruction_only_steps_without_native_inputs_survive_review_and_cleanup(self):
        self.start()
        item = self.proposal("build")
        for part in item["plan"].values():
            for step in part if isinstance(part, list) else [part]:
                del step["parameters"]
        accepted = self.send(item, "ADMIT", "APPROVE", "record", "1", "http.bearer", self.expiry)
        self.assertEqual(accepted["status"], "granted")
        shared = self.packet("evidence " + item["id"], "1", "http.bearer", self.expiry, '42', "REMOVED", "SHARE")
        self.assertEqual(shared["result"], 42)
        self.assertFalse(self.records())

    def test_pinned_read_still_needs_exact_native_inputs(self):
        self.start("--token-origin", "https://api.example.test", "--header", "Bearer")
        item = self.proposal("build")
        item["plan"]["inspect"]["operation"] = "GET"
        del item["plan"]["inspect"]["parameters"]
        self.assertEqual(self.preflight(item)["error"], "invalid_proposal")

    def test_clarification_returns_feedback_without_deciding_or_provisioning(self):
        first = self.start()
        item = self.proposal()
        feedback = "In quale schermata si verifica l’identità dedicata?"
        reply = self.preflight(item, "ADMIT", "CLARIFY", feedback)
        self.assertEqual(reply["error"], "manual_clarification")
        self.assertIn(feedback, reply["blocker"])
        current = self.session.handle("context")
        self.assertEqual(first["subject"], current["subject"])
        self.assertEqual(current["subject"]["grants"], [])
        self.assertEqual(reply["next"], current["next"])
        self.assertNotEqual(first["next"], current["next"])
        self.assertEqual(self.send(item)["error"], "invalid_proposal")
        updated = dict(item, id=current["next"])
        updated["plan"]["verify"][0]["manual"]["where"] = "Accessi effettivi → Identità dedicate"
        denied = self.send(updated, "ADMIT", "")
        self.assertEqual([d["status"] for d in denied["decisions"]], ["pending", "denied"])
        self.assertEqual(denied["id"], current["next"])
        self.assertEqual(denied["decisions"][-1]["subject"], first["subject"]["id"])
        self.assertFalse(self.records())

    def test_autonomous_planner_can_correct_guidance_and_must_stop_at_denial(self):
        first = self.start()
        feedback = "Dove trovo l’elenco dei permessi effettivi?"
        ids = []

        def propose(prompt, rules):
            self.assertEqual(prompt["subject"], first["subject"])
            self.assertNotIn(prompt["next"], ids)
            ids.append(prompt["next"])
            item = self.proposal()
            history = prompt["history"]
            if not history:
                del item["plan"]["review"]
            elif len(history) == 1:
                self.assertIn("plan.review", history[-1]["correction"])
                self.assertNotIn("./oasi", history[-1]["correction"])
            else:
                self.assertEqual(len(history), 2)
                self.assertIn(feedback, history[-1]["correction"])
            return provisioning.expand(item, self.session.subject_id)

        with (patch("authority.propose", side_effect=propose),
              patch("builtins.input", side_effect=["ADMIT", "CLARIFY", feedback, "ADMIT", ""]) as prompt):
            self.assertEqual(authority.autonomous(self.session, "Inspect a resource"), 1)
        self.assertEqual(len(ids), 3)
        self.assertEqual(prompt.call_count, 5)
        self.assertEqual(self.session.subject(), first["subject"])
        self.assertFalse(self.records())

    def test_actor_context_and_access_do_not_enter_a_fresh_subject(self):
        with patch.dict(os.environ, SSH_AUTH_SOCK="/private/canary", CLOUD_PROFILE="admin-canary"):
            ctx = self.start("--target", *self.target.values())
            subject = self.session.handle("subject")
            self.assertEqual(subject, {"id": self.session.subject_id, "grants": []})
            self.assertNotEqual(ctx["actor"], subject["id"])
            self.assertEqual(ctx["subject"], subject)
            self.assertEqual(ctx["project_root"], str(self.root))
            self.assertNotIn(str(self.root), json.dumps(subject))
            self.assertNotIn("canary", json.dumps(ctx))
            self.assertIn("subject.grants", ctx["instructions"])
            self.assertNotIn("Use existing rights first", ctx["instructions"])
            self.assertFalse(self.session.grants)

    def test_cannot_rebind_the_request_to_the_actor_or_another_integration(self):
        ctx = self.start()
        other = authority.Session(self.session.config)
        self.addCleanup(other.close)
        self.assertNotEqual(ctx["subject"]["id"], other.subject_id)
        for new_subject in (ctx["actor"], other.subject_id, None, self.target["principal"]):
            result = self.send(dict(self.proposal(), subject=new_subject))
            self.assertEqual(result["error"], "subject_mismatch")
            self.assertEqual(result["decisions"], [])
            self.assertEqual(result["next"], ctx["next"])
        raw = provisioning.expand(self.proposal(), self.session.subject_id)
        del raw["subject"]
        self.assertEqual(self.send(raw)["error"], "invalid_proposal")

    def test_subject_manifest_is_scoped_immutable_and_pruned(self):
        first = self.start()
        other = authority.Session(self.session.config)
        self.addCleanup(other.close)
        item = self.proposal()
        item["subject"] = first["subject"]["id"]
        result = self.send(item, "ADMIT", "APPROVE", "private-change", "1", "http.bearer", self.expiry)
        self.assertEqual(result["status"], "granted")
        for d in result["decisions"]:
            self.assertEqual(d["subject"], self.session.subject_id)
        request, lease = self.session.grants[item["id"]]
        for wrong in (self.session.actor_id, other.subject_id, self.target["principal"], exchange.SUBJECT):
            with self.assertRaisesRegex(ValueError, "binding mismatch"):
                lease.use(lease.handle, wrong, request)
        expected = dict(id=item["id"], **self.target, expires_at=int(self.expiry),
                        permissions=item["permissions"], authentication=item["authentication"])
        manifest = self.session.handle("subject")
        self.assertEqual(manifest, dict(id=item["subject"], grants=[expected]))
        self.assertNotIn(lease.handle, json.dumps(manifest))
        self.assertEqual(other.subject()["grants"], [])
        manifest["grants"][0]["permissions"][0]["action"] = "admin"
        self.assertEqual(self.session.context()["subject"]["grants"], [expected])
        lease._clock = lambda: int(self.expiry)
        with patch("provisioning.time.time", return_value=int(self.expiry)):
            self.assertEqual(self.session.subject()["grants"], [])
        self.assertFalse(self.session.grants)

    def test_new_provider_build_and_use_without_an_adapter(self):
        self.start()
        build = self.proposal("build")
        first = self.send(build, "ADMIT", "APPROVE", "private-change-1", "1", "http.bearer", self.expiry)
        self.assertEqual(first["status"], "granted")
        self.assertEqual(first["decisions"][-1]["grant"]["expires_at"], int(self.expiry))
        self.assertNotIn("private-change-1", json.dumps(first))
        self.assertNotIn("result", first)
        self.assertNotIn(first["id"], self.session.context()["evidence"])
        [reminder] = self.records()
        self.assertEqual(reminder.stat().st_mode & 0o777, 0o600)
        self.assertEqual(json.loads(reminder.read_text())["revoke"], build["plan"]["revoke"])
        self.assertEqual(json.loads(reminder.read_text())["change"], "private-change-1")
        request, lease = self.session.discovery[first["id"]]
        self.assertEqual(self.session.subject()["grants"], [])
        for wrong in (exchange.SUBJECT, self.session.subject_id, self.target["principal"]):
            with self.assertRaisesRegex(ValueError, "binding mismatch"):
                lease.use(lease.handle, wrong, request)
        shared = self.packet("evidence " + first["id"], "1", "http.bearer", self.expiry,
                             '{"resource":"urn:test:object:42"}', "REMOVED", "SHARE")
        self.assertEqual(shared["status"], "shared")
        self.assertEqual(self.session.subject(), {"id": self.session.subject_id, "grants": []})
        self.assertIn(first["id"], self.session.context()["evidence"])
        self.assertFalse(reminder.exists())
        self.assertFalse(self.session.grants)
        self.assertNotIn("result", self.packet("evidence " + first["id"]))

        use = self.proposal()
        use["permissions"][0]["resource"] = shared["result"]["resource"]
        use["evidence"].append(first["id"])
        self.assertNotEqual(first["id"], use["id"])
        second = self.send(use, "ADMIT", "APPROVE", "private-change-2", "1", "http.bearer", self.expiry)
        self.assertEqual([d["status"] for d in second["decisions"]],
                         ["pending", "approved", "provisioning", "verified", "granted"])
        self.assertEqual(second["decisions"][-1]["grant"]["permissions"], use["permissions"])
        for payload in (first["decisions"][-1]["grant"], second["decisions"][-1]["grant"],
                        self.session.subject()):
            self.assertNotIn("manual", json.dumps(payload))
        self.assertNotIn("result", second)
        self.assertNotIn("result", self.packet("evidence " + use["id"]))
        with patch("builtins.input", side_effect=["REMOVED"]):
            self.session.close()
        self.assertFalse(self.records())

    def test_no_mandate_and_a_real_denial_are_different(self):
        self.start()
        missing = self.send(self.proposal(), "UNBOUND")
        self.assertEqual(missing["error"], "delegation_required")
        self.assertEqual(missing["decisions"], [])
        self.assertNotIn("status", missing)
        reply = self.send(provisioning.expand(self.proposal(), self.session.subject_id), "ADMIT", "")
        self.assertEqual([d["status"] for d in reply["decisions"]], ["pending", "denied"])
        self.assertFalse(self.records())

    def test_optional_target_restrictions_are_enforced_before_review(self):
        ctx = self.start("--target", *self.target.values())
        self.assertEqual(ctx["targets"], [self.target])
        for key in self.target:
            item = self.proposal()
            item[key] += "-other"
            self.assertEqual(self.send(item)["error"], "target_mismatch")
        self.assertEqual(self.send(self.proposal(), "ADMIT", "")["status"], "denied")

    def test_invalid_input_never_reaches_operator(self):
        self.start()
        for fields in (dict(phase="build"), dict(ttl_seconds=True), dict(ttl_seconds=86401),
                       dict(permissions=[]), dict(evidence=["unknown"]), dict(plan={}),
                       dict(permissions=[dict(action="get", resource="not-a-uri")]),
                       dict(provisioner="urn:test:other")):
            with self.subTest(fields=fields):
                self.assertEqual(self.send(dict(self.proposal(), **fields))["error"], "invalid_proposal")
        item = self.proposal("build")
        item["ttl_seconds"] = 901
        self.assertEqual(self.send(item)["error"], "invalid_proposal")
        for field in ("apply", "verify", "revoke"):
            item = self.proposal()
            del item["plan"][field]
            self.assertEqual(self.send(item)["error"], "invalid_proposal")
        item = self.proposal()
        item["plan"]["apply"][0]["script"] = "run"
        self.assertEqual(self.send(item)["error"], "invalid_proposal")
        old = provisioning.expand(self.proposal(), self.session.subject_id)
        old["integration"]["method"]["profile"] = "urn:oasi:provider:access:v1"
        self.assertEqual(self.send(old)["error"], "invalid_proposal")

    def test_plan_data_has_no_control_over_execution_or_terminal(self):
        self.start()
        item = self.proposal()
        path = self.root / "untrusted"
        item["plan"]["apply"][0]["operation"] = f"touch {path}\n\\u001b[0m"
        item["plan"]["apply"][0]["parameters"] = {"untrusted": "\x1b[31m"}
        result = self.send(item, "ADMIT", "")
        self.assertEqual(result["status"], "denied")
        self.assertFalse(path.exists())
        for call in self.output.call_args_list:
            self.assertNotIn("\x1b", " ".join(map(str, call.args)))

    def test_approval_without_verified_effective_scope_never_grants(self):
        self.start()
        for evidence in ([""], ["change", ""], ["change", "1 2"], ["change", "1", "http.bearer", ""],
                         ["change", "1", "http.bearer", "1000"], ["change", "1", "http.bearer", str(int(time.time()) + 3600)]):
            reply = self.send(self.proposal(), "ADMIT", "APPROVE", *evidence, "REMOVED")
            self.assertEqual(reply["status"], "failed")
            self.assertFalse(self.records())
        item = self.proposal()
        item["permissions"].append(dict(resource="urn:test:second", action="another"))
        result = self.send(item, "ADMIT", "APPROVE", "change", "1", "http.bearer", self.expiry, "REMOVED")
        self.assertEqual(result["status"], "failed")
        self.assertFalse(self.session.grants)

    def test_unconfirmed_cleanup_blocks_disclosure_and_preserves_reminder(self):
        self.start()
        first = self.send(self.proposal("build"), "ADMIT", "APPROVE", "grant", "1", "http.bearer", self.expiry)
        result = self.packet("evidence " + first["id"], "1", "http.bearer", self.expiry, '42', "")
        self.assertNotIn("result", result)
        self.assertEqual(result["error"], "inspection_unavailable")
        self.assertNotIn(first["id"], self.session.evidence)
        self.assertEqual(len(self.records()), 1)
        self.assertFalse(self.session.grants)

    def test_withheld_evidence_is_never_citable(self):
        self.start()
        first = self.send(self.proposal("build"), "ADMIT", "APPROVE", "grant", "1", "http.bearer", self.expiry)
        result = self.packet("evidence " + first["id"], "1", "http.bearer", self.expiry, '42', "REMOVED", "")
        self.assertEqual(result["status"], "withheld")
        self.assertNotIn(first["id"], self.session.evidence)
        self.assertFalse(self.records())

    def authenticated_plan(self, method="http.bearer", *options):
        ssh = method == "ssh.public_key"
        origin = ("ssh" if ssh else "https") + "://build.example.test"
        ctx = self.start("--target", *self.target.values(), "--auth-method", method,
                         "--auth-origin", origin, *options)
        route = ctx["inspection"]
        self.assertEqual(route["version"], "v1")
        self.assertEqual(route["authentication"]["method"], method)
        self.assertEqual(route["origin"], origin)
        self.assertEqual(route["operation"], "SFTP_READ" if ssh else "GET")
        self.assertEqual(ctx["runtime"], {"application_execution": False, "credential_delivery": False})
        self.assertNotIn("private-fixture", json.dumps(ctx))
        item = self.proposal("build")
        item["authentication"] = route["authentication"]
        item["plan"]["inspect"].update(
            operation=route["operation"],
            parameters=dict(origin=origin, path=route.get("path", "/info"), select=["revision"]))
        return item

    def test_https_profiles_bound_at_review_and_redeemed_once(self):
        for method, options, header in (
                ("http.api_key", ["--api-key-header", "X-Auth-Token"], "X-Auth-Token"),
                ("http.bearer", [], "Bearer"),
                ("http.basic", [], None),
                ("tls.client_certificate", ["--client-cert", "private-fixture.pem",
                                             "--identity-file", "private-fixture.key"], None)):
            with self.subTest(method=method), patch("provider.prepare", return_value=lambda: 42) as fetch:
                item = self.authenticated_plan(method, *options)
                observed = "http.api_key X-Auth-Token" if method == "http.api_key" else method
                reply = self.send(item, "ADMIT", "APPROVE", "record", "1", observed, self.expiry)
                self.assertEqual(reply["status"], "granted")
                fetch.assert_not_called()
                self.assertNotIn("private-fixture", self.records()[0].read_text())
                result = self.packet("evidence " + reply["id"], "1", observed, self.expiry, "REMOVED", "SHARE")
                self.assertEqual(result["result"], 42)
                self.assertFalse(self.records())
                self.assertIn("error", self.packet("evidence " + reply["id"]))
                fetch.assert_called_once()
                origin = "https://build.example.test"
                query = dict(path="/info", select=["revision"], auth=method)
                self.assertEqual(fetch.call_args.args, (origin, query, origin, header))
                self.assertTrue(callable(fetch.call_args.kwargs["before_request"]))
                self.assertEqual(fetch.call_args.kwargs["key_file"],
                                 "private-fixture.key" if method == "tls.client_certificate" else None)
                self.assertNotIn("private-fixture", str(self.output.call_args_list))

    def test_ssh_scope_and_principal_are_bound_by_operator(self):
        with patch.dict("sys.modules", paramiko=Mock()), patch("ssh_provider.read", return_value=7) as read:
            item = self.authenticated_plan("ssh.public_key", "--identity-file", "private-fixture.key",
                                           "--ssh-host-key", "private-fixture.pub", "--ssh-path", "/meta.json")
            args = item["plan"]["inspect"]["parameters"]
            self.assertEqual(args["path"], "/meta.json")
            args["path"] = "/other.json"
            self.assertEqual(self.send(item)["decisions"], [])
            args["path"] = "/meta.json"
            item["id"] = self.session.next
            reply = self.send(item, "ADMIT", "APPROVE", "record", "1", "ssh.public_key", self.expiry)
            read.assert_not_called()
            self.assertEqual(self.packet("evidence " + reply["id"], "1", "ssh.public_key", self.expiry,
                                         "REMOVED", "SHARE")["result"], 7)
            read.assert_called_once()
            self.assertEqual(read.call_args.args, ("ssh://build.example.test", "/meta.json", ["revision"]))
            self.assertEqual(read.call_args.kwargs["username"], self.target["principal"])
            self.assertEqual(read.call_args.kwargs["host_key_file"], "private-fixture.pub")
            self.assertEqual(read.call_args.kwargs["key_file"], "private-fixture.key")

    def test_no_downgrade_or_agent_selected_authentication(self):
        with patch("provider.prepare", side_effect=AssertionError), patch("ssh_provider.read", side_effect=AssertionError):
            item = self.authenticated_plan("http.api_key", "--api-key-header", "X-API-Key")
            step = item["plan"]["inspect"]
            original = step["parameters"]
            for change in (dict(origin="https://other.example.test"), dict(select=[]),
                           dict(authentication={"method": "http.bearer"}),
                           dict(authentication={"method": "http.api_key", "header": "X-Auth-Token"}),
                           dict(authentication={"method": "http.api_key", "header": "X-API-Key", "key": "x"}),
                           dict(authentication={"method": "arbitrary"}), dict(key_file="unexpected"),
                           dict(authentication=None), dict(path="/api?token=forbidden")):
                with self.subTest(change=change):
                    item["id"] = self.session.next
                    step["parameters"] = dict(original, **change)
                    self.assertEqual(self.send(item)["error"], "invalid_proposal")
            step["parameters"] = original
            for other in ({"method": "http.bearer"}, {"method": "http.api_key", "header": "X-Auth-Token"}):
                reply = self.send(dict(item, id=self.session.next, authentication=other))
                self.assertEqual(reply["error"], "invalid_proposal")
                self.assertFalse(reply["decisions"])
            for field in ("account", "principal", "service"):
                reply = self.send(dict(item, id=self.session.next, **{field: "urn:test:other"}))
                self.assertEqual(reply["error"], "target_mismatch")
            for operation in ("SFTP_READ", "POST", "manual"):
                item["id"] = self.session.next
                step["operation"] = operation
                self.assertEqual(self.send(item)["decisions"], [])
            step["operation"] = "GET"
            # Without a V1 binding an explicit authentication request must never become a manual read.
            self.start()
            item["id"] = self.session.next
            self.assertEqual(self.send(item)["decisions"], [])

    def test_build_identity_does_not_constrain_a_subsequent_use_plan(self):
        ctx = self.start("--auth-target", *self.target.values(), "--auth-origin",
                         "https://build.example.test", "--auth-method", "http.bearer")
        self.assertEqual(ctx["inspection"]["target"], self.target)
        self.assertEqual(ctx["targets"], [])
        item = self.proposal("build")
        item["plan"]["inspect"].update(operation="GET",
            parameters=dict(origin=ctx["inspection"]["origin"], path="/info", select=["id"]))
        with patch("provider.prepare", side_effect=AssertionError):
            for field in ("account", "principal", "service"):
                reply = self.send(dict(item, id=self.session.next, **{field: "urn:test:other"}))
                self.assertEqual(reply["decisions"], [])
            use = dict(self.proposal(), principal="runtime-reader")
            self.assertEqual(self.send(use, "ADMIT", "")["status"], "denied")

    def test_authentication_required_in_one_place_on_every_provider_plan(self):
        self.start()
        for phase in ("build", "use"):
            for full in (False, True):
                for value in (Ellipsis, None, "http.bearer", {}, {"method": "oauth2"},
                              {"method": "http.api_key"}, {"method": "http.bearer", "token": "forbidden"},
                              {"method": "http.bearer", "header": "Bearer"},
                              {"method": "http.api_key", "header": "Host"}):
                    with self.subTest(phase=phase, full=full, value=value):
                        item = self.proposal(phase)
                        if full:
                            item = provisioning.expand(item, self.session.subject_id)
                        owner = item["integration"]["method"] if full else item
                        if value is Ellipsis:
                            del owner["authentication"]
                        else:
                            owner["authentication"] = value
                        reply = self.send(item)
                        self.assertEqual(reply["error"], "invalid_proposal")
                        self.assertFalse(reply.get("decisions"))
        for name in ("review", "apply", "verify", "revoke", "inspect"):
            item = self.proposal("build")
            step = item["plan"][name] if name == "inspect" else item["plan"][name][0]
            step["parameters"]["nested"] = [dict(authentication=item["authentication"])]
            self.assertEqual(self.send(item)["error"], "invalid_proposal")
        self.assertFalse(self.records())

    def test_manual_observation_must_match_at_installation_and_redemption(self):
        self.start()
        for actual in ("", "http.bearer", "http.api_key", "http.api_key Api-Key"):
            item = self.proposal()
            item["authentication"] = dict(method="http.api_key", header="X-API-Key")
            reply = self.send(item, "ADMIT", "APPROVE", "record", "1", actual, "REMOVED")
            self.assertEqual(reply["status"], "failed")
            self.assertFalse(self.records())
        self.assertFalse(self.session.subject()["grants"])
        item = self.proposal("build")
        item["authentication"] = dict(method="http.basic")
        wire = provisioning.expand(item, self.session.subject_id)
        method = wire["integration"]["method"]
        self.assertEqual(method["authentication"], item["authentication"])
        self.assertNotIn("authentication", method["parameters"])
        reply = self.send(wire, "ADMIT", "APPROVE", "record", "1", "http.basic", self.expiry)
        self.assertEqual(reply["status"], "granted")
        self.assertEqual(json.loads(self.records()[0].read_text())["authentication"], item["authentication"])
        failed = self.packet("evidence " + reply["id"], "1", "http.bearer", "REMOVED")
        self.assertNotIn("result", failed)
        self.assertFalse(self.session.discovery)
        self.assertFalse(self.records())

    def test_only_the_selected_scalar_reaches_the_agent_or_evidence(self):
        item = self.authenticated_plan("http.api_key", "--api-key-header", "X-API-Key")
        secret = "fixture-" + secrets.token_hex(8)
        with patch("getpass.getpass", return_value=secret) as prompt, patch("provider._connect") as connect, \
                patch("http.client.HTTPConnection") as http:
            response = http.return_value.getresponse.return_value
            response.status, response.length = 200, 0
            response.getheader.return_value = "identity"
            response.headers.get_content_type.return_value = "application/json"
            response.read.return_value = json.dumps(dict(revision=17, ignored=secret)).encode()
            reply = self.send(item, "ADMIT", "APPROVE", "record", "1", "http.api_key X-API-Key", self.expiry)
            prompt.assert_not_called()
            connect.assert_not_called()
            shared = self.packet("evidence " + reply["id"], "1", "http.api_key X-API-Key", self.expiry, "REMOVED", "SHARE")
            self.assertEqual(shared["result"], 17)
            prompt.assert_called_once()
            connect.assert_called_once()
            http.return_value.request.assert_called_once_with(
                "GET", "/info", headers={"Accept": "application/json", "X-API-Key": secret})
            for visible in (reply, shared, self.session.context(), self.output.call_args_list):
                self.assertNotIn(secret, str(visible))

    def test_token_adapter_cannot_bypass_an_explicit_method(self):
        self.authenticated_plan("http.basic", "--local-bindings")
        with patch("builtins.input", side_effect=AssertionError), self.assertRaises(ValueError):
            bindings._metadata(self.session.config, "https://build.example.test",
                               dict(auth="token", path="/info", select=["id"]), dict(method="http.bearer"))

    def test_auth_failure_consumes_grant_and_cleans_up_without_manual_read(self):
        item = self.authenticated_plan()
        reply = self.send(item, "ADMIT", "APPROVE", "record", "1", "http.bearer", self.expiry)
        with patch("provider.prepare", side_effect=ValueError("private-fixture")):
            failed = self.packet("evidence " + reply["id"], "1", "http.bearer", self.expiry, "REMOVED")
        self.assertEqual(failed["error"], "inspection_unavailable")
        self.assertNotIn(reply["id"], self.session.evidence)
        self.assertNotIn("private-fixture", str(failed))
        self.assertFalse(self.records())
        self.assertFalse(self.session.discovery)

    def test_invalid_authentication_options_stop_before_startup(self):
        target = ["--target", *self.target.values()]
        origin = ["--auth-origin", "https://build.example.test"]
        bearer = ["--auth-method", "http.bearer", *origin]
        for flags in (origin, bearer, target + bearer + target,
                      ["--header", "Bearer"], ["--token-origin", origin[-1]],
                      target + bearer + ["--header", "Bearer"],
                      target + bearer + ["--token-origin", origin[-1]],
                      target + bearer + ["--identity-file", "x"],
                      target + origin + ["--auth-method", "http.api_key"],
                      target + origin + ["--auth-method", "http.api_key", "--api-key-header", "Host"],
                      target + origin + ["--auth-method", "tls.client_certificate", "--client-cert", "x"],
                      target + origin + ["--auth-method", "ssh.public_key"],
                      target + ["--auth-method", "http.bearer", "--auth-origin", "http://build.example.test"]):
            with self.subTest(flags=flags), patch("sys.stderr"), self.assertRaises(SystemExit):
                self.start(*flags)

    def test_optional_get_is_pinned_and_only_runs_at_inspection(self):
        origin = "https://api.example.test"
        ctx = self.start("--token-origin", origin, "--header", "Bearer")
        self.assertEqual(ctx["inspect_authentication"], {"method": "http.bearer"})
        item = self.proposal("build")
        step = item["plan"]["inspect"]
        step.update(operation="GET", parameters=dict(origin="https://other.example.test",
                                                    path="/inventory", select=["id"]))
        with patch("provider.prepare", return_value=lambda: 42) as fetch:
            self.assertEqual(self.send(item)["error"], "invalid_proposal")
            item["id"] = self.session.next
            step["parameters"]["origin"] = origin
            result = self.send(item, "ADMIT", "APPROVE", "record", "1", "http.bearer", self.expiry)
            fetch.assert_not_called()
            shared = self.packet("evidence " + result["id"], "1", "http.bearer", self.expiry, "REMOVED", "SHARE")
            self.assertEqual(shared["result"], 42)
            fetch.assert_called_once()
            self.assertEqual(fetch.call_args.args[2], origin)

    def test_token_origin_requires_the_bound_header_and_operation(self):
        origin = "https://api.example.test"
        ctx = self.start("--token-origin", origin, "--header", "X-API-Key")
        expected = dict(method="http.api_key", header="X-API-Key")
        self.assertEqual(ctx["inspect_authentication"], expected)
        item = self.proposal("build")
        step = item["plan"]["inspect"]
        step["parameters"] = dict(origin=origin, path="/info", select=["id"])
        for operation, declared in (("manual", expected), ("SFTP_READ", expected),
                                    ("GET", dict(method="http.bearer")),
                                    ("GET", dict(method="http.api_key", header="Api-Key"))):
            step["operation"] = operation
            denied = self.preflight(dict(item, id=self.session.next, authentication=declared))
            self.assertEqual(denied["error"], "invalid_proposal")
        item.update(id=self.session.next, authentication=expected)
        self.assertEqual(self.send(item, "ADMIT", "")["status"], "denied")

    def test_recheck_blocks_changed_scope_before_inspection(self):
        self.start()
        first = self.send(self.proposal("build"), "ADMIT", "APPROVE", "record", "1", "http.bearer", self.expiry)
        result = self.packet("evidence " + first["id"], "", "REMOVED")
        self.assertNotIn("result", result)
        self.assertFalse(self.records())

    def printed(self):
        return [" ".join(map(str, call.args)) for call in self.output.call_args_list]

    def test_operator_sees_each_proposed_command_on_one_line_with_its_placeholders(self):
        self.start()
        self.session.config.wire = False
        item = self.proposal()
        plan = item["plan"]
        plan["review"][0]["command"] = "exctl principal list name=" + secrets.token_hex(4)
        # Longer than any terminal width. Wrapping would put a line break into a pasted command.
        long = "exctl role assign principal-id=<PRINCIPAL_ID> expires-at=<DEADLINE> " + " ".join(
            f"rule.{n}=project-{secrets.token_hex(6)}" for n in range(12))
        plan["apply"][0]["command"] = long
        plan["apply"][0]["manual"]["instruction"] = (
            "Sostituisci <PRINCIPAL_ID> con l’ID restituito e <DEADLINE> con la scadenza mostrata.")
        shown = []

        def decide(prompt):
            if "ADMIT" in prompt:
                return "ADMIT"
            shown.extend(self.printed())
            return ""

        with patch("builtins.input", side_effect=decide):
            reply = self.session.handle(json.dumps(item))
        self.assertEqual(reply["status"], "denied")
        for command in (plan["review"][0]["command"], long):
            [line] = {line for line in shown if command in line}
            self.assertNotIn("\n", line)
            self.assertTrue(line.strip().startswith("Comando"))
        [replace] = {line for line in shown if "Sostituisci" in line and "prima di eseguire" in line}
        self.assertIn("<DEADLINE> <PRINCIPAL_ID>", " ".join(replace.split()))
        text = "\n".join(shown)
        self.assertIn("Leggi ogni comando proposto", text)
        self.assertNotIn("eseguire codice ricevuto", text)
        # A step without a command shows none, and nothing here runs one.
        self.assertEqual(sum("Comando" in line for line in shown), 2)
        self.assertNotIn("Garanzie che il servizio non dà", text)

    def test_invalid_commands_return_a_named_correction_before_review(self):
        self.start()
        vectors = json.loads((exchange.HERE.parents[1] / "conformance/vectors/command-lines.json").read_text())
        for line in vectors["accept"]:
            self.assertIsNone(manual.command_error(line, line), line)
        for line in vectors["reject"]:
            self.assertIsNotNone(manual.command_error(line, line), line)
        for full in (False, True):
            for command in ("exctl delete id=a; exctl delete id=b", "exctl key create > key.txt",
                            "exctl delete id=$ID", "", 1, None, ["exctl"]):
                with self.subTest(full=full, command=command):
                    item = self.proposal("build")
                    item["plan"]["inspect"]["command"] = command
                    if full:
                        item = provisioning.expand(item, self.session.subject_id)
                    self.assert_manual_error(item, "plan.inspect.command must be one program invocation")
            with self.subTest(full=full, missing="placeholder"):
                item = self.proposal()
                item["plan"]["revoke"][0]["command"] = "exctl principal delete id=<PRINCIPAL_ID>"
                if full:
                    item = provisioning.expand(item, self.session.subject_id)
                reply = self.preflight(item)
                self.assertEqual(reply["error"], "manual_instructions_required")
                self.assertIn("plan.revoke[0].command uses <PRINCIPAL_ID>", reply["blocker"])

    def hosted(self, **placed):
        item = self.proposal()
        item["enforcement"] = dict(dict(expiry="host", verification="host", removal="host"), **placed)
        for step in item["plan"]["verify"]:
            step["command"] = "excurl https://orders.example.test/customers/c/orders"
        return item

    def test_guarantees_left_to_the_host_are_shown_then_tested_and_end_at_the_deadline(self):
        self.start()
        self.session.config.wire = False
        item = self.hosted()
        before = int(time.time())
        seen = {}

        def decide(prompt):
            seen.setdefault(prompt, "\n".join(self.printed()))
            if "ADMIT" in prompt:
                return "ADMIT"
            if "APPROVE" in prompt:
                return "APPROVE"
            if "Metodo di autenticazione" in prompt:
                return "http.bearer"
            if "TESTED" in prompt:
                return "TESTED"
            return "record" if "audit" in prompt or "ID della modifica" in prompt else ""

        with patch("builtins.input", side_effect=decide) as prompt:
            reply = self.session.handle(json.dumps(item))
        self.assertEqual(prompt.call_count, 6)
        self.assertEqual([d["status"] for d in reply["decisions"]],
                         ["pending", "approved", "provisioning", "verified", "granted"])
        review = next(text for prompt, text in seen.items() if "APPROVE" in prompt)
        for label in ("Garanzie che il servizio non dà", "Scadenza", "Verifica", "Rimozione", "Custodia",
                      "Approvando accetti anche le garanzie"):
            self.assertIn(label, review)
        # Nothing at the service ends this access, so the grant ends with the approval.
        end = reply["decisions"][-1]["grant"]["expires_at"]
        self.assertTrue(before + 300 <= end <= int(time.time()) + 300)
        asked = "\n".join(seen)
        self.assertNotIn("Numeri dei permessi", asked)
        self.assertIn("Invio se non scade mai", asked)
        [reminder] = self.records()
        # The operator cannot confirm removal yet. The reminder survives shutdown.
        with patch("builtins.input", side_effect=[""]) as closing:
            with self.assertRaises(ValueError):
                self.session.close()
        self.assertIn("rimozione osservata e copia distrutta", closing.call_args.args[0])
        self.assertIn("Smetti subito di usare la credenziale", "\n".join(self.printed()))
        self.assertTrue(reminder.exists())

    def test_a_failed_probe_or_an_undeclared_one_never_grants(self):
        self.start()
        # The operator stops at a probe that behaved differently.
        reply = self.send(self.hosted(), "ADMIT", "APPROVE", "record", "", "REMOVED")
        self.assertEqual(reply["status"], "failed")
        # A provider expiry that already passed cannot be repaired by the host.
        reply = self.send(self.hosted(), "ADMIT", "APPROVE", "record", "TESTED", "http.bearer", "1000", "REMOVED")
        self.assertEqual(reply["status"], "failed")
        # Each guarantee stands alone. Expiry left with the service needs a native deadline.
        strict = self.hosted(expiry="service")
        reply = self.send(strict, "ADMIT", "APPROVE", "record", "TESTED", "http.bearer", "", "REMOVED")
        self.assertEqual(reply["status"], "failed")
        late = str(int(time.time()) + 3600)
        reply = self.send(self.hosted(expiry="service"), "ADMIT", "APPROVE", "record", "TESTED", "http.bearer", late, "REMOVED")
        self.assertEqual(reply["status"], "failed")
        # With a view of effective access the rows are still read back, and a later native expiry is capped.
        viewed = self.hosted(verification="service", removal="service")
        reply = self.send(viewed, "ADMIT", "APPROVE", "record", "1", "http.bearer", late)
        self.assertEqual(reply["status"], "granted")
        self.assertLessEqual(reply["decisions"][-1]["grant"]["expires_at"], int(time.time()) + 300)
        with patch("builtins.input", side_effect=["REMOVED"]) as closing:
            self.session.close()
        self.assertNotIn("copia distrutta", closing.call_args.args[0])
        self.assertIn("Il servizio non fa scadere da solo questo accesso", "\n".join(self.printed()))
        self.assertFalse(self.records())
        self.assertFalse(self.session.grants)

    def test_enforcement_must_be_complete_and_name_the_host(self):
        self.start()
        for full in (False, True):
            for declared in (dict(expiry="service", verification="service", removal="service"),
                             dict(expiry="host", verification="host"), dict(expiry="host"), {}, "host", None,
                             dict(expiry="host", verification="host", removal="operator")):
                with self.subTest(full=full, declared=declared):
                    item = self.proposal()
                    item["enforcement"] = declared
                    if full:
                        item = provisioning.expand(item, self.session.subject_id)
                    with patch("provisioning.review", side_effect=AssertionError):
                        reply = self.send(item)
                    self.assertEqual(reply["error"], "invalid_proposal")
                    self.assertFalse(reply.get("decisions"))
        self.assertFalse(self.records())

    def test_shutdown_attempts_every_release(self):
        self.start()
        other, broken = Mock(), Mock()
        broken.close.side_effect = ValueError()
        self.session.grants.update(first=(None, other), second=(None, broken))
        with self.assertRaisesRegex(ValueError, "second"):
            self.session.close()
        other.close.assert_called_once()
