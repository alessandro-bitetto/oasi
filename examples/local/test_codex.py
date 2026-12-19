"""Integration tests with the real Rust broker and disposable local state."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import codex
import host
import planner


@unittest.skipUnless(host.BROKER.is_file(), "Build the broker example first")
class TrialTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.config = SimpleNamespace(project=root, postgres=None, lab=False, pg_service=None, token_origin=None, header="Bearer", output=root / "reports",
                                      wire=False, authority=host.parse((codex.HERE / "authority.json").read_text()))
        self.trial = codex.Trial(self.config)
        printer = patch("builtins.print")
        printer.start()
        self.addCleanup(printer.stop)

    def request(self, service=host.PROJECT, action="index", params=None):
        params = params or {}
        permission = dict(action=action, resource=service, constraints=dict(max_uses=1, scope=params))
        method = dict(profile=host.PROFILE, parameters=params, requires=[permission])
        integration = dict(capability=action, method=method, source="inferred", evidence=["goal"], files=[])
        return dict(version="draft-01", kind="request", id=self.trial.next, revision=1,
                    service=service, goal="Test the trial", integration=integration,
                    phase="build" if service == host.PROJECT else "use")

    def test_denial_and_invalid_packets_never_read(self):
        with patch("project.read") as read, patch("builtins.input", return_value="") as prompt:
            raw = json.dumps(self.request())
            self.assertEqual(self.trial.handle(raw + '\n{"action":"approve"}')["status"], "rejected")
            self.assertEqual(self.trial.handle('{"kind":"request","kind":"done"}')["status"], "rejected")
            denial = self.trial.handle(raw)
            self.assertEqual([d["status"] for d in denial["decisions"]], ["pending", "denied"])
            read.assert_not_called()
            prompt.assert_called_once()
            self.assertIsNone(denial["result"])
            self.assertIsNone(denial["next"])

    def test_scoped_read_and_replay(self):
        (self.config.project / "read.md").write_text("only line")
        raw = json.dumps(self.request())
        with patch("builtins.input", side_effect=["APPROVE", "SHARE"]):
            result = self.trial.handle(raw)
            self.assertEqual([d["status"] for d in result["decisions"]],
                             ["pending", "approved", "provisioning", "verified", "granted"])
            self.assertEqual(result["result"], "read.md")
            self.assertEqual(self.trial.handle(raw)["status"], "rejected")
            self.assertNotIn(result["id"], self.trial.results)

    def test_capped_project_search_preserves_text_and_reports_the_limit(self):
        (self.config.project / "read.md").write_text("target\n" * 51)
        with patch("builtins.input", side_effect=["APPROVE", "SHARE"]):
            result = self.trial.step(self.request(action="search", params={"text": "target"}))
        self.assertEqual(result["limits"], ["match_count"])
        self.assertEqual(result["result"].splitlines()[-1], "read.md:50")

    def test_invalid_scope_not_approved(self):
        req = self.request()
        req["integration"]["method"]["requires"][0]["constraints"]["max_uses"] = 2
        with patch("builtins.input", side_effect=AssertionError):
            self.assertEqual(self.trial.step(req)["status"], "rejected")

    def test_withheld_preview(self):
        with patch("builtins.input", side_effect=["APPROVE", ""]):
            self.assertIsNone(self.trial.step(self.request())["result"])

    def test_failed_installation_blocks_grant(self):
        self.config.project = None
        self.config.postgres = ["demo", "demo", "reader"]
        req = self.request(host.PG, "count", dict(schema="public",table="work",where=[]))
        with patch("postgres.prepare", side_effect=ValueError("offline")), \
                patch("builtins.input", return_value="APPROVE"):
            self.assertEqual(self.trial.step(req)["status"], "failed")

    def test_output_is_new_and_approved_once(self):
        self.trial.scripts["demo"] = dict(source="1", stdout="report")
        args = dict(script="demo", part="stdout", name="result.txt")
        with patch("builtins.input", return_value="APPROVE"):
            def save():
                return self.trial.step(self.request(host.OUTPUT, "create", args))["status"]
            self.assertEqual(save(), "granted")
            out = self.config.output / "result.txt"
            self.assertEqual(out.read_text(), "report")
            self.trial.scripts["demo"]["stdout"] = "replacement"
            self.assertEqual(save(), "execution_error")
            self.assertEqual(out.read_text(), "report")


@unittest.skipUnless(sys.platform == "darwin", "macOS isolation profile")
class Sandbox(unittest.TestCase):
    def test_denies_outside_canary(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t).resolve()
            work = root / "inside"
            work.mkdir()
            cmd = planner.sandbox(work, "/bin/cat", root / "login")
            for folder, expected in ((work, True), (root, False)):
                path = folder / "canary"
                path.write_text("test")
                result = subprocess.run([*cmd, path], capture_output=True)
                self.assertEqual(result.returncode == 0, expected)
                self.assertEqual(result.stdout, b"test" if expected else b"")
