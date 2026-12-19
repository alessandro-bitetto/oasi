"""Use OASI_TEST_DOCKER=1 to run the local, networkless canary test."""
import hashlib
import json
import os
import unittest
from unittest.mock import patch

if __package__:
    from . import subject_check
else:
    import subject_check


def fixture():
    permission = dict(resource="urn:example:fixture", action="read",
                      constraints={"text": "Résumé 🏝️ ; process.exit(77) //"})
    grant = dict(id="trial-1", service="urn:example:provider", account="test-account",
                 principal="test-principal", authentication=dict(method="http.bearer"),
                 permissions=[permission], expires_at=2000000000)
    return dict(id="urn:oasi:subject:test", grants=[grant])


def reply(manifest):
    data = json.dumps(manifest, separators=(",", ":")).encode()
    return dict(id=manifest["id"], grant_ids=[g["id"] for g in manifest["grants"]],
                digest=hashlib.sha256(data).hexdigest(),
                empty_env=True, no_user_mounts=True, no_agent_sockets=True,
                loopback_only=True, read_only=True, unprivileged=True)


class SubjectCheck(unittest.TestCase):
    def test_only_fixed_script_with_data_on_stdin(self):
        manifest = fixture()
        empty = dict(id=manifest["id"], grants=[])
        with patch.object(subject_check.isolated, "run_script",
                          side_effect=[json.dumps(reply(m)) for m in (manifest, empty)]) as run:
            result = subject_check.check(manifest)
            self.assertEqual(subject_check.check(empty)["grant_ids"], [])
        self.assertEqual(run.call_args_list[0].args[0], run.call_args_list[1].args[0])
        self.assertEqual(run.call_args_list[0].args[1], manifest)
        self.assertNotIn("process.exit(77)", run.call_args_list[0].args[0])
        self.assertTrue(result["manifest_intact"])
        self.assertEqual(result["grant_ids"], ["trial-1"])
        self.assertNotIn("digest", result)
        self.assertNotIn("test-account", json.dumps(result))
        self.assertNotIn("process.exit", json.dumps(result))

    def test_malformed_manifest_never_starts_docker(self):
        manifest = fixture()
        grant = manifest["grants"][0]
        cases = [None, {}, dict(manifest, id="not a URI"), dict(manifest, script="anything"),
                 dict(manifest, grants=[grant, grant]), dict(manifest, grants=[None])]
        for update in ({"handle": "never"}, {"expires_at": True}, {"permissions": "wrong"},
                       {"authentication": None}, {"authentication": {"method": "other"}},
                       {"authentication": {"method": "http.bearer", "token": "never"}},
                       {"authentication": {"method": "http.api_key", "header": "Host"}},
                       {"service": "missing-scheme"}, {"permissions": [{"value": float("nan")}]}):
            cases.append(dict(manifest, grants=[dict(grant, **update)]))
        cases.append(dict(manifest, grants=[{k: v for k, v in grant.items() if k != "authentication"}]))
        with patch.object(subject_check.isolated, "run_script") as run:
            for case in cases:
                with self.assertRaises(ValueError):
                    subject_check.check(case)
            run.assert_not_called()

    def test_any_failed_check_or_modified_result_is_rejected(self):
        manifest = fixture()
        valid = reply(manifest)
        invalid = [dict(valid, digest="corrupt"), dict(valid, id="urn:other"),
                   dict(valid, grant_ids=[]), dict(valid, leaked="detail"), [],
                   dict(valid, empty_env=1)]
        invalid.extend(dict(valid, **{key: False}) for key, value in valid.items() if value is True)
        with patch.object(subject_check.isolated, "run_script") as run:
            for report in invalid:
                run.return_value = json.dumps(report)
                with self.assertRaises(ValueError):
                    subject_check.check(manifest)

    @unittest.skipUnless(os.environ.get("OASI_TEST_DOCKER") == "1", "local Docker opt-in")
    def test_isolated_container_does_not_inherit_host_canaries(self):
        canaries = dict(OASI_CANARY="test-only", SSH_AUTH_SOCK="/synthetic/socket",
                        AWS_ACCESS_KEY_ID="test-only", GOOGLE_APPLICATION_CREDENTIALS="/fake",
                        SCW_SECRET_KEY="test-only", PGHOST="example.invalid")
        manifest = fixture()
        with patch.dict(os.environ, canaries):
            result = subject_check.check(manifest)
        expected = reply(manifest)
        del expected["digest"]
        self.assertEqual(result, dict(expected, manifest_intact=True))


if __name__ == "__main__":
    unittest.main()
