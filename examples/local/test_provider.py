"""Provider and trial tests. All network and credential inputs are synthetic."""
import json
from pathlib import Path
import socket
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import codex
import host
import provider


ORIGIN = "https://api.example.test"
ARGS = dict(path="/v1/items?region=test", select=["items", "0", "ready"], auth="token")
TOKEN = "fixture-only-canary"


class Offline(unittest.TestCase):
    def stub(self, name, **kwargs):
        stub = patch(name, **kwargs)
        self.addCleanup(stub.stop)
        return stub.start()

    def setUp(self):
        self.lookup = self.stub("socket.getaddrinfo", side_effect=AssertionError("unexpected DNS"))
        self.socket = self.stub("socket.socket")
        self.prompt = self.stub("getpass.getpass", return_value=TOKEN)
        self.console = self.stub("builtins.print")

    def response(self, body, status=200):
        self.stub("provider._connect")
        conn = self.stub("http.client.HTTPConnection").return_value
        response = conn.getresponse.return_value
        response.status = status
        response.length = 0
        response.read.return_value = body
        response.getheader.return_value = "identity"
        response.headers.get_content_type.return_value = "application/json"
        return conn


class Provider(Offline):
    def test_origins_paths_and_selectors(self):
        for origin in ("http://example.test", "https://127.0.0.1", "https://a@b.test",
                       ORIGIN + "/", ORIGIN + ":444", ORIGIN + "#x", ORIGIN + "?param=1"):
            with self.subTest(origin=origin), self.assertRaises(ValueError):
                provider.validate(origin, ARGS)
        for path in ("//other.test", "/../admin", "/./admin", "/%2e%2e/file", "/x#y",
                     "/\r\nHost:x", "/x?token=abc", "/x?API_KEY=abc", "/x?signature=abc"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                provider.validate(ORIGIN, dict(ARGS, path=path))
        for fields in ([], "", ["*"], [".."], ["a.b"], [1], ["x"] * 11):
            with self.subTest(select=fields), self.assertRaises(ValueError):
                provider.validate(ORIGIN, dict(ARGS, select=fields))
        provider.validate(ORIGIN, dict(path="/docs", select=[], auth="public"))

    def test_only_exact_trusted_origin_and_header_can_prompt(self):
        bearer = dict(ARGS, auth="http.bearer")
        for origin, scheme in ((None, "Bearer"), (ORIGIN + ".other.test", "Bearer"),
                               (ORIGIN, "Host")):
            with self.assertRaises(ValueError):
                provider.prepare(ORIGIN, bearer, origin, scheme)
        # "token" identifies the trial operation, never an executable method.
        with self.assertRaises(ValueError):
            provider.prepare(ORIGIN, ARGS, ORIGIN, "Bearer")
        self.prompt.assert_not_called()
        for token in ("", " leading", "x\r\nInjected: yes", "é"):
            self.prompt.return_value = token
            with self.assertRaises(ValueError):
                provider.prepare(ORIGIN, bearer, ORIGIN, "Bearer")
        self.lookup.assert_not_called()

    def test_fixed_get_projects_one_scalar_without_echoing_credential(self):
        conn = self.response(b'{"items":[{"ready":true,"other":"private"}]}')
        for scheme in ("Bearer", "X-Auth-Token"):
            method = "http.bearer" if scheme == "Bearer" else "http.api_key"
            read = provider.prepare(ORIGIN, dict(ARGS, auth=method), ORIGIN, scheme)
            self.assertIs(read(), True)
            auth = {"Authorization": "Bearer " + TOKEN} if scheme == "Bearer" else {scheme: TOKEN}
            conn.request.assert_called_once_with("GET", ARGS["path"],
                                                 headers={"Accept": "application/json", **auth})
            conn.close.assert_called_once()
            conn.reset_mock()
        self.assertNotIn(TOKEN, str(self.console.call_args_list))

    def test_redirects_and_unshareable_responses_are_terminal(self):
        conn = self.response(b"")
        response = conn.getresponse.return_value
        for status, body in [(302, b""), (307, b""), (200, b'{"a":1,"a":2}'),
                             (200, b'{"a":[1]}'), (200, b'{"a":null}'),
                             (200, json.dumps({"a": "prefix " + TOKEN}).encode()),
                             (200, b"z" * (provider.LIMIT + 1))]:
            response.status = status
            response.read.return_value = body
            with self.assertRaises(ValueError) as error:
                provider.prepare(ORIGIN, dict(ARGS, auth="http.bearer", select=["a"]), ORIGIN, "Bearer")
            self.assertNotIn(TOKEN, str(error.exception))
            self.assertNotIn(TOKEN, str(self.console.call_args_list))
            conn.request.assert_called_once()
            if status != 200:
                response.read.assert_not_called()
            conn.close.assert_called_once()
            conn.reset_mock()

    def test_public_document_uses_no_token(self):
        conn = self.response(b"<style>css</style><p>Documentation</p><script>hidden</script>")
        conn.getresponse.return_value.headers.get_content_type.return_value = "text/html"
        args = dict(path="/docs", select=[], auth="public")
        self.assertEqual(provider.prepare(ORIGIN, args, ORIGIN, "Bearer")(), "Documentation")
        self.prompt.assert_not_called()
        self.assertEqual(set(conn.request.call_args.kwargs["headers"]), {"Accept"})

    def test_mixed_dns_answers_rejected_before_connection(self):
        for address in ("127.0.0.1", "10.0.0.5", "169.254.169.254", "::1", "fe80::1",
                        "::ffff:127.0.0.1", "224.0.0.1"):
            self.lookup.side_effect = [[record("8.8.8.8"), record(address)]]
            with self.subTest(address=address), self.assertRaises(ValueError):
                provider._connect("api.example.test")
            self.socket.assert_not_called()

    def test_checked_ip_is_pinned_and_original_hostname_verified(self):
        self.lookup.side_effect = [[record("8.8.8.8")], [record("127.0.0.1")]]
        tls = self.stub("ssl.create_default_context").return_value
        hostname = "api.example.test"
        self.assertIs(provider._connect(hostname), tls.wrap_socket.return_value)
        self.lookup.assert_called_once_with(hostname, 443, type=socket.SOCK_STREAM)
        sock = self.socket.return_value.__enter__.return_value
        sock.connect.assert_called_once_with(("8.8.8.8", 443))
        tls.wrap_socket.assert_called_once_with(sock, server_hostname=hostname)


def record(address):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    return family, socket.SOCK_STREAM, 6, "", (address, 443)


@unittest.skipUnless(host.BROKER.is_file(), "Build the broker example first")
class ProviderTrial(Offline):
    def setUp(self):
        super().setUp()
        authority = host.parse((codex.HERE / "authority.json").read_text())
        config = SimpleNamespace(project=Path("fixture"), lab=False, wire=False,
                                 token_origin=ORIGIN, header="Bearer", authority=authority)
        self.trial = codex.Trial(config)
        self.input = self.stub("builtins.input", side_effect=AssertionError("unexpected prompt"))

    def request(self, action="get", evidence="excerpt", params=None, service=ORIGIN):
        if params is None:
            params = dict(ARGS, deployment="acme-1")
        permission = dict(resource=service, action=action, constraints=dict(max_uses=1, scope=params))
        method = dict(profile=host.PROFILE, parameters=params, requires=[permission])
        if params.get("auth") == "token":
            method["authentication"] = dict(method="http.bearer")
        integration = dict(capability=action, method=method, source="inferred", evidence=[evidence], files=[])
        return dict(version="draft-01", kind="request", id=self.trial.next, revision=1,
                    service=service, phase="build", goal="Find a documented field", integration=integration)

    def test_no_cited_shared_deployment_and_no_manual_snapshot(self):
        prepare = self.stub("provider.prepare", side_effect=AssertionError("unexpected GET"))
        self.trial.evidence.update(excerpt="deployment acme-1", different="other service",
                                   partial="deployment acme-1-staging")
        for request in (self.request(evidence="goal"), self.request(evidence="different"),
                        self.request(evidence="partial"),
                        self.request(evidence="missing"), self.request(params=ARGS),
                        self.request(action="snapshot", service="urn:oasi:trial:manual"),
                        self.request(service="https://other.example.test")):
            request["id"] = self.trial.next
            result = self.trial.step(request)
            self.assertEqual(result["status"], "rejected")
            self.assertEqual(result["decisions"], [])
        self.input.assert_not_called()
        self.prompt.assert_not_called()
        prepare.assert_not_called()

    def test_denial_never_initiates_get_or_prompts_for_token(self):
        prepare = self.stub("provider.prepare", side_effect=AssertionError("unexpected GET"))
        self.trial.evidence["excerpt"] = "deployment acme-1"
        self.input.side_effect = [""]
        result = self.trial.step(self.request())
        self.assertEqual([d["status"] for d in result["decisions"]], ["pending", "denied"])
        prepare.assert_not_called()
        self.lookup.assert_not_called()
        self.prompt.assert_not_called()

    def test_report_trial_does_not_infer_or_switch_authentication(self):
        self.trial.evidence["excerpt"] = "deployment acme-1"
        self.assertEqual(self.trial.context()["token_authentication"], {"method": "http.bearer"})
        for declaration in (None, dict(method="http.api_key", header="X-Auth-Token")):
            request = self.request()
            method = request["integration"]["method"]
            if declaration:
                method["authentication"] = declaration
            else:
                del method["authentication"]
            self.assertEqual(self.trial.handle(json.dumps(request))["status"], "rejected")
        self.input.assert_not_called()
        self.prompt.assert_not_called()
        self.lookup.assert_not_called()

    def test_operator_can_withhold_preview_after_verified_read(self):
        self.trial.evidence["excerpt"] = "deployment acme-1"
        self.input.side_effect = ["APPROVE", ""]
        self.response(b'{"items":[{"ready":"withheld-field"}]}')
        result = self.trial.step(self.request())
        self.assertEqual(result["status"], "withheld")
        self.assertIsNone(result["result"])
        self.assertNotIn("withheld-field", json.dumps(result))
        self.assertNotIn(result["id"], self.trial.evidence)

    def test_only_project_excerpt_then_reviewed_scalar(self):
        self.stub("project.read", return_value="deployment acme-1")
        self.input.side_effect = ["APPROVE", "SHARE", "APPROVE", "SHARE"]
        excerpt = self.trial.step(self.request("excerpt", "goal",
                                 dict(path="main.tf", start=1, lines=1), host.PROJECT))
        self.assertEqual(excerpt["status"], "granted")
        self.response(b'{"items":[{"ready":true,"other":"private-field"}]}')
        result = self.trial.step(self.request(evidence=excerpt["id"]))
        self.assertEqual(result["status"], "granted")
        self.assertIs(result["result"], True)
        self.assertEqual(self.input.call_count, 4)
        for private in (TOKEN, "private-field"):
            self.assertNotIn(private, json.dumps(result))
            self.assertNotIn(private, str(self.console.call_args_list))


if __name__ == "__main__":
    unittest.main()
