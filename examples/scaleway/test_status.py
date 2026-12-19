"""Offline checks for the operator's read-only probe."""

import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from email.message import Message
from unittest.mock import patch

import status

PROJECT = "11111111-1111-4111-8111-111111111111"
INSTANCE = "22222222-2222-4222-8222-222222222222"
ARGS = ["--project", PROJECT, "--region", "fr-par", "--instance", INSTANCE]
BODY = dict(project_id=PROJECT, id=INSTANCE, region="fr-par", status="ready", name="private")


class ProbeTests(unittest.TestCase):
    def setUp(self):
        def mock(path, **kwargs):
            patcher = patch(path, **kwargs)
            self.addCleanup(patcher.stop)
            return patcher.start()

        self.connect = mock("status.http.client.HTTPSConnection")
        self.tty = mock("status.sys.stdin.isatty", return_value=True)
        self.prompt = mock("status.getpass.getpass", return_value="synthetic-key")
        response = self.connect.return_value.getresponse.return_value
        response.status = 200
        response.headers = Message()
        response.headers["Content-Type"] = "application/json; charset=utf-8"
        response.length = 0
        response.read.return_value = json.dumps(BODY).encode()
        self.response = response

    def check_cli(self, expected=1):
        output, error = io.StringIO(), io.StringIO()
        with redirect_stdout(output), redirect_stderr(error):
            self.assertEqual(status.main(ARGS), expected)
        self.assertEqual(output.getvalue(), "" if expected else "ready\n")
        self.assertNotIn("synthetic-key", error.getvalue())
        self.assertNotIn("private", error.getvalue())

    def test_exactly_one_pinned_read(self):
        self.check_cli(0)
        self.assertEqual(self.connect.call_args.args, ("api.scaleway.com",))
        self.assertTrue(self.connect.call_args.kwargs["context"].check_hostname)
        self.connect.return_value.request.assert_called_once_with(
            "GET", f"/rdb/v1/regions/fr-par/instances/{INSTANCE}",
            headers={"X-Auth-Token": "synthetic-key", "Accept": "application/json"},
        )
        self.connect.return_value.close.assert_called_once()

    def test_target_and_status(self):
        for field in ("region", "project_id", "id", "status"):
            with self.subTest(field=field):
                self.response.read.return_value = json.dumps({**BODY, field: "private"}).encode()
                self.check_cli()

    def test_malformed_and_oversized(self):
        for raw in (b"{", b"[]", b" " * (status.MAX_BODY + 1),
                    b'{"status":"error",' + json.dumps(BODY).encode()[1:]):
            self.response.read.return_value = raw
            self.check_cli()

    def test_redirect_is_never_followed(self):
        self.response.status = 302
        self.response.headers["Location"] = "https://other.example"
        self.check_cli()
        self.connect.assert_called_once()
        self.connect.return_value.request.assert_called_once()
        self.response.read.assert_not_called()

    def test_denial_and_wrong_content_type(self):
        self.response.status = 403
        self.check_cli()
        self.response.status = 200
        self.response.headers.replace_header("Content-Type", "text/html")
        self.check_cli()
        self.response.read.assert_not_called()

    def test_no_sensitive_error_details(self):
        self.connect.side_effect = OSError("private synthetic-key")
        self.check_cli()

    def test_no_fallback_key(self):
        self.tty.return_value = False
        self.check_cli()
        self.prompt.assert_not_called()
        self.tty.return_value = True
        self.prompt.side_effect = status.getpass.GetPassWarning("cannot hide input")
        self.check_cli()
        self.connect.assert_not_called()
