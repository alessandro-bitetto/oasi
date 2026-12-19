"""Offline checks for authenticated metadata reads, with synthetic inputs only."""
import base64
from contextlib import suppress
import getpass
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import provider
from test_provider import Offline, ORIGIN, TOKEN, record


def query(method):
    return dict(path="/metadata", select=["id"], auth=method)


MTLS = "tls.client_certificate"
FILES = dict(cert_file="fixture.crt", key_file="fixture.key")


class AuthenticatedRead(Offline):
    def test_exact_origin_required_for_every_method_before_any_input(self):
        for method, header, files in (
            ("http.api_key", "X-API-Key", {}),
            ("http.bearer", "Bearer", {}),
            ("http.basic", None, {}),
            (MTLS, None, FILES),
        ):
            for trusted in (None, ORIGIN + ".other.test"):
                with self.subTest(method=method, trusted=trusted), self.assertRaises(ValueError):
                    provider.prepare(ORIGIN, query(method), trusted, header, **files)
        self.prompt.assert_not_called()
        self.lookup.assert_not_called()
        self.socket.assert_not_called()

    def test_unsupported_or_mixed_methods_never_fall_back(self):
        connect = self.stub("provider._connect")
        for method, header, files in (
            ("ssh.public_key", None, {}),
            ("http.other", "Bearer", {}),
            ("http.api_key", "Host", {}),
            ("http.api_key", "Authorization", {}),
            ("http.api_key", "Bearer", {}),
            ("http.api_key", "X-API-Key\r\nHost", {}),
            ("http.api_key", None, {}),
            ("http.bearer", "X-Auth-Token", {}),
            ("http.basic", "Bearer", {}),
            ("http.basic", None, FILES),
            ("public", None, FILES),
            (MTLS, "X-API-Key", FILES),
            (MTLS, None, dict(cert_file="fixture.crt")),
            (MTLS, None, dict(key_file="fixture.key")),
        ):
            with self.subTest(method=method, header=header, files=files), self.assertRaises(ValueError):
                provider.prepare(ORIGIN, query(method), ORIGIN, header, **files)
        self.prompt.assert_not_called()
        connect.assert_not_called()

    def test_no_agent_header_or_secret_and_no_full_private_document(self):
        for method in provider.HTTPS_METHODS:
            for change in (dict(header="X-API-Key"), dict(password=TOKEN),
                           dict(path="/metadata?apiKey=" + TOKEN), dict(select=[])):
                with self.subTest(method=method, change=change), self.assertRaises(ValueError):
                    provider.validate(ORIGIN, dict(query(method), **change), methods=provider.HTTPS_METHODS)
            # Existing local profiles must opt in explicitly to any new method.
            with self.assertRaises(ValueError):
                provider.validate(ORIGIN, query(method))

    def test_header_allowlist_sends_only_the_selected_header(self):
        conn = self.response(b'{"id":42}')
        for header in ("X-Auth-Token", "X-API-Key", "Api-Key"):
            with self.subTest(header=header):
                self.assertEqual(provider.prepare(ORIGIN, query("http.api_key"), ORIGIN, header)(), 42)
                conn.request.assert_called_once_with("GET", "/metadata",
                                                     headers={"Accept": "application/json", header: TOKEN})
                conn.reset_mock()
        self.assertNotIn(TOKEN, str(self.console.call_args_list))

    def test_padded_bearer_is_transmitted_verbatim(self):
        conn = self.response(b'{"id":42}')
        self.prompt.return_value = "abc.DEF012-_~+/=="
        provider.prepare(ORIGIN, query("http.bearer"), ORIGIN, "Bearer")
        self.assertEqual(conn.request.call_args.kwargs["headers"]["Authorization"],
                         "Bearer " + self.prompt.return_value)

    def test_malformed_or_unavailable_credentials_stop_before_connecting(self):
        connect = self.stub("provider._connect")
        for method, header, inputs in (
            ("http.api_key", "Api-Key", [" " + TOKEN]),
            ("http.api_key", "Api-Key", [TOKEN + "\r\nHost: other.test"]),
            ("http.bearer", "Bearer", [""]),
            ("http.bearer", "Bearer", ["Bearer " + TOKEN]),
            ("http.bearer", "Bearer", ["a=b"]),
            ("http.bearer", "Bearer", ["a,b"]),
            ("http.bearer", "Bearer", ["a" * 8193]),
            ("http.basic", None, ["bad:username"]),
            ("http.basic", None, ["reader", ""]),
            ("http.basic", None, ["reader", TOKEN + "\x00"]),
            ("http.basic", None, ["reader", "é"]),
            ("http.basic", None, ["reader", EOFError(TOKEN)]),
            ("http.bearer", "Bearer", [getpass.GetPassWarning(TOKEN)]),
        ):
            self.prompt.side_effect = inputs
            with self.subTest(method=method), self.assertRaises(ValueError) as error:
                provider.prepare(ORIGIN, query(method), ORIGIN, header)
            self.assertNotIn(TOKEN, str(error.exception))
        self.assertNotIn(TOKEN, str(self.console.call_args_list))
        connect.assert_not_called()

    def test_echoed_credentials_block_release_and_never_appear_in_errors(self):
        conn = self.response(b"")
        encoded = base64.b64encode(("reader:" + TOKEN).encode()).decode()
        for method, header, inputs, echoed in (
            ("http.api_key", "X-API-Key", [TOKEN], TOKEN),
            ("http.bearer", "Bearer", [TOKEN], "Bearer " + TOKEN),
            ("http.basic", None, ["reader", TOKEN], "reader"),
            ("http.basic", None, ["reader", TOKEN], TOKEN),
            ("http.basic", None, ["reader", TOKEN], encoded),
        ):
            self.prompt.side_effect = inputs
            conn.getresponse.return_value.read.return_value = json.dumps({"id": "echo " + echoed}).encode()
            with self.subTest(method=method), self.assertRaises(ValueError) as error:
                provider.prepare(ORIGIN, query(method), ORIGIN, header)
            for value in (TOKEN, encoded):
                self.assertNotIn(value, str(error.exception))
                self.assertNotIn(value, str(self.console.call_args_list))
            conn.close.assert_called_once()
            conn.reset_mock()

    def test_only_tcp_connection_failure_allows_another_address(self):
        self.lookup.side_effect = None
        self.lookup.return_value = [record("8.8.8.8"), record("8.8.4.4")]
        tls = self.stub("ssl.create_default_context").return_value
        sock = self.socket.return_value.__enter__.return_value
        sock.connect.side_effect = [OSError(), None]
        self.assertIs(provider._connect("api.example.test"), tls.wrap_socket.return_value)
        self.assertEqual(sock.connect.call_count, 2)
        tls.wrap_socket.assert_called_once()
        sock.connect.side_effect = None
        tls.wrap_socket.reset_mock()
        tls.wrap_socket.side_effect = ConnectionResetError()
        with self.assertRaises(OSError):
            provider._connect("api.example.test")
        tls.wrap_socket.assert_called_once()

    def test_expiry_prevents_prompt_or_stops_get_after_preparation(self):
        conn = self.response(b'{"id":42}')
        check = Mock(side_effect=ValueError("expired"))
        with self.assertRaises(ValueError):
            provider.prepare(ORIGIN, query("http.basic"), ORIGIN, None, before_request=check)
        self.prompt.assert_not_called()
        check.side_effect = [None, ValueError("expired")]
        with self.assertRaises(ValueError):
            provider.prepare(ORIGIN, query("http.bearer"), ORIGIN, "Bearer", before_request=check)
        self.prompt.assert_called_once()
        conn.request.assert_not_called()


class KeyFile(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.path = Path(root.name) / "fixture.key"
        self.path.write_bytes(b"synthetic key")
        self.path.chmod(0o600)

    def test_private_regular_file_only(self):
        for mode in (0o400, 0o600):
            self.path.chmod(mode)
            self.assertEqual(provider.read_private_key(self.path), b"synthetic key")
        with patch("os.getuid", return_value=os.getuid() + 1), self.assertRaises(ValueError):
            provider.read_private_key(self.path)
        self.path.chmod(0o640)
        with self.assertRaises(ValueError):
            provider.read_private_key(self.path)

    def test_public_key_material_may_be_readable_but_not_writable_by_others(self):
        self.path.chmod(0o644)
        with provider.open_key_file(self.path, private=False, limit=64) as key:
            self.assertEqual(key.read(), b"synthetic key")
        for mode in (0o664, 0o646):
            self.path.chmod(mode)
            with self.assertRaises(ValueError), provider.open_key_file(self.path, private=False, limit=64):
                self.fail("unsafe public key file")

    def test_bad_file_type_cannot_leak_an_open_descriptor(self):
        # fdopen itself can reject directories, before a surrounding with
        # statement enters. The descriptor must still be closed.
        fd = os.open(self.path.parent, os.O_RDONLY)
        try:
            with patch("os.open", return_value=fd), self.assertRaises(ValueError):
                provider.read_private_key(self.path.parent)
            with self.assertRaises(OSError):
                os.fstat(fd)
        finally:
            with suppress(OSError):
                os.close(fd)

    def test_rejects_symlink_special_files_and_unusable_sizes(self):
        link = self.path.with_name("link")
        link.symlink_to(self.path)
        for path in (link, self.path.parent, os.devnull, self.path.with_name("missing")):
            with self.subTest(path=path), self.assertRaises(ValueError) as error:
                provider.read_private_key(path)
            self.assertNotIn(str(path), str(error.exception))
        for size in (0, 65537):
            self.path.write_bytes(b"x" * size)
            with self.assertRaises(ValueError):
                provider.read_private_key(self.path)
