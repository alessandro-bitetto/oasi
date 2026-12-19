"""Authenticated build reads over real, isolated HTTPS connections."""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler
from pathlib import Path
import shutil
import socket
from socketserver import TCPServer
import ssl
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

import provider


HOST = "metadata.example.invalid"
ORIGIN = "https://" + HOST
PATH = "/deployment"
MTLS = "tls.client_certificate"


def certificate(root, name, purpose):
    cert, key = root / (name + ".crt"), root / (name + ".key")
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-subj", "/CN=" + name, "-addext", "subjectAltName=DNS:" + name,
         "-addext", "extendedKeyUsage=" + purpose, "-keyout", key, "-out", cert],
        check=True, timeout=10, capture_output=True,
    )
    cert.chmod(0o644)
    key.chmod(0o600)
    return str(cert), str(key)


@unittest.skipUnless(shutil.which("openssl"), "Needs openssl")
class AuthenticatedHTTPS(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        root = Path(directory.name)
        cls.server_cert, cls.server_key = certificate(root, HOST, "serverAuth")
        cls.client_cert, cls.client_key = certificate(root, "reader.example.invalid", "clientAuth")

    @contextmanager
    def endpoint(self, *, mutual=False, redirect=False):
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(self.server_cert, self.server_key)
        self.started_tls = threading.Event()
        tls.set_servername_callback(lambda *_: self.started_tls.set())
        if mutual:
            tls.verify_mode = ssl.CERT_REQUIRED
            tls.load_verify_locations(cafile=self.client_cert)
        self.attempts, self.reads = [], []
        test = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                test.reads.append((self.path, self.headers, self.connection.getpeercert(binary_form=True)))
                body = b'{"revision":"r42","ignored":"unrequested"}'
                self.send_response(307 if redirect else 200)
                if redirect:
                    self.send_header("Location", ORIGIN + "/other")
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        class Server(TCPServer):
            def finish_request(self, request, address):
                test.attempts.append(address)
                request.settimeout(3)
                try:
                    with tls.wrap_socket(request, server_side=True) as conn:
                        super().finish_request(conn, address)
                except (ssl.SSLError, ConnectionResetError):
                    pass  # Some negative cases abort during the TLS handshake.

        # Replace only the public route and trust root. Exercise the real TLS
        # handshake, hostname checks, credential handling and HTTP framing.
        with Server(("127.0.0.1", 0), Handler) as server:
            route = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", server.server_address)]
            context = ssl.create_default_context(cafile=self.server_cert)
            worker = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
            worker.start()
            try:
                with patch("provider.public_addresses", return_value=route), \
                        patch("socket.getaddrinfo", side_effect=AssertionError("unexpected DNS")), \
                        patch("ssl.create_default_context", return_value=context):
                    yield
            finally:
                server.shutdown()
                worker.join()

    def read(self, auth, header=None, *, origin=ORIGIN, before_request=None):
        args = dict(auth=auth, path=PATH, select=["revision"])
        files = dict(cert_file=self.client_cert, key_file=self.client_key) if auth == MTLS else {}
        return provider.prepare(origin, args, origin, header, before_request=before_request, **files)()

    def test_only_the_selected_header_is_sent(self):
        for auth, header, inputs, authorization, api_key in (
            ("http.api_key", "X-API-Key", ["key-fixture"], None, "key-fixture"),
            ("http.bearer", "Bearer", ["token-fixture"], "Bearer token-fixture", None),
            ("http.basic", None, ["reader", "password"], "Basic cmVhZGVyOnBhc3N3b3Jk", None),
        ):
            with self.subTest(auth=auth), self.endpoint(), patch("getpass.getpass", side_effect=inputs):
                self.assertEqual(self.read(auth, header), "r42")
                [(path, headers, peer)] = self.reads
                self.assertEqual((path, headers["Host"], peer), (PATH, HOST, None))
                self.assertEqual(headers["Authorization"], authorization)
                self.assertEqual(headers["X-API-Key"], api_key)

    def test_mutual_tls_presents_exact_certificate_and_no_auth_header(self):
        with self.endpoint(mutual=True), patch("getpass.getpass", side_effect=AssertionError("prompt")):
            self.assertEqual(self.read(MTLS), "r42")
        [(path, headers, peer)] = self.reads
        self.assertEqual(path, PATH)
        self.assertEqual(peer, ssl.PEM_cert_to_DER_cert(Path(self.client_cert).read_text()))
        self.assertNotIn("Authorization", headers)
        self.assertNotIn("X-API-Key", headers)

    def test_server_hostname_mismatch_prevents_read(self):
        with self.endpoint(mutual=True), self.assertRaises(ValueError):
            self.read(MTLS, origin="https://other.example.invalid")
        self.assertEqual(len(self.attempts), 1)
        self.assertFalse(self.reads)

    def test_mismatched_private_key_stops_before_connection(self):
        with self.endpoint(mutual=True), patch.object(self, "client_key", self.server_key), \
                self.assertRaises(ValueError) as error:
            self.read(MTLS)
        self.assertNotIn(self.server_key, str(error.exception))
        self.assertFalse(self.attempts)

    def test_bearer_cannot_substitute_for_required_client_certificate(self):
        with self.endpoint(mutual=True), patch("getpass.getpass", return_value="token-fixture"), \
                self.assertRaises(ValueError):
            self.read("http.bearer", "Bearer")
        self.assertEqual(len(self.attempts), 1)
        self.assertFalse(self.reads)

    def test_expired_before_presentation_stops_mutual_tls(self):
        check = Mock(side_effect=ValueError("expired"))
        with self.endpoint(mutual=True), self.assertRaises(ValueError):
            self.read(MTLS, before_request=check)
        check.assert_called()
        self.assertFalse(self.attempts)

    def test_expiry_during_resolution_blocks_client_certificate_handshake(self):
        def check():
            if provider.public_addresses.called:
                raise ValueError("expired")

        with self.endpoint(mutual=True), self.assertRaises(ValueError):
            self.read(MTLS, before_request=check)
        self.assertFalse(self.started_tls.is_set())
        self.assertFalse(self.reads)

    def test_expiry_during_handshake_blocks_get(self):
        def check():
            if self.started_tls.is_set():
                raise ValueError("expired")

        with self.endpoint(mutual=True), self.assertRaises(ValueError):
            self.read(MTLS, before_request=check)
        self.assertTrue(self.started_tls.is_set())
        self.assertFalse(self.reads)

    def test_same_origin_redirect_never_reuses_credentials(self):
        with self.endpoint(redirect=True), patch("getpass.getpass", return_value="token-fixture"), \
                self.assertRaises(ValueError):
            self.read("http.bearer", "Bearer")
        self.assertEqual(len(self.attempts), 1)
        self.assertEqual([path for path, _, _ in self.reads], [PATH])
