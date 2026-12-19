"""Synthetic credentials and a one-connection SSH server on loopback only."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import io
import json
import os
from pathlib import Path
import socket
from tempfile import TemporaryDirectory
from threading import Event
import unittest
from unittest.mock import patch

import provider
import ssh_provider

try:
    import paramiko
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
except ImportError:
    paramiko = None


ORIGIN = "ssh://metadata.example.test"
PATH = "/srv/metadata/config.json"
SELECT = ["items", "0", "ready"]
BINDING = dict(username="reader", allowed_path=PATH, key_file="/key", host_key_file="/host.pub")


class Review(unittest.TestCase):
    def test_exact_target_selector_and_binding_without_io(self):
        with patch("os.open", side_effect=AssertionError), patch("socket.getaddrinfo", side_effect=AssertionError):
            ssh_provider.validate(ORIGIN, PATH, SELECT, **BINDING)
            for origin in ("https://metadata.example.test", "ssh://127.0.0.1", "ssh://user@example.test",
                           ORIGIN + ":22", ORIGIN + "/", ORIGIN + "?key=x", None):
                with self.subTest(origin=origin), self.assertRaises(ValueError):
                    ssh_provider.validate(origin, PATH, SELECT, **BINDING)
            for path in ("/../private", "/./test", "//test", "relative", "/a?b", "/a*", "/a\n", None):
                with self.subTest(path=path), self.assertRaises(ValueError):
                    ssh_provider.validate(ORIGIN, path, SELECT, **dict(BINDING, allowed_path=path))
            for select in ([], ["*"], [".."], "key", ["items", 1]):
                with self.subTest(select=select), self.assertRaises(ValueError):
                    ssh_provider.validate(ORIGIN, PATH, select, **BINDING)
            for change in (dict(allowed_path="/other"), dict(username="a@b"), dict(key_file=None),
                           dict(host_key_file="")):
                with self.subTest(change=change), self.assertRaises(ValueError):
                    ssh_provider.validate(ORIGIN, PATH, SELECT, **{**BINDING, **change})

    def test_missing_dependency_fails_closed(self):
        with patch.dict("sys.modules", paramiko=None), self.assertRaisesRegex(ValueError, "Paramiko"):
            ssh_provider.read(ORIGIN, PATH, SELECT, **BINDING, before_request=self.fail)


def new_key():
    private = Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, serialization.NoEncryption())
    return private, paramiko.Ed25519Key.from_private_key(io.StringIO(private.decode("ascii")))


@unittest.skipUnless(paramiko, "Install optional Paramiko for SSH inspection tests")
class Inspection(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.client_file = Path(directory.name) / "reader"
        self.pin_file = Path(directory.name) / "host.pub"
        self.private, self.client_key = new_key()
        _, self.server_key = new_key()
        self.client_file.write_bytes(self.private)
        self.client_file.chmod(0o600)
        self.pin_file.write_text("ssh-ed25519 " + self.server_key.get_base64() + " fixture\n")
        self.pin_file.chmod(0o644)
        self.events = []

    def read(self, check=None):
        return ssh_provider.read(ORIGIN, PATH, SELECT, username="reader", allowed_path=PATH,
                                 key_file=str(self.client_file), host_key_file=str(self.pin_file),
                                 before_request=check or (lambda: self.events.append("check")))

    @contextmanager
    def server(self):
        events, key = self.events, self.client_key

        class Server(paramiko.ServerInterface):
            def check_auth_publickey(self, username, offered):
                events.append(("publickey", username))
                return paramiko.AUTH_SUCCESSFUL if offered == key else paramiko.AUTH_FAILED

            def check_channel_request(self, kind, chanid):
                events.append(kind)
                return paramiko.OPEN_SUCCEEDED

            def check_channel_subsystem_request(self, channel, name):
                events.append(name)
                return super().check_channel_subsystem_request(channel, name)

        class Files(paramiko.SFTPServerInterface):
            def open(self, path, flags, attr):
                events.append(("open", path, flags))
                handle = paramiko.SFTPHandle(flags)
                handle.readfile = io.BytesIO(b'{"items":[{"ready":true,"other":"not shared"}]}')
                return handle

        def serve():
            peer, _ = listener.accept()
            with peer, paramiko.Transport(peer) as transport:
                transport.set_log_channel("ssh_provider.transport.fixture")
                transport.add_server_key(self.server_key)
                transport.set_subsystem_handler("sftp", paramiko.SFTPServer, Files)
                # A pin mismatch may close the socket during the server handshake.
                transport.start_server(event=Event(), server=Server())
                transport.join(3)
                self.assertFalse(transport.is_alive())

        with socket.socket() as listener, ThreadPoolExecutor(1) as pool:
            listener.settimeout(3)
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            record = (socket.AF_INET, socket.SOCK_STREAM, 6, "", listener.getsockname())
            future = pool.submit(serve)
            with patch("provider.public_addresses", return_value=[record]) as resolve:
                yield
            future.result()
            resolve.assert_called_once_with("metadata.example.test", 22)

    def test_only_one_bound_sftp_open_and_scalar(self):
        with self.server():
            self.assertIs(self.read(), True)
        self.assertEqual(self.events, ["check", ("publickey", "reader"), "session", "sftp",
                                       "check", ("open", PATH, os.O_RDONLY)])

    def test_wrong_host_stops_before_authentication(self):
        _, self.server_key = new_key()
        with self.server(), self.assertRaises(ValueError):
            self.read()
        self.assertEqual(self.events, [])

    def test_wrong_client_key_stops_without_fallback(self):
        self.client_file.write_bytes(new_key()[0])
        with self.server(), self.assertRaises(ValueError):
            self.read()
        self.assertEqual(self.events, ["check", ("publickey", "reader")])

    def test_silent_server_times_out_before_authentication(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            record = (socket.AF_INET, socket.SOCK_STREAM, 6, "", listener.getsockname())
            with patch("provider.public_addresses", return_value=[record]), patch("ssh_provider.TIMEOUT", 0.1):
                with self.assertRaises(ValueError):
                    self.read()
        self.assertEqual(self.events, [])

    def test_live_grant_required_before_authentication_and_file_open(self):
        for fail_at in (1, 2):
            self.events.clear()

            def check():
                self.events.append("check")
                if self.events.count("check") == fail_at:
                    raise ValueError("revoked")

            with self.server(), self.assertRaises(ValueError):
                self.read(check)
            self.assertEqual(self.events, ["check"] if fail_at == 1 else [
                "check", ("publickey", "reader"), "session", "sftp", "check"])

    def test_insecure_key_or_multiple_host_pins_stop_before_dns(self):
        with patch("provider.public_addresses") as lookup:
            self.client_file.chmod(0o644)
            with self.assertRaises(ValueError):
                self.read()
            self.client_file.chmod(0o600)
            self.client_file.write_bytes(b"malformed key")
            with self.assertRaises(ValueError):
                self.read()
            self.client_file.write_bytes(self.private)
            self.pin_file.write_text(self.pin_file.read_text() * 2)
            with self.assertRaises(ValueError):
                self.read()
            lookup.assert_not_called()

    def test_reject_oversize_malformed_non_scalar_and_key_echo(self):
        echoed = json.dumps({"items": [{"ready": self.private.decode()}]}).encode()
        for body in (b'{"items":[{"ready":true}]}' + b' ' * provider.LIMIT, b'invalid',
                     b'{"items":[{"ready":{}}]}', b'{"items":[{"ready":false,"ready":true}]}', echoed):
            with patch("ssh_provider._fetch", return_value=body), self.assertRaises(ValueError) as error:
                self.read()
            self.assertEqual(str(error.exception), "SSH inspection failed. No fallback or raw response released.")


if __name__ == "__main__":
    unittest.main()
