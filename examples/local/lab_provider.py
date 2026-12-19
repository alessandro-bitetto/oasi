"""Loopback-only HTTPS deployment metadata for a single synthetic lab."""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import ssl
import subprocess
import tempfile
import threading


@contextmanager
def serve(hostname: str, path: str, table: str):
    if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,251}\.invalid", hostname):
        raise ValueError("Expected a synthetic .invalid hostname.")
    body = json.dumps({"database": {"table": table, "ignored": "unrequested"}}).encode()
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.requestline.split()[1] != path:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    class Server(ThreadingHTTPServer):
        daemon_threads = False

        def finish_request(self, request, address):
            request.settimeout(2)
            with tls.wrap_socket(request, server_side=True) as conn:
                super().finish_request(conn, address)

        def handle_error(self, request, address):
            pass

    with tempfile.TemporaryDirectory(prefix="oasi-lab-tls-") as directory:
        key, cert = Path(directory) / "key.pem", Path(directory) / "cert.pem"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
             "-subj", "/CN=lab", "-addext", "subjectAltName=DNS:" + hostname,
             "-keyout", key, "-out", cert],
            check=True, timeout=10, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        tls.load_cert_chain(cert, key)
        key.unlink()
        with Server(("127.0.0.1", 0), Handler) as server:
            worker = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
            worker.start()
            try:
                yield server.server_port, str(cert)
            finally:
                server.shutdown()
                worker.join()
