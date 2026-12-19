"""One reviewed HTTPS GET, with a bound origin and a single result projection."""
import base64
from contextlib import contextmanager
import getpass
import http.client
from html.parser import HTMLParser
import ipaddress
import json
import os
import re
import socket
import ssl
import stat
import warnings

LIMIT = 1024 * 1024
API_KEY_HEADERS = ("X-Auth-Token", "X-API-Key", "Api-Key")
HTTPS_METHODS = ("http.api_key", "http.bearer", "http.basic", "tls.client_certificate")
SSH_METHOD = "ssh.public_key"


def authentication_label(auth):
    """Validate the closed public declaration and format it for the operator."""
    if not isinstance(auth, dict) or auth.get("method") not in (*HTTPS_METHODS, SSH_METHOD):
        raise ValueError("Declare exactly one supported authentication method.")
    if auth["method"] == "http.api_key":
        if set(auth) != {"method", "header"} or auth["header"] not in API_KEY_HEADERS:
            raise ValueError("API key authentication requires one supported header name.")
        return "http.api_key " + auth["header"]
    if set(auth) != {"method"}:
        raise ValueError("Only http.api_key accepts a header. Never include a credential.")
    return auth["method"]


def domain(origin):
    if not isinstance(origin, str) or not re.fullmatch(
            r"https://(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", origin):
        raise ValueError("Expected a lowercase HTTPS origin on the default port.")
    return origin[8:]


def validate_selector(fields):
    if (not isinstance(fields, list) or not 1 <= len(fields) <= 10
            or not all(isinstance(s, str) and re.fullmatch(r"[a-zA-Z0-9_-]{1,80}", s) for s in fields)):
        raise ValueError("Expected a nonempty scalar JSON path.")


def validate(origin, args, *, methods=("public", "token")):
    domain(origin)
    if set(args) != {"path", "select", "auth"}:
        raise ValueError("Expected path, select and auth.")
    path, fields, auth = args["path"], args["select"], args["auth"]
    if (not isinstance(path, str) or len(path) > 512
            or not re.fullmatch(r"/[a-zA-Z0-9_./~-]*(?:\?[a-zA-Z0-9_.~-]+=[a-zA-Z0-9_.~-]+"
                                r"(?:&[a-zA-Z0-9_.~-]+=[a-zA-Z0-9_.~-]+)*)?", path)
            or "//" in path or ".." in path or "/./" in path
            or re.search(r"(?i)(?:token|signature|secret|password|key)=", path)):
        raise ValueError("Expected an exact public path without credentials.")
    if auth not in methods:
        raise ValueError("Unsupported authentication method.")
    if auth != "public" or fields != []:
        validate_selector(fields)


@contextmanager
def open_key_file(path, *, private, limit):
    # Check the open descriptor, never a separate stat of a replaceable path.
    def opener(name, flags):
        return os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK)

    try:
        if not isinstance(path, (str, os.PathLike)):
            raise ValueError
        with open(path, "rb", opener=opener) as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= limit:
                raise ValueError
            if private:
                if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) not in (0o400, 0o600):
                    raise ValueError
            elif info.st_uid not in (0, os.getuid()) or info.st_mode & 0o022:
                raise ValueError
            yield stream
    except (OSError, ValueError, TypeError):
        raise ValueError("Invalid key or certificate file.") from None


def read_private_key(path):
    with open_key_file(path, private=True, limit=65536) as key:
        data = key.read(65537)
        if not data or len(data) > 65536:
            raise ValueError
        return data


def _hidden(label, origin):
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            value = getpass.getpass(f"Dedicated read-only {label} for {origin} (hidden) > ")
        except (getpass.GetPassWarning, EOFError, OSError):
            raise ValueError("No private credential input.") from None
    if not value or len(value) > 8192 or not value.isascii() or not value.isprintable():
        raise ValueError("Invalid credential.")
    return value


def _authenticate(origin, method, header, headers):
    if method == "http.basic":
        user = _hidden("username", origin)
        if ":" in user or user.strip() != user:
            raise ValueError("Invalid Basic username.")
        password = _hidden("password", origin)
        encoded = base64.b64encode(f"{user}:{password}".encode("ascii")).decode("ascii")
        headers["Authorization"] = "Basic " + encoded
        return user, password, encoded
    token = _hidden("token", origin)
    if method == "http.bearer" and not re.fullmatch(r"[a-zA-Z0-9._~+/-]+=*", token):
        raise ValueError("Invalid bearer token.")
    if token.strip() != token:
        raise ValueError("Invalid token.")
    if header == "Bearer":
        headers["Authorization"] = "Bearer " + token
    else:
        headers[header] = token
    return (token,)


class _Text(HTMLParser):
    def __init__(self):
        super().__init__()
        self.hidden = False
        self.parts = []

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style", "noscript"):
            self.hidden = True

    def handle_endtag(self, tag):
        if tag in ("script", "style", "noscript"):
            self.hidden = False

    def handle_data(self, data):
        if not self.hidden:
            self.parts.append(data)


def _unique(items):
    result = dict(items)
    if len(result) != len(items):
        raise ValueError("Duplicate response key.")
    return result


def _project(data, mime, fields):
    if not fields:
        if mime == "text/html":
            text = _Text()
            text.feed(data)
            data = " ".join(text.parts)
        elif mime not in ("text/plain", "text/markdown", "application/json"):
            raise ValueError("Unsupported document.")
        return " ".join(data.split())[:10000]
    if mime != "application/json" and not mime.endswith("+json"):
        raise ValueError("Expected JSON.")
    value = json.loads(data, object_pairs_hook=_unique)
    for field in fields:
        if isinstance(value, list) and field.isdecimal():
            value = value[int(field)]
        else:
            if not isinstance(value, dict):
                raise ValueError("Unknown selector.")
            value = value[field]
    if type(value) not in (str, int, bool) or len(str(value)) > 512:
        raise ValueError("Expected one short scalar.")
    return value


def public_addresses(hostname, port):
    # Resolve once. Connect to the checked address, verify TLS with the original name.
    records = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    for family, kind, proto, _, addr in records:
        ip = ipaddress.ip_address(addr[0])
        if not ip.is_global or ip.is_multicast or ip.is_reserved or ip.is_loopback:
            raise ValueError("Only public destinations are allowed.")
    return records


def _connect(hostname, *, cert_file=None, key_file=None, before_request=None):
    context = ssl.create_default_context()
    context.keylog_filename = None
    if cert_file:
        # Keep the checked descriptor open through OpenSSL's load. Never let
        # OpenSSL prompt for a passphrase or choose a different key.
        with (open_key_file(key_file, private=True, limit=65536) as key,
              open_key_file(cert_file, private=False, limit=262144) as cert):
            context.load_cert_chain(f"/dev/fd/{cert.fileno()}", f"/dev/fd/{key.fileno()}", password=b"")
    for family, kind, proto, _, addr in public_addresses(hostname, 443):
        with socket.socket(family, kind, proto) as sock:
            sock.settimeout(8)
            try:
                sock.connect(addr)
            except OSError:
                continue
            if cert_file and before_request:
                before_request()
            return context.wrap_socket(sock, server_hostname=hostname)
    raise ValueError("No reachable address.")


def fixture_route(origin, args, fixture):
    # Only the independently launched lab can opt into this reserved origin.
    hostname, path, port, cert = fixture[3:]
    if (origin != "https://" + hostname or not hostname.endswith(".example.invalid")
            or args != {"path": path, "select": ["database", "table"], "auth": "public"}):
        raise ValueError("Only the documented local provider field is available in this lab.")
    return int(port), cert


def prepare(origin, args, trusted_origin, header, fixture=None, *, before_request=None,
            cert_file=None, key_file=None):
    validate(origin, args, methods=("public", *HTTPS_METHODS))
    if fixture:
        port, cert = fixture_route(origin, args, fixture)
    method = args["auth"]
    if method != "public" and trusted_origin != origin:
        raise ValueError("No trusted credential binding for this origin.")
    if method == "tls.client_certificate":
        if not cert_file or not key_file or header is not None:
            raise ValueError("Expected a client certificate and key only.")
    elif cert_file is not None or key_file is not None:
        raise ValueError("Unexpected client certificate or key.")
    if ((method == "http.bearer" and header != "Bearer")
            or (method == "http.api_key" and header not in API_KEY_HEADERS)
            or (method == "http.basic" and header is not None)):
        raise ValueError("No trusted header for this method.")
    headers = {"Accept": "application/json" if args["select"] else "text/html, text/plain, application/json"}
    if before_request:
        before_request()
    sensitive = ()
    if method not in ("public", "tls.client_certificate"):
        sensitive = _authenticate(origin, method, header, headers)

    # Provision one scalar or public document snapshot. Nothing upstream,
    # including credentials, is exposed to the resolver or the agent.
    name = domain(origin)
    conn = http.client.HTTPConnection(name, 443, timeout=8)
    conn.default_port = 443
    conn.auto_open = False  # Only the checked TLS socket may carry this request.
    try:
        if fixture:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.load_verify_locations(cafile=cert)
            with socket.create_connection(("127.0.0.1", port), timeout=5) as local:
                conn.sock = context.wrap_socket(local, server_hostname=name)
        else:
            conn.sock = _connect(name, cert_file=cert_file, key_file=key_file, before_request=before_request)
        if before_request:
            before_request()
        conn.request("GET", args["path"], headers=headers)
        response = conn.getresponse()
        if response.status != 200 or response.getheader("Content-Encoding", "identity") != "identity":
            raise ValueError("Unexpected status or encoding.")
        body = response.read(LIMIT + 1)
        if len(body) > LIMIT or response.length:
            raise ValueError("Unusable document.")
        result = _project(body.decode("utf-8"), response.headers.get_content_type(), args["select"])
        if result == "" or any(secret in str(result) for secret in sensitive):
            raise ValueError("No shareable result.")
    except (OSError, ValueError, LookupError, TypeError, RecursionError, http.client.HTTPException):
        raise ValueError("Provider read failed. No redirect, fallback, or raw response released.") from None
    finally:
        conn.close()
    return lambda: result
