"""One read-only SFTP inspection with operator-bound keys and an exact file."""
import io
import logging
import re
import socket
from threading import Timer

import provider


TIMEOUT = 8
# SSH banners and protocol errors are untrusted. Keep them out of terminal logs.
_logger = logging.getLogger(__name__ + ".transport")
_logger.addHandler(logging.NullHandler())
_logger.propagate = False


def validate(origin, path, select, *, username, key_file, host_key_file, allowed_path):
    """Review only. Do not resolve the host or load any keys."""
    try:
        if not isinstance(origin, str) or not origin.startswith("ssh://"):
            raise ValueError
        provider.domain("https://" + origin[6:])
    except ValueError:
        raise ValueError("Expected a lowercase SSH origin on the default port.") from None
    if (not isinstance(path, str) or path != allowed_path or len(path) > 512
            or not re.fullmatch(r"(?:/[a-zA-Z0-9_.-]+)+", path)
            or any(part in (".", "..") for part in path.split("/"))):
        raise ValueError("Expected the exact operator-bound absolute SFTP file path.")
    if (not isinstance(username, str) or not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63}", username)
            or not all(isinstance(p, str) and p.strip() and p.isprintable()
                       for p in (key_file, host_key_file))):
        raise ValueError("Missing or invalid SSH binding.")
    provider.validate_selector(select)


def _host_pin(filename):
    with provider.open_key_file(filename, private=False, limit=4096) as stream:
        line, = stream.read(4097).decode("utf-8").splitlines()
    kind, pin, *_ = line.split()
    if kind != "ssh-ed25519" or not re.fullmatch(r"[A-Za-z0-9+/]{68}", pin):
        raise ValueError
    return pin


def _fetch(paramiko, hostname, path, username, key, pin, before_request):
    # Connect to the checked address itself. No SSH config, agent or key search.
    family, kind, proto, _, addr = provider.public_addresses(hostname, 22)[0]
    with socket.socket(family, kind, proto) as sock:
        sock.settimeout(TIMEOUT)
        sock.connect(addr)
        # Paramiko replaces the socket timeout. Bound the whole negotiation,
        # subsystem startup and read even when the peer sends partial replies.
        deadline = Timer(TIMEOUT, sock.close)
        deadline.start()
        try:
            with paramiko.Transport(sock) as transport:
                transport.set_log_channel(_logger.name)
                transport.get_security_options().key_types = ("ssh-ed25519",)
                transport.start_client(timeout=TIMEOUT)
                if transport.get_remote_server_key().get_base64() != pin:
                    raise ValueError
                before_request()
                transport.auth_publickey(username, key)
                if not transport.is_authenticated():
                    raise ValueError
                with transport.open_sftp_client() as sftp:
                    before_request()
                    with sftp.open(path, "rb") as remote:
                        return remote.read(provider.LIMIT + 1)
        finally:
            deadline.cancel()


def read(origin, path, select, *, username, key_file, host_key_file, allowed_path, before_request):
    validate(origin, path, select, username=username, key_file=key_file,
             host_key_file=host_key_file, allowed_path=allowed_path)
    try:
        import paramiko
    except ImportError:
        raise ValueError("SSH inspection requires Paramiko.") from None
    try:
        pin = _host_pin(host_key_file)
        private = provider.read_private_key(key_file).decode("ascii")
        key = paramiko.Ed25519Key.from_private_key(io.StringIO(private))
        data = _fetch(paramiko, origin[6:], path, username, key, pin, before_request)
        if len(data) > provider.LIMIT:
            raise ValueError
        result = provider._project(data.decode("utf-8"), "application/json", select)
        text = "".join(str(result).split())
        if (not text or "PRIVATEKEY-----" in text
                or any(line in text for line in private.splitlines() if len(line) >= 32)):
            raise ValueError
        return result
    except Exception:
        # Key parsers and remote exceptions may contain credentials or server data.
        raise ValueError("SSH inspection failed. No fallback or raw response released.") from None
