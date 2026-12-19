"""One request per private, same-user Unix socket connection."""
import fcntl
import json
import os
from pathlib import Path
import socket
import stat
import time


_REQUEST = 256 * 1024
_REPLY = 1024 * 1024
_ERROR = b'{"error":"The local host could not process this request."}'


def private_directory(create=False):
    root = Path.home() / ".oasi"
    if create:
        root.mkdir(mode=0o700, exist_ok=True)
    info = root.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) != 0o700):
        raise ValueError("Expected a private, user-owned ~/.oasi directory with mode 0700.")
    return root


def _receive(conn, limit, deadline=None):
    data = bytearray()
    while len(data) <= limit:
        if deadline is not None:
            conn.settimeout(max(0, deadline - time.monotonic()))
        chunk = conn.recv(min(65536, limit + 1 - len(data)))
        if not chunk:
            if not data:
                raise ValueError("Empty packet.")
            return data.decode("utf-8")
        data.extend(chunk)
    raise ValueError("Packet too large.")


def _respond(conn, handler):
    try:
        request = _receive(conn, _REQUEST, time.monotonic() + 5)
        reply = handler(request)
        if not isinstance(reply, dict):
            raise ValueError("Invalid host reply.")
        data = json.dumps(reply, ensure_ascii=False, allow_nan=False).encode("utf-8")
    except Exception:
        # Handler errors could contain private evidence or local configuration.
        data = _ERROR
    try:
        conn.settimeout(5)
        conn.sendall(data if len(data) <= _REPLY else _ERROR)
    except OSError:
        pass  # The requester may have left while waiting for the operator.


def serve(handler, ready, finished=lambda: False, *, sweep=None):
    root = private_directory(create=True)
    path = root / "trial.sock"
    flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(root / "trial.lock", flags, 0o600), "rb") as lock:
        info = os.fstat(lock.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
            raise ValueError("Invalid host lock.")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError("An OASI host is already running.") from None
        try:
            old = path.lstat()
        except FileNotFoundError:
            pass
        else:
            if not stat.S_ISSOCK(old.st_mode) or old.st_uid != os.getuid():
                raise ValueError("Unexpected file at the OASI socket path.")
            path.unlink()
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(str(path))
            try:
                path.chmod(0o600)
                listener.listen(4)
                if sweep:
                    listener.settimeout(1)
                ready()
                while not finished():
                    if sweep:
                        sweep()
                    try:
                        conn, _ = listener.accept()
                    except TimeoutError:
                        continue
                    with conn:
                        _respond(conn, handler)
            except KeyboardInterrupt:
                pass
            finally:
                path.unlink(missing_ok=True)


def send(raw: str) -> dict:
    data = raw.encode("utf-8")
    if not 0 < len(data) <= _REQUEST:
        raise ValueError("Expected a nonempty request of at most 256 KiB.")
    try:
        path = private_directory() / "trial.sock"
        with socket.socket(socket.AF_UNIX) as conn:
            conn.settimeout(None)
            conn.connect(str(path))
            conn.sendall(data)
            conn.shutdown(socket.SHUT_WR)
            reply = json.loads(_receive(conn, _REPLY))
    except OSError:
        raise ValueError("Cannot reach the local OASI host.") from None
    if not isinstance(reply, dict):
        raise ValueError("Invalid host reply.")
    return reply


def client(mode, evidence=None, check_isolation=False, discover=None):
    """The host supplies the instructions for its own trial."""
    import sys
    if check_isolation and mode != "subject":
        raise ValueError("Use ./oasi subject --check-isolation.")
    if discover is not None:
        if mode != "context" or evidence is not None:
            raise ValueError("Use ./oasi context --discover SERVICE ACCOUNT PHASE.")
        query = dict(zip(("service", "account", "phase"), discover))
        print(json.dumps(send("discover " + json.dumps(query)), indent=2))
    elif evidence is not None:
        if mode != "context" or not isinstance(evidence, str) or not evidence.isascii() or not evidence.isalnum():
            raise ValueError("Use ./oasi context --evidence REQUEST_ID for an approved build grant.")
        print(json.dumps(send("evidence " + evidence)))
    elif mode == "subject":
        manifest = send("subject")
        if set(manifest) != {"id", "grants"}:
            raise ValueError("No current integration subject. Restart ./oasi authority.")
        if check_isolation:
            import subject_check
            manifest = subject_check.check(manifest)
        print(json.dumps(manifest, indent=2))
    elif mode == "context":
        context = send("context")
        instructions = context.pop("instructions", None)
        if not isinstance(instructions, str):
            raise ValueError("Restart the Authority to load the current trial instructions.")
        print("Submit requests only through ./oasi submit. Send one JSON object via stdin, using a "
              "quoted heredoc. Wait for the terminal operator. Never approve for them. "
              "Use the returned next ID. A null next ID ends that exchange. Do not execute the integration.")
        if context.get("project_access") != "existing":
            print("Do not read project files directly.")
        from exchange import show
        show(instructions)
        print(json.dumps(context))
    else:
        raw = sys.stdin.buffer.read(_REQUEST + 1).decode()
        if not raw.lstrip().startswith("{"):
            raise ValueError("Expected one JSON proposal on stdin.")
        print(json.dumps(send(raw)))


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(prog="./oasi")
    parser.add_argument("mode", choices=["context", "submit", "subject"])
    parser.add_argument("--check-isolation", action="store_true",
                        help="Check the subject manifest in the local networkless Docker sandbox")
    parser.add_argument("--evidence", metavar="REQUEST_ID", help="Redeem an approved build grant for review")
    parser.add_argument("--discover", nargs=3, metavar=("SERVICE", "ACCOUNT", "PHASE"),
                        help="Find visible Authority candidates for an exact target and phase")
    args = parser.parse_args()
    try:
        client(args.mode, args.evidence, args.check_isolation, args.discover)
    except (OSError, ValueError, KeyboardInterrupt) as error:
        parser.exit(1, f"Stopped. {error}\n")
