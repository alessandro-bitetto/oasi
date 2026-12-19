"""Install one local create-only binding. No file exists until explicit use."""
import os
from pathlib import Path
import re
import sys
from threading import RLock


LIMIT = 64 * 1024
_NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,80}\.(?:txt|md|json|csv|log|cjs|js|py)", re.ASCII | re.I)
_RESERVED = re.compile(
    r"secret|credential|password|private[_-]?key|api[_-]?key|"
    r"(?:^|[_-])(?:env|tokens?|keys?|auth|id_rsa)(?:[_-]|$)|"
    r"^(?:con|nul|prn|aux|com\d|lpt\d|agents|claude|package|tsconfig|"
    r"usercustomize|sitecustomize|conftest)$", re.I)


def validate(params):
    if not isinstance(params, dict) or set(params) != {"name"}:
        raise ValueError("Expected one output filename.")
    name = params["name"]
    if type(name) is not str or not _NAME.fullmatch(name) or _RESERVED.search(name.split(".")[0]):
        raise ValueError("Expected a simple, non-reserved local output filename.")


def _directory(path):
    # macOS temp directories use these system aliases. Start from the physical
    # path so every directory component can be opened without following links.
    if sys.platform == "darwin" and path.parts[1:2] in (("var",), ("tmp",)):
        path = Path("/private", *path.parts[1:])
    flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY
    fd = os.open("/", flags)
    try:
        for component in path.parts[1:]:
            child = os.open(component, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def prepare(directory: Path, params):
    validate(params)
    path = directory.absolute()
    if ".." in path.parts:
        raise ValueError("Expected a directory without parent traversal.")
    try:
        operation = _Create(path, params["name"], _directory(path))
    except OSError:
        raise ValueError("Cannot bind the selected output directory.") from None
    try:
        operation.inspect()
        return operation
    except BaseException:
        operation.close()
        raise


class _Create:
    def __init__(self, path, name, fd):
        self._path, self._name, self._fd = path, name, fd
        self._lock = RLock()

    def close(self):
        with self._lock:
            if self._fd is not None:
                fd, self._fd = self._fd, None
                os.close(fd)

    def inspect(self):
        with self._lock:
            if self._fd is None:
                raise ValueError("Inactive output binding.")
            try:
                live = _directory(self._path)
                try:
                    if not os.path.samestat(os.fstat(live), os.fstat(self._fd)):
                        raise ValueError("Output directory changed.")
                    if not os.access(".", os.W_OK | os.X_OK, dir_fd=live, follow_symlinks=False):
                        raise ValueError("Cannot create files in the selected directory.")
                    try:
                        os.stat(self._name, dir_fd=live, follow_symlinks=False)
                    except FileNotFoundError:
                        return {"name": self._name}
                    raise ValueError("Output already exists.")
                finally:
                    os.close(live)
            except OSError:
                raise ValueError("Cannot verify the output directory.") from None

    def __call__(self, content):
        with self._lock:
            try:
                if type(content) is not str or len(content) > LIMIT or "\0" in content:
                    raise ValueError("Expected UTF-8 text up to 64 KiB.")
                data = content.encode("utf-8")
                if len(data) > LIMIT:
                    raise ValueError("Output exceeds 64 KiB.")
                self.inspect()
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                fd = os.open(self._name, flags, 0o600, dir_fd=self._fd)
                with os.fdopen(fd, "wb") as stream:
                    identity = os.fstat(fd)
                    try:
                        stream.write(data)
                        stream.flush()
                    except OSError:
                        # Remove only the incomplete file we created.
                        current = os.stat(self._name, dir_fd=self._fd, follow_symlinks=False)
                        if os.path.samestat(current, identity):
                            os.unlink(self._name, dir_fd=self._fd)
                        raise
                return {"created": self._name}
            except (OSError, UnicodeError):
                raise ValueError("Could not create the requested UTF-8 output.") from None
            finally:
                self.close()
