"""Compose a single activity from a local OASI instruction bundle (POSIX)."""
from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import sys


ROOT = Path(__file__).absolute().parents[2] / "instructions"
ACTIVITIES = frozenset({"authority-setup", "designer", "authority", "provisioner",
                        "verifier", "subject"})
_HEADER = dict(version="draft-01", protocol="draft-01", profile="urn:oasi:provisioning-plan:v1",
               license="Apache-2.0", language="en")
_LIMIT = 4096


@contextmanager
def _directory(root):
    path = Path(root).absolute()
    if ".." in path.parts:
        raise ValueError("Parent traversal in instruction directory.")
    # Use physical paths for the standard macOS temporary directory aliases.
    if sys.platform == "darwin" and path.parts[1:2] in (("var",), ("tmp",)):
        path = Path("/private", *path.parts[1:])
    flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY
    directory = os.open("/", flags)
    try:
        for component in path.parts[1:]:
            child = os.open(component, flags, dir_fd=directory)
            os.close(directory)
            directory = child
        yield directory
    finally:
        os.close(directory)


def _read(directory, name, limit):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= limit:
            raise ValueError(f"Expected a bounded regular file for {name}.")
        data = os.read(fd, limit + 1)
    finally:
        os.close(fd)
    if len(data) != info.st_size or data.startswith(b"\xef\xbb\xbf") or b"\r" in data or b"\0" in data:
        raise ValueError(f"Invalid instruction file {name}.")
    return data


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Duplicate instruction manifest field.")
    return obj


def _manifest(directory, pin):
    data = _read(directory, "manifest.json", 16 * 1024)
    if pin is not None and (type(pin) is not str or sha256(data).hexdigest() != pin):
        raise ValueError("Instruction manifest pin mismatch.")
    header = json.loads(data.decode("utf-8"), object_pairs_hook=_unique)
    modules = header.pop("modules", None) if isinstance(header, dict) else None
    if header != _HEADER or not isinstance(modules, dict) or modules.keys() != ACTIVITIES | {"common"}:
        raise ValueError("Unsupported instruction manifest.")
    for name, entry in modules.items():
        if (not isinstance(entry, dict) or entry.keys() != {"file", "bytes", "sha256"}
                or entry["file"] != name + ".md"
                or type(entry["bytes"]) is not int or not 0 < entry["bytes"] < _LIMIT
                or type(entry["sha256"]) is not str or not re.fullmatch("[0-9a-f]{64}", entry["sha256"])):
            raise ValueError(f"Invalid manifest entry for {name}.")
    return modules


def compose(activity, *, root=ROOT, manifest_sha256=None) -> str:
    """Use a trusted checkout or supply the manifest digest from a trusted source."""
    if type(activity) is not str or activity not in ACTIVITIES:
        raise ValueError("Unknown instruction activity.")
    try:
        with _directory(root) as directory:
            modules = _manifest(directory, manifest_sha256)
            if modules["common"]["bytes"] + 1 + modules[activity]["bytes"] >= _LIMIT:
                raise ValueError("Composed instructions must be under 4096 bytes.")
            parts = []
            for name in ("common", activity):
                entry = modules[name]
                data = _read(directory, entry["file"], entry["bytes"])
                if (len(data) != entry["bytes"] or sha256(data).hexdigest() != entry["sha256"]
                        or not data.endswith(b"\n")):
                    raise ValueError(f"Invalid instruction module {name}.")
                parts.append(data.decode("utf-8"))
            return "\n".join(parts)
    except (OSError, TypeError, RecursionError) as error:
        raise ValueError("Cannot load local OASI instructions.") from error
