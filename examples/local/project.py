"""Local source evidence. Review the exact output before sharing it.

Path and size limits do not identify secrets in source code or filenames.
"""
from contextlib import contextmanager, ExitStack
import os
from pathlib import Path
import re
import stat


_SUFFIXES = frozenset("""
    md mdx rst py pyi rs ts tsx mts cts js jsx mjs cjs vue svelte go rb sql
    java kt kts scala c h cc cpp hpp cs fs swift m mm php ex exs erl hs lua
    dart clj cljs sh bash zsh html css scss sass graphql gql proto
    tf tofu hcl yaml yml toml
""".split())
_EXCLUDE = frozenset("""
    node_modules vendor deps dependencies packages-cache bower_components
    site-packages venv virtualenv __pycache__ build dist target out output
    coverage generated bin obj tmp cache logs artifacts deriveddata pods
""".split())
_NAME = re.compile(r"[A-Za-z0-9_@\[(][A-Za-z0-9_ @.()\[\]-]{0,254}")
_PRIVATE = re.compile(
    r"secret|credential|password|private[._ -]?key|tfvars|tofuvars|tfstate|tofustate|"
    r"(?:^|[^a-z0-9])(?:env|state|lock|vars|variables|tokens?|keys?|kubeconfig)(?:$|[^a-z0-9])",
    re.IGNORECASE,
)
_MAX_DEPTH = 16
_MAX_ENTRIES = 12000
_MAX_FILE = 2 * 1024 * 1024
_MAX_SEARCH = 8 * 1024 * 1024


def _safe(name):
    return (_NAME.fullmatch(name) is not None and not name.endswith((" ", "."))
            and name.lower() not in _EXCLUDE and not _PRIVATE.search(name))


def _source(name):
    name = name.lower()
    return (name in {"dockerfile", "containerfile", "makefile"} or name.endswith(".tf.json")
            or ("." in name and name.rpartition(".")[2] in _SUFFIXES))


def validate(action: str, args: dict) -> None:
    if not isinstance(args, dict):
        raise ValueError("Expected an argument object.")
    if action == "index" and not args:
        return
    if action == "search" and set(args) == {"text"}:
        text = args["text"]
        if not (isinstance(text, str) and 2 <= len(text) <= 80 and text.isprintable() and text.strip()):
            raise ValueError("Use 2 to 80 printable characters for a literal search.")
        return
    if action != "excerpt" or set(args) != {"path", "start", "lines"}:
        raise ValueError("Expected index, literal search or a single excerpt.")
    path, start, lines = args["path"], args["start"], args["lines"]
    if type(start) is not int or start < 1 or type(lines) is not int or not 1 <= lines <= 160:
        raise ValueError("Use a positive starting line and 1 to 160 lines.")
    _parts(path)


def _parts(path):
    if not isinstance(path, str) or len(path) > 1024:
        raise ValueError("Invalid source path.")
    parts = path.split("/")
    if len(parts) > _MAX_DEPTH or not all(map(_safe, parts)) or not _source(parts[-1]):
        raise ValueError("Unsupported source path.")
    return parts


@contextmanager
def _directory(path, parent=None):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    try:
        yield fd
    finally:
        os.close(fd)


def _regular(info):
    return stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= _MAX_FILE


def _index(root, limits):
    remaining = _MAX_ENTRIES

    def walk(fd, prefix="", depth=1):
        nonlocal remaining
        with os.scandir(fd) as entries:
            while remaining:
                entry = next(entries, None)
                if entry is None:
                    return
                remaining -= 1
                if not remaining:
                    limits.add("entries")
                path = prefix + entry.name
                if len(path) > 1024 or not _safe(entry.name):
                    continue
                info = entry.stat(follow_symlinks=False)
                if stat.S_ISDIR(info.st_mode) and depth < _MAX_DEPTH and remaining:
                    with _directory(entry.name, fd) as child:
                        yield from walk(child, path + "/", depth + 1)
                elif _source(entry.name) and _regular(info):
                    yield path

    names = []
    size = 0
    for path in walk(root):
        size += len(path) + 1  # Names are ASCII. Reserve one byte per newline.
        if size > 24 * 1024:
            limits.add("index_bytes")
            break
        names.append(path)
        if len(names) == 600:
            limits.add("paths")
            break
    return "\n".join(sorted(names))


def _read_bytes(root, path, budget):
    *folders, name = _parts(path)
    with ExitStack() as stack:
        fd = root
        for folder in folders:
            fd = stack.enter_context(_directory(folder, fd))
        before = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if not _regular(before):
            raise ValueError("Expected a single regular source file of at most 2 MiB.")
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY
        with os.fdopen(os.open(name, flags, dir_fd=fd), "rb", buffering=0) as f:
            after = os.fstat(f.fileno())
            if not _regular(after) or not os.path.samestat(before, after):
                raise ValueError("Source file changed during access.")
            if after.st_size > budget:
                return None
            data = f.read(after.st_size)
            if len(data) != after.st_size or os.fstat(f.fileno()).st_size != after.st_size:
                raise ValueError("Source size changed during access.")
    return data


def _text(data):
    if data is None or re.search(rb"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", data):
        raise ValueError("Expected a bounded text file.")
    return data.decode("utf-8")


def _search(root, text, limits):
    needle = text.casefold()
    matches = []
    remaining = _MAX_SEARCH
    for path in _index(root, limits).splitlines():
        if not remaining:
            break
        data = _read_bytes(root, path, remaining)
        if data is None:
            limits.add("file_over_budget")
            continue
        remaining -= len(data)  # Count binary and non-UTF-8 files too.
        if not remaining:
            limits.add("search_bytes")
        try:
            lines = _text(data).splitlines()
        except ValueError:
            limits.add("non_text")
            continue
        for number, line in enumerate(lines, 1):
            if needle in line.casefold():
                matches.append(f"{path}:{number}")
                if len(matches) == 50:
                    limits.add("match_count")
                    return "\n".join(matches)
    return "\n".join(matches)


def _excerpt(root, path, start, lines):
    text = _text(_read_bytes(root, path, _MAX_FILE)).splitlines(keepends=True)
    selected = "".join(text[start - 1:start - 1 + lines])
    if not selected or len(selected.encode("utf-8")) > 12 * 1024:
        raise ValueError("Select existing lines totaling at most 12 KiB.")
    return selected


def read(root: Path, action: str, args: dict, *, limits: set[str] | None = None) -> str:
    """Collect bounds reached during this read without probing for more results."""
    validate(action, args)
    if limits is None:
        limits = set()
    try:
        with _directory(root) as fd:
            if action == "index":
                return _index(fd, limits)
            if action == "search":
                return _search(fd, limits=limits, **args)
            return _excerpt(fd, **args)
    except (OSError, UnicodeError) as error:
        raise ValueError("Could not read the selected project evidence.") from error


def discovery(root, action, args):
    """Keep the text and any limits together for preview and disclosure."""
    limits = set()
    text = read(root, action, args, limits=limits)
    return dict(result=text, limits=sorted(limits)) if limits else text
