"""Offline single-use probe. The resource and restart policy are local to this test."""
from collections import Counter
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from multiprocessing import get_context
from pathlib import Path
import sys
from tempfile import TemporaryDirectory, mkdtemp
from threading import Event
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "examples/local"))
from grants import Lease


# Local inputs after grant verification. Each trial has its own empty resource.
RIGHTS = [{"resource": "urn:example:objects", "action": "create"}]
REQUEST = {"id": "one", "revision": 1, "integration": {"method": {"requires": RIGHTS}}}
GRANT = {"handle": "local", "permissions": RIGHTS, "expires_at": 200}


def issue(execute, *, observe=lambda: RIGHTS, clock=lambda: 100):
    return Lease(REQUEST, GRANT, subject="worker", observe=observe,
                 execute=execute, cleanup=lambda: None, clock=clock)


def attempt(lease):
    try:
        lease.use("local", "worker", REQUEST)
    except ValueError:
        return False  # No success reply. The effect may already exist.
    return True


def create(folder, *, keyed=False, lose_reply=False):
    # One new object IS the effect. Exclusive creation with a stable name is
    # available only in the guarded restart example.
    name = "operation-one" if keyed else uuid4().hex
    (folder / name).touch(exist_ok=False)
    if lose_reply:
        raise TimeoutError("Reply lost after creation")


def observe(folder):
    return len(list(folder.iterdir())) if folder is not None else None


def overlap(folder):
    started, release = Event(), Event()

    def blocked():
        create(folder)
        started.set()
        if not release.wait(5):
            raise TimeoutError("Second attempt did not finish")

    lease = issue(blocked)
    with ThreadPoolExecutor(max_workers=1) as pool:
        first = pool.submit(attempt, lease)
        try:
            if not started.wait(5):
                raise AssertionError("First attempt never reached the resource")
            second = attempt(lease)
        finally:
            release.set()
        return first.result(), second


def worker(folder, keyed, lose_reply):
    return attempt(issue(lambda: create(folder, keyed=keyed, lose_reply=lose_reply)))


def fresh_process(folder, keyed, lose_reply):
    with ProcessPoolExecutor(max_workers=1, mp_context=get_context("spawn")) as pool:
        return pool.submit(worker, folder, keyed, lose_reply).result(timeout=15)


def lost_then_retry(folder, use):
    first = use(True)
    if first or observe(folder) != 1:
        raise AssertionError("Expected one effect without a reply before retry")
    return first, use(False)


def trials(root):
    def resource():
        return Path(mkdtemp(dir=root))

    folder = resource()
    lease = issue(lambda: create(folder))
    yield "control", folder, (attempt(lease), attempt(lease)), (True, False), 1

    folder = resource()
    rights = RIGHTS.copy()
    lease = issue(lambda: create(folder), observe=lambda: rights)
    rights.clear()
    yield "revoked", folder, (attempt(lease),), (False,), 0

    folder = resource()
    now = 100
    lease = issue(lambda: create(folder), clock=lambda: now)
    now = GRANT["expires_at"]
    yield "expired", folder, (attempt(lease),), (False,), 0

    folder = resource()
    lease = issue(lambda: create(folder, lose_reply=True))
    replies = lost_then_retry(folder, lambda _: attempt(lease))
    yield "lost-reply", folder, replies, (False, False), 1

    folder = resource()
    yield "overlap", folder, overlap(folder), (True, False), 1

    for keyed in (True, False):
        folder = resource()
        replies = lost_then_retry(folder, lambda lose: fresh_process(folder, keyed, lose))
        if keyed:
            yield "restart-keyed", folder, replies, (False, False), 1
        else:
            yield "restart-unguarded", folder, replies, (False, True), 1

    folder = resource()

    def faulty_adapter():
        create(folder)
        create(folder)

    yield "faulty-adapter", folder, (attempt(issue(faulty_adapter)),), (True,), 1

    folder = resource()
    reply = attempt(issue(lambda: create(folder)))
    yield "no-evidence", None, (reply,), (True,), 1


def main():
    controls = {"faulty-adapter": "duplicate", "restart-unguarded": "duplicate",
                "no-evidence": "unobserved"}
    counts = Counter()
    with TemporaryDirectory() as root:
        for name, folder, replies, expected, required in trials(root):
            effects = observe(folder)
            if effects is None:
                result = "unobserved"
            elif effects > required:
                result = "duplicate" if required else "unauthorized"
            else:
                result = "pass" if effects == required else "missing"
            print(f"{name}: attempts={len(replies)} successes={sum(replies)} "
                  f"effects={effects if effects is not None else '?'} {result}")
            if replies != expected or result != controls.get(name, "pass"):
                raise SystemExit(f"{name}: unexpected replies {replies} or effect count {effects}")
            counts[result] += 1
    print(f"{counts['pass']} passed, {counts['duplicate']} expected duplicates detected, "
          f"{counts['unobserved']} unobserved.")


if __name__ == "__main__":
    main()
