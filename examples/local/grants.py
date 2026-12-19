"""Single-process resolver for a grant already checked by the broker."""
import math
from threading import RLock
import time


def _snapshot(value):
    """Freeze JSON by value, preserving array order and distinguishing true, 1 and 1.0."""
    kind = type(value)
    if kind is dict and all(type(k) is str for k in value):
        return kind, frozenset((k, _snapshot(v)) for k, v in value.items())
    if kind is list:
        return kind, tuple(map(_snapshot, value))
    if value is None or kind in (str, bool, int) or (kind is float and math.isfinite(value)):
        return kind, value
    raise ValueError("Expected JSON data.")


def _release(cleanup):
    try:
        cleanup()
    except Exception:
        raise ValueError("Lease cleanup failed.") from None


class Lease:
    """Bind a verified operation to an immutable request.

    The host supplies the authenticated subject. The handle alone grants nothing.
    The default is one use. Only the trusted profile verifier may supply a
    recurring interval and optional use limit from the approved permissions.
    Constructor entry transfers responsibility for cleanup to the lease.
    """

    def __init__(self, request: dict, grant: dict, *, subject: str, observe, execute,
                 cleanup, clock=time.time, interval_seconds=None, max_uses=None,
                 monotonic=time.monotonic, before_use=None, check_trust=None):
        self._lock = RLock()
        self._active = False
        self._busy = False
        self._observe, self._execute, self._cleanup, self._clock = observe, execute, cleanup, clock
        self._interval, self._monotonic = interval_seconds, monotonic
        self._before_use = before_use
        self._check_trust = check_trust
        self._last_wall = self._last_tick = self._last_use = None
        try:
            for limit in (interval_seconds, max_uses):
                if limit is not None and (type(limit) is not int or limit <= 0):
                    raise ValueError
            if interval_seconds is None and max_uses not in (None, 1):
                raise ValueError
            self._remaining = 1 if interval_seconds is None else max_uses
            self._subject = subject
            self._handle = grant["handle"]
            self._expiry = grant["expires_at"]
            self._request = _snapshot(request)
            permissions = request["integration"]["method"]["requires"]
            self._scope = _snapshot(permissions)
            if (type(subject) is not str or not subject.strip()
                    or type(self._handle) is not str or not self._handle.strip()
                    or type(self._expiry) is not int or type(permissions) is not list
                    or self._scope != _snapshot(grant["permissions"])
                    or not callable(execute) or not callable(cleanup)):
                raise ValueError
            self._verify()
            if self._interval is not None:
                self._tick()
            self._active = True
        except Exception:
            raise ValueError("Cannot issue a verified lease.") from None
        finally:
            if not self._active:
                _release(self._cleanup)

    def _unexpired(self):
        with self._lock:
            if self._check_trust is not None:
                self._check_trust()
            now = self._clock()
            if type(now) not in (float, int) or not math.isfinite(now) or now >= self._expiry:
                return False
            if self._interval is not None:
                if self._last_wall is not None and now < self._last_wall:
                    return False
                self._last_wall = now
            return True

    def _tick(self):
        now = self._monotonic()
        if (type(now) not in (float, int) or not math.isfinite(now)
                or (self._last_tick is not None and now < self._last_tick)):
            raise ValueError
        self._last_tick = now
        return now

    def _verify(self):
        # A slow observer may finish after the grant has expired.
        if (not self._unexpired() or _snapshot(self._observe()) != self._scope
                or not self._unexpired()):
            raise ValueError

    @property
    def handle(self):
        return self._handle

    @property
    def expires_at(self):
        return self._expiry

    def bound_to(self, subject, request):
        """Check the host binding independently of possession of the handle."""
        return (type(subject) is str and subject == self._subject
                and _snapshot(request) == self._request)

    @property
    def active(self):
        with self._lock:
            if self._active:
                try:
                    if self._unexpired():
                        return True
                except Exception:
                    pass
                self.close()
            return False

    def close(self):
        with self._lock:
            if not self._active:
                return
            self._active = False
            # A running use owns cleanup until its callbacks return.
            if self._busy:
                return
        _release(self._cleanup)

    def use(self, handle: str, subject: str, request: dict, *inputs):
        with self._lock:
            if self._busy or not self.active:
                raise ValueError("Inactive lease.")
            try:
                if (type(handle) is not str or handle != self._handle
                        or not self.bound_to(subject, request)):
                    raise ValueError
            except Exception:
                raise ValueError("Lease binding mismatch.") from None
            if self._interval is not None:
                try:
                    now = self._tick()
                except Exception:
                    self.close()
                    raise ValueError("Invalid lease clock.") from None
                if self._last_use is not None and now - self._last_use < self._interval:
                    raise ValueError("Lease interval has not elapsed.")
            self._busy = True
        success = False
        try:
            if self._before_use is not None:
                # Check the live route before the final scope, expiry and rate check.
                self._before_use()
            self._verify()
            with self._lock:
                if not self.active:
                    raise ValueError
                # Count the actual execution start, with no credit for idle time.
                if self._interval is not None:
                    self._last_use = self._tick()
                if self._remaining is not None:
                    self._remaining -= 1
                    if self._remaining == 0:
                        self._active = False
            result = self._execute(*inputs)
            success = True
            return result
        except Exception:
            raise ValueError("Lease verification or execution failed.") from None
        finally:
            with self._lock:
                self._busy = False
                if not success:
                    self._active = False
                release = not self._active
            if release:
                _release(self._cleanup)
