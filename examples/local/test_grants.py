from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from threading import Event
import unittest
from unittest.mock import Mock

if __package__:
    from .grants import Lease
else:
    from grants import Lease


class LeaseTests(unittest.TestCase):
    def setUp(self):
        self.scope = [{"resource": "urn:fixture", "action": "read",
                       "constraints": {"max_uses": 1, "fields": ["a", "b"]}}]
        self.request = {"id": "request", "revision": 1, "integration": {
            "method": {"requires": deepcopy(self.scope)}}}
        self.grant = {"handle": "opaque", "expires_at": 200, "permissions": deepcopy(self.scope)}
        self.now = 100
        self.ticks = 0
        self.observe = Mock(return_value=deepcopy(self.scope))
        self.execute = Mock(return_value=42)
        self.cleanup = Mock()

    def issue(self, **changes):
        return Lease(self.request, {**self.grant, **changes}, subject="operator",
                     observe=self.observe, execute=self.execute, cleanup=self.cleanup,
                     clock=lambda: self.now)

    def use(self, lease):
        return lease.use("opaque", "operator", self.request)

    def recurring(self, interval=10, limit=None, before_use=None):
        bounds = {"interval_seconds": interval}
        if limit is not None:
            bounds["max_uses"] = limit
        self.scope[0]["constraints"] = bounds
        self.request["integration"]["method"]["requires"] = deepcopy(self.scope)
        self.grant["permissions"] = deepcopy(self.scope)
        self.observe.return_value = deepcopy(self.scope)
        return Lease(self.request, self.grant, subject="operator", observe=self.observe,
                     execute=self.execute, cleanup=self.cleanup, clock=lambda: self.now,
                     monotonic=lambda: self.ticks, before_use=before_use, **bounds)

    def test_expiry_during_live_route_verification_prevents_execution(self):
        def delayed():
            self.now = 200

        lease = self.recurring(before_use=delayed)
        with self.assertRaises(ValueError):
            self.use(lease)
        self.assertFalse(lease.active)
        self.execute.assert_not_called()
        self.cleanup.assert_called_once_with()

    def test_exact_binding_is_single_use(self):
        lease = self.issue()
        self.assertTrue(lease.active)
        self.assertEqual(lease.handle, "opaque")
        self.observe.assert_called_once_with()
        self.execute.assert_not_called()
        self.cleanup.assert_not_called()

        def execute():
            self.assertFalse(lease.active)
            return 42

        self.execute.side_effect = execute
        reordered = dict(reversed(list(self.request.items())))
        self.assertEqual(lease.use(lease.handle, "operator", reordered), 42)
        self.assertEqual(self.observe.call_count, 2)
        with self.assertRaises(ValueError):
            self.use(lease)
        lease.close()
        self.execute.assert_called_once_with()
        self.cleanup.assert_called_once_with()

    def test_invalid_grants_are_never_installed(self):
        for changes in ({"handle": " "}, {"handle": 1}, {"expires_at": 100},
                        {"expires_at": "200"}, {"permissions": []}, {"permissions": self.scope * 2}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.issue(**changes)
            self.cleanup.assert_called_once_with()
            self.cleanup.reset_mock()
        self.observe.assert_not_called()
        self.execute.assert_not_called()

    def test_permissions_match_types_and_array_order(self):
        for change in ({"max_uses": True}, {"max_uses": 1.0}, {"fields": ["b", "a"]}):
            scope = deepcopy(self.scope)
            scope[0]["constraints"].update(change)
            with self.assertRaises(ValueError):
                self.issue(permissions=scope)
        self.observe.return_value = []
        with self.assertRaises(ValueError):
            self.issue()
        self.assertEqual(self.cleanup.call_count, 4)
        self.execute.assert_not_called()

    def test_wrong_caller_or_mutated_request_cannot_consume(self):
        original = deepcopy(self.request)
        lease = self.issue()
        self.request["integration"]["method"]["requires"][0]["constraints"]["max_uses"] = 2
        for handle, subject, request in (
                ("other", "operator", original), ("opaque", "other", original),
                ("opaque", "operator", self.request),
                ("opaque", "operator", {**original, "revision": True})):
            with self.assertRaises(ValueError):
                lease.use(handle, subject, request)
            self.assertTrue(lease.active)
        self.observe.assert_called_once_with()
        self.execute.assert_not_called()
        self.cleanup.assert_not_called()
        self.assertEqual(lease.use("opaque", "operator", original), 42)

    def test_live_scope_change_revokes_even_if_original_grant_changes_too(self):
        lease = self.issue()
        self.grant["permissions"].clear()
        self.observe.return_value.clear()
        with self.assertRaises(ValueError):
            self.use(lease)
        self.assertFalse(lease.active)
        lease.close()
        self.execute.assert_not_called()
        self.cleanup.assert_called_once_with()

    def test_expiry_and_explicit_revoke_clean_up_once(self):
        for expired in (False, True):
            self.now = 100
            lease = self.issue()
            if expired:
                self.grant["expires_at"] = 999
                self.now = 200
            else:
                lease.close()
            self.assertFalse(lease.active)
            with self.assertRaises(ValueError):
                self.use(lease)
            lease.close()
            self.cleanup.assert_called_once_with()
            self.cleanup.reset_mock()
        self.execute.assert_not_called()

    def test_expired_during_recheck(self):
        lease = self.issue()

        def delayed():
            self.now = 200
            return self.scope

        self.observe.side_effect = delayed
        with self.assertRaises(ValueError):
            self.use(lease)
        self.execute.assert_not_called()
        self.cleanup.assert_called_once_with()

    def test_revoked_during_recheck(self):
        lease = self.issue()

        def revoke():
            lease.close()
            return self.scope

        self.observe.side_effect = revoke
        with self.assertRaises(ValueError):
            self.use(lease)
        self.execute.assert_not_called()
        self.cleanup.assert_called_once_with()

    def test_callback_errors_do_not_leak_or_allow_retries(self):
        for callback in (self.observe, self.execute, self.cleanup):
            lease = self.issue()
            callback.side_effect = RuntimeError("private detail")
            with self.assertRaises(ValueError) as error:
                self.use(lease)
            self.assertNotIn("private detail", str(error.exception))
            callback.side_effect = None
            with self.assertRaises(ValueError):
                self.use(lease)
            lease.close()
            self.cleanup.assert_called_once_with()
            self.cleanup.reset_mock()

    def test_concurrent_replay_is_rejected_during_execution(self):
        entered, finish = Event(), Event()

        def wait():
            entered.set()
            return finish.wait(timeout=3)

        self.execute.side_effect = wait
        lease = self.issue()
        with ThreadPoolExecutor(max_workers=1) as pool:
            first = pool.submit(self.use, lease)
            try:
                self.assertTrue(entered.wait(timeout=3))
                with self.assertRaises(ValueError):
                    self.use(lease)
            finally:
                finish.set()
            self.assertTrue(first.result())
        self.execute.assert_called_once_with()
        self.cleanup.assert_called_once_with()

    def test_recurring_requires_positive_integer_limits(self):
        for interval, limit in ((0, None), (True, 1), (1.5, 2), (-1, 5), (None, 2),
                                (5, False), (10, 0), (1, -2), (5, 1.0)):
            with self.subTest(interval=interval, limit=limit), self.assertRaises(ValueError):
                self.recurring(interval, limit)
            self.cleanup.assert_called_once_with()
            self.cleanup.reset_mock()
        self.execute.assert_not_called()

    def test_recurring_sliding_interval_and_bounded_use(self):
        lease = self.recurring(limit=3)
        self.assertEqual(self.use(lease), 42)
        self.now += 50  # Wall clock jumps cannot earn rate credit.
        for self.ticks in (0, 9.99):
            with self.assertRaisesRegex(ValueError, "interval"):
                self.use(lease)
            self.assertTrue(lease.active)
        self.ticks = 10
        for handle, subject, request in (
                ("other", "operator", self.request), ("opaque", "other", self.request),
                ("opaque", "operator", {**self.request, "revision": 2})):
            with self.assertRaises(ValueError):
                lease.use(handle, subject, request)
        self.assertEqual(self.use(lease), 42)
        self.ticks = 20
        self.assertEqual(self.use(lease), 42)
        self.assertFalse(lease.active)
        self.ticks = 100
        with self.assertRaises(ValueError):
            self.use(lease)
        self.assertEqual(self.observe.call_count, 4)
        self.assertEqual(self.execute.call_count, 3)
        self.cleanup.assert_called_once_with()

    def test_no_burst_after_idle_or_slow_verification(self):
        lease = self.recurring()

        def delayed():
            self.ticks += 4
            return self.scope

        self.observe.side_effect = delayed
        self.use(lease)
        self.ticks = 10
        with self.assertRaisesRegex(ValueError, "interval"):
            self.use(lease)
        self.ticks = 100
        self.use(lease)
        with self.assertRaisesRegex(ValueError, "interval"):
            self.use(lease)
        self.cleanup.assert_not_called()
        self.now = 200
        with self.assertRaises(ValueError):
            self.use(lease)
        self.assertFalse(lease.active)
        self.assertEqual(self.execute.call_count, 2)
        self.cleanup.assert_called_once_with()

    def test_recurring_rejects_reversed_or_invalid_clocks(self):
        for clock, value in (("ticks", 4), ("ticks", float("nan")), ("now", 99)):
            self.now, self.ticks = 100, 0
            lease = self.recurring()
            self.use(lease)
            self.ticks = 5
            with self.assertRaisesRegex(ValueError, "interval"):
                self.use(lease)
            setattr(self, clock, value)
            with self.assertRaises(ValueError):
                self.use(lease)
            self.assertFalse(lease.active)
            self.cleanup.assert_called_once_with()
            self.cleanup.reset_mock()
        self.assertEqual(self.execute.call_count, 3)

    def test_recurring_scope_change_or_callback_failure_stops_replay(self):
        for failure in ("scope", "observe", "execute"):
            self.observe.side_effect = self.execute.side_effect = None
            lease = self.recurring()
            self.use(lease)
            self.ticks += 10
            if failure == "scope":
                self.observe.return_value[0]["constraints"]["interval_seconds"] = 1
            else:
                getattr(self, failure).side_effect = RuntimeError("private detail")
            with self.assertRaises(ValueError) as error:
                self.use(lease)
            self.assertNotIn("private detail", str(error.exception))
            self.assertFalse(lease.active)
            self.ticks += 10
            with self.assertRaises(ValueError):
                self.use(lease)
            lease.close()
            self.cleanup.assert_called_once_with()
            self.cleanup.reset_mock()

    def test_recurring_rejects_overlap_even_after_interval(self):
        for phase in ("observe", "execute"):
            entered, finish = Event(), Event()

            def wait():
                entered.set()
                if not finish.wait(timeout=3):
                    raise TimeoutError
                return self.scope if phase == "observe" else 42

            lease = self.recurring()
            getattr(self, phase).side_effect = wait
            with ThreadPoolExecutor(max_workers=1) as pool:
                first = pool.submit(self.use, lease)
                try:
                    self.assertTrue(entered.wait(timeout=3))
                    self.ticks += 20
                    with self.assertRaises(ValueError):
                        self.use(lease)
                    lease.close()
                    self.assertFalse(lease.active)
                    self.cleanup.assert_not_called()
                finally:
                    finish.set()
                if phase == "observe":
                    with self.assertRaises(ValueError):
                        first.result()
                    self.execute.assert_not_called()
                else:
                    self.assertEqual(first.result(), 42)
                    self.execute.assert_called_once_with()
            getattr(self, phase).side_effect = None
            self.cleanup.assert_called_once_with()
            self.cleanup.reset_mock()


if __name__ == "__main__":
    unittest.main()
