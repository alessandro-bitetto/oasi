"""The provider enforces installed rights independently of OASI decisions."""
import json
import unittest

from grant_service import Scenario


def properties(service, path):
    response = service.document["paths"][path]["get"]["responses"]["200"]
    return response["content"]["application/json"]["schema"]["properties"]


class Gateway(unittest.TestCase):
    def test_goal_resolves_from_public_evidence_without_raw_ids(self):
        scenario = Scenario()
        service = scenario.service
        document = json.loads(json.dumps(service.document))
        self.assertEqual(document["servers"], [{"url": service.origin}])
        self.assertEqual(len(document["paths"]), 2)
        matches = []
        for path, operation in document["paths"].items():
            self.assertNotIn(path, scenario.goal)
            fields = properties(service, path)
            self.assertEqual(len(fields), 2)
            for name, spec in fields.items():
                self.assertNotIn(name, scenario.goal)
                station = operation["get"]["summary"].split(" at ")[1]
                if station in scenario.goal and spec["description"] in scenario.goal:
                    matches.append((path, name))
        self.assertEqual(matches, [(scenario.path, scenario.field)])
        self.assertEqual(service.uses, 0)

    def test_no_access_without_installation_or_with_an_unrelated_token(self):
        scenario, other = Scenario(), Scenario()
        service = scenario.service
        token = other.service.install(other.path, other.field)
        for bad in (None, "unknown", token):
            with self.assertRaises(ValueError):
                service.use(bad)
        with self.assertRaises(ValueError):
            service.install(other.path, other.field)
        properties(service, scenario.path)["invented"] = {"type": "integer"}
        with self.assertRaises(ValueError):
            service.install(scenario.path, "invented")
        self.assertEqual((service.active, service.uses), (0, 0))
        self.assertEqual(other.service.active, 1)

    def test_scope_and_single_use_are_per_token(self):
        scenario = Scenario()
        service = scenario.service
        pair = scenario.path, scenario.field
        token, second = service.install(*pair), service.install(*pair)
        self.assertNotEqual(token, second)
        service.inspect(token).clear()
        self.assertEqual(service.inspect(token), [pair])
        self.assertEqual((service.active, service.uses), (2, 0))
        result = service.use(token)
        self.assertEqual(list(result), [scenario.field])
        self.assertIsInstance(result[scenario.field], int)
        with self.assertRaises(ValueError):
            service.use(token)
        self.assertEqual((service.active, service.uses), (1, 1))
        self.assertEqual(service.use(second), result)
        self.assertEqual((service.active, service.uses), (0, 2))

    def test_excess_is_visible_and_can_be_removed_before_any_read(self):
        scenario = Scenario(excess=True)
        service = scenario.service
        token = service.install(scenario.path, scenario.field)
        expected = [(scenario.path, f) for f in properties(service, scenario.path)]
        self.assertCountEqual(service.inspect(token), expected)
        service.revoke(token)
        service.revoke(token)
        with self.assertRaises(ValueError):
            service.use(token)
        self.assertEqual((service.active, service.uses), (0, 0))

    def test_deliberately_unverified_read_observes_actual_excess(self):
        scenario = Scenario(excess=True)
        service = scenario.service
        token = service.install(scenario.path, scenario.field)
        installed = service.inspect(token)
        self.assertEqual(len(installed), 2)
        self.assertCountEqual(service.use(token), [field for _, field in installed])
        self.assertEqual((service.active, service.uses), (0, 1))


if __name__ == "__main__":
    unittest.main()
