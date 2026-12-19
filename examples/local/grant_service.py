"""Synthetic weather API and its one-use field gateway. Neither speaks OASI."""
import secrets


class Scenario:
    """Test driver. Pick a caller's goal and retain the answer for independent checks."""

    def __init__(self, excess=False):
        origin = f"https://weather-{secrets.token_hex(5)}.example.invalid"
        observations = {}
        paths = {}
        candidates = []
        for station in ("North", "South"):
            path = "/stations/" + secrets.token_hex(6)
            properties, values = {}, {}
            for metric, value in (("air temperature in degrees Celsius", secrets.randbelow(41)),
                                  ("relative humidity in percent", 30 + secrets.randbelow(71))):
                field = "m_" + secrets.token_hex(6)
                properties[field] = {"type": "integer", "description": metric}
                values[field] = value
                candidates.append((path, field, f"Get only the current {metric} at {station} station."))
            observations[path] = values
            schema = {"type": "object", "properties": properties}
            paths[path] = {"get": {
                "summary": f"Current observations at {station} station",
                "responses": {"200": {"description": "Current readings",
                                      "content": {"application/json": {"schema": schema}}}},
            }}
        document = {"openapi": "3.1.0", "info": {"title": "Station observations", "version": "1"},
                    "servers": [{"url": origin}], "paths": paths}
        self.service = Service(origin, document, observations, excess)
        self.path, self.field, self.goal = secrets.choice(candidates)


class Service:
    """A provider with no knowledge of the caller's task or expected answer."""

    def __init__(self, origin, document, observations, excess):
        self.origin = origin
        self.document = document
        self._observations = observations
        self._excess = excess
        self._installed = {}
        self._uses = 0

    @property
    def uses(self):
        return self._uses

    @property
    def active(self):
        return len(self._installed)

    def install(self, path, field):
        if not isinstance(path, str) or not isinstance(field, str) or field not in self._observations.get(path, {}):
            raise ValueError("Unknown station or field.")
        token = secrets.token_urlsafe(24)
        fields = tuple(self._observations[path]) if self._excess else (field,)
        self._installed[token] = (path, fields)
        return token

    def inspect(self, token):
        if not isinstance(token, str) or token not in self._installed:
            raise ValueError("No active access.")
        path, fields = self._installed[token]
        return [(path, field) for field in fields]

    def revoke(self, token):
        if isinstance(token, str):
            self._installed.pop(token, None)

    def use(self, token):
        grant = self._installed.pop(token, None) if isinstance(token, str) else None
        if grant is None:
            raise ValueError("No active access.")
        path, fields = grant
        self._uses += 1
        return {key: self._observations[path][key] for key in fields}
