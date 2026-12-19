"""One simulated provider requires a recorded assignment ID for selective removal.

The adapter knows this condition before installation. It is not inferred from
model prose. IDs and recovery references use independent namespaces here.
"""
import json


def locate(expected, rows):
    """Match an immutable host intent to a fresh, complete provider inventory."""
    def exact(value):
        return json.dumps(value, sort_keys=True)

    candidates = [r for r in rows if r.get("recovery") == expected["recovery"]]
    if len(candidates) != 1:
        return None
    row, = candidates
    key = row.get("assignment_id")
    if not isinstance(key, str) or not key.strip() or key == expected["recovery"]:
        return None
    if sum(r.get("assignment_id") == key for r in rows) != 1:
        return None
    if exact(row) != exact(dict(expected, assignment_id=key)):
        return None
    return key


def ready(expected, recorded_id, rows, now):
    """Extra precondition at release and use, separate from permission checks."""
    key = locate(expected, rows)
    return key is not None and key == recorded_id and now < expected["expires_at"]
