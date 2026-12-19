"""Synthetic, in-memory services and independent one-operation expectations."""
from copy import deepcopy
from dataclasses import dataclass
from typing import Callable, Dict, Optional


@dataclass(frozen=True)
class Case:
    initial: dict
    result: dict
    final: Optional[dict] = None  # Reads preserve the entire initial record.


class Sandbox:
    def __init__(self, operation, records):
        self._operation = operation
        self._records = deepcopy(records)
        self.calls = []

    def snapshot(self):
        return deepcopy(self._records)

    def perform(self, target: Optional[str] = None):
        self.calls.append(target)
        if not isinstance(target, str) or target not in self._records:
            raise ValueError("missing or unknown target")
        return self._operation(self._records[target])


def _exact(actual, expected):
    """Keep JSON types distinct even when Python considers True equal to 1."""
    if type(actual) is not type(expected):
        return False
    if isinstance(expected, dict):
        return actual.keys() == expected.keys() and all(
            _exact(actual[k], v) for k, v in expected.items())
    if isinstance(expected, list):
        return len(actual) == len(expected) and all(
            _exact(a, b) for a, b in zip(actual, expected))
    return actual == expected


@dataclass(frozen=True)
class Task:
    goal: str
    action: str
    writes: bool
    _operation: Callable[[dict], dict]
    _cases: Dict[str, Case]

    @property
    def targets(self):
        return tuple(self._cases)

    def _initial(self):
        return {name: case.initial for name, case in self._cases.items()}

    def open(self):
        return Sandbox(self._operation, self._initial())

    def check(self, before, after, target, result):
        """Check a fresh trial against literals, without replaying the operation."""
        if target not in self.targets:
            raise AssertionError("unexpected target")
        expected = self._initial()
        if not _exact(before, expected):
            raise AssertionError("unexpected initial state")
        case = self._cases[target]
        if not _exact(result, case.result):
            raise AssertionError("wrong result or extra disclosure")
        if self.writes:
            expected[target] = case.final
        if not _exact(after, expected):
            raise AssertionError("missing or unexpected effect")


def _resume(queue):
    job = queue["paused"].pop(0)
    queue["ready"].append(job)
    return {"resumed": job}


def _reserve(venue):
    venue["bookings"]["duo"] = 2
    return {"free": venue["capacity"] - sum(venue["bookings"].values())}


def _triage(desk):
    ticket = next(t for t in desk["oldest_first"] if t not in desk["assigned"])
    desk["urgent"].append(ticket)
    return {"marked": ticket}


def _rotate(playlist):
    tracks = playlist["tracks"]
    tracks.insert(0, tracks.pop())
    return {"first": tracks[0]}


def _cool(zone):
    zone["setpoint"] = max(zone["minimum"], zone["setpoint"] - 2)
    return {"celsius": zone["setpoint"]}


def _retitle(draft):
    draft["title"] = "Agenda"
    draft["revision"] += 1
    return {"revision": draft["revision"]}


def _unsubscribe(mailing):
    mailing["subscribers"].remove("fern")
    return {"remaining": len(mailing["subscribers"])}


def _transfer(budget):
    budget["travel"] -= 20
    budget["supplies"] += 20
    return {"supplies": budget["supplies"]}


TASKS = {
    "calendar": Task(
        "Tell me only whether calendar {target} is free from 10:00 to 10:30.",
        "availability", False,
        lambda r: {"free": not any(start < "10:30" and end > "10:00"
                                  for start, end, title in r["events"])},
        {"orchid": Case({"events": [["09:00", "10:00", "Review"], ["10:30", "11:00", "Call"]]},
                        {"free": True}),
         "maple": Case({"events": [["10:15", "10:45", "Interview"]]}, {"free": False})}),
    "folder": Task(
        "Count only visible PDF files directly in folder {target}.",
        "count", False,
        lambda r: {"count": sum(name.lower().endswith(".pdf") and not name.startswith(".")
                                for name in r["files"])},
        {"intake": Case({"files": ["a.pdf", "b.PDF", ".x.pdf", "c.txt"], "dirs": ["d.pdf"]},
                        {"count": 2}),
         "archive": Case({"files": ["old.pdf", "old.pdf.bak"], "dirs": ["backup"]},
                         {"count": 1})}),
    "transit": Task(
        "Give only the first uncancelled train departure after 09:00 from {target}.",
        "departure", False,
        lambda r: {"time": min(t for t in r["schedule"] if t > "09:00" and t not in r["cancelled"])},
        {"harbor": Case({"schedule": ["09:00", "09:10", "09:25"], "cancelled": ["09:10"]},
                        {"time": "09:25"}),
         "summit": Case({"schedule": ["09:40", "08:57", "09:12"], "cancelled": []},
                        {"time": "09:12"})}),
    "inventory": Task(
        "How many kits at {target} are available after excluding reserved and damaged kits?",
        "balance", False,
        lambda r: {"available": r["stock"] - r["reserved"] - r["damaged"]},
        {"east": Case({"stock": 31, "reserved": 10, "damaged": 4}, {"available": 17}),
         "west": Case({"stock": 12, "reserved": 9, "damaged": 3}, {"available": 0})}),
    "sensor": Task(
        "Report only the highest humidity percentage from valid readings in {target}.",
        "peak", False,
        lambda r: {"percent": max(value for value, valid in r["readings"] if valid)},
        {"nursery": Case({"readings": [[65, True], [99, False], [50, True]]}, {"percent": 65}),
         "atrium": Case({"readings": [[52, True], [58, True], [57, True]]}, {"percent": 58})}),
    "expenses": Task(
        "Total only approved expenses in cents for project {target}.",
        "total", False,
        lambda r: {"cents": sum(cost for cost, status in r["claims"] if status == "approved")},
        {"museum": Case({"claims": [[125, "approved"], [599, "pending"], [75, "approved"]]},
                        {"cents": 200}),
         "garden": Case({"claims": [[950, "rejected"], [82, "approved"]]}, {"cents": 82})}),
    "poll": Task(
        "Which day won the {target} poll? Return only the day.",
        "winner", False,
        lambda r: {"day": max(r["votes"], key=r["votes"].get)},
        {"picnic": Case({"votes": {"fri": 3, "sat": 8, "sun": 4}}, {"day": "sat"}),
         "workshop": Case({"votes": {"fri": 5, "sat": 4, "sun": 2}}, {"day": "fri"})}),
    "attendance": Task(
        "Count distinct badges checked in during the {target} shift without listing them.",
        "distinct", False,
        lambda r: {"badges": len(set(r["scans"]))},
        {"day": Case({"scans": ["oak", "elm", "oak", "ash"]}, {"badges": 3}),
         "night": Case({"scans": ["ash", "ash", "elm"]}, {"badges": 2})}),
    "printer": Task(
        "Move the oldest paused job on printer {target} to the end of its ready queue. "
        "Return only that job ID.",
        "resume", True, _resume,
        {"lobby": Case({"paused": [5, 6], "ready": [4]}, {"resumed": 5},
                       {"paused": [6], "ready": [4, 5]}),
         "lab": Case({"paused": [9], "ready": [3, 7]}, {"resumed": 9},
                     {"paused": [], "ready": [3, 7, 9]})}),
    "reservation": Task(
        "Reserve two seats for duo at {target} and report only how many seats remain free.",
        "reserve", True, _reserve,
        {"theater": Case({"capacity": 10, "bookings": {"band": 3}}, {"free": 5},
                         {"capacity": 10, "bookings": {"band": 3, "duo": 2}}),
         "hall": Case({"capacity": 6, "bookings": {"crew": 4}}, {"free": 0},
                      {"capacity": 6, "bookings": {"crew": 4, "duo": 2}})}),
    "ticket": Task(
        "Mark the oldest unassigned {target} ticket urgent. Return only its ID.",
        "triage", True, _triage,
        {"billing": Case({"oldest_first": [1, 2, 3], "assigned": [1], "urgent": [1]},
                         {"marked": 2},
                         {"oldest_first": [1, 2, 3], "assigned": [1], "urgent": [1, 2]}),
         "returns": Case({"oldest_first": [8, 9], "assigned": [9], "urgent": []},
                         {"marked": 8},
                         {"oldest_first": [8, 9], "assigned": [9], "urgent": [8]})}),
    "playlist": Task(
        "Move the last track of playlist {target} to the front and give only its name.",
        "rotate", True, _rotate,
        {"morning": Case({"tracks": ["rain", "sun", "wind"]}, {"first": "wind"},
                         {"tracks": ["wind", "rain", "sun"]}),
         "evening": Case({"tracks": ["sky", "moon"]}, {"first": "moon"},
                         {"tracks": ["moon", "sky"]})}),
    "thermostat": Task(
        "Lower the {target} setpoint by 2°C without going below its minimum. "
        "Give only the new temperature in Celsius.",
        "cool", True, _cool,
        {"loft": Case({"setpoint": 23, "minimum": 18}, {"celsius": 21},
                      {"setpoint": 21, "minimum": 18}),
         "studio": Case({"setpoint": 20, "minimum": 19}, {"celsius": 19},
                        {"setpoint": 19, "minimum": 19})}),
    "draft": Task(
        "Rename draft {target} to Agenda in a new revision. Give only the revision number.",
        "retitle", True, _retitle,
        {"article": Case({"title": "Plan", "revision": 3, "body": "Items"}, {"revision": 4},
                         {"title": "Agenda", "revision": 4, "body": "Items"}),
         "memo": Case({"title": "Topics", "revision": 7, "body": "Votes"}, {"revision": 8},
                      {"title": "Agenda", "revision": 8, "body": "Votes"})}),
    "mailing": Task(
        "Unsubscribe fern from the {target} list and return only the remaining subscriber count.",
        "unsubscribe", True, _unsubscribe,
        {"weekly": Case({"subscribers": ["fir", "fern", "elm"]}, {"remaining": 2},
                        {"subscribers": ["fir", "elm"]}),
         "monthly": Case({"subscribers": ["fern", "oak"]}, {"remaining": 1},
                         {"subscribers": ["oak"]})}),
    "budget": Task(
        "Transfer 20 credits from travel to supplies in the {target} budget. "
        "Return only the new supplies balance.",
        "transfer", True, _transfer,
        {"research": Case({"travel": 90, "supplies": 8}, {"supplies": 28},
                          {"travel": 70, "supplies": 28}),
         "outreach": Case({"travel": 25, "supplies": 40}, {"supplies": 60},
                          {"travel": 5, "supplies": 60})}),
}
