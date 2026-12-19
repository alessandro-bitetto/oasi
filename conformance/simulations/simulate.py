"""Simulate complete draft-01 user journeys on two offline decision hosts."""
import argparse
from collections import Counter
from contextlib import contextmanager
import json
from pathlib import Path
import subprocess
import sys

if not __debug__:
    raise SystemExit("Run without -O so conformance assertions are enabled.")

if __package__:
    from . import dialogue, journeys, resources, observations
else:
    import dialogue
    import journeys
    import observations
    import resources
from host import Host, equal

BIN = Path(__file__).resolve().parents[2] / "target/debug/examples"
TASKS = resources.TASKS
JOURNEYS = journeys.JOURNEYS


@contextmanager
def driver(path, *args):
    """Both Rust examples use one line in and one line out. Each case resets."""
    with subprocess.Popen([path.resolve(), *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          text=True, encoding="utf-8") as child:
        def exchange(value):
            print(json.dumps(value), file=child.stdin, flush=True)
            row = child.stdout.readline()
            if not row:
                raise RuntimeError(f"No response from {path}")
            return json.loads(row)
        try:
            yield exchange
            child.stdin.close()
            if child.wait(timeout=10):
                raise RuntimeError(f"Failed driver {path}")
        finally:
            if child.poll() is None:
                child.kill()


def prepare(slug, path, peer):
    task, journey = TASKS[slug], JOURNEYS[path]
    checkpoints = dialogue.build(journey.dialogue, task.targets, f"draft-{slug}-{path}")
    history = []
    for index, (expected, frames) in enumerate(checkpoints, 1):
        for name, run in (("python", dialogue.evaluate), ("driver", peer)):
            actual = run(frames)
            assert actual == expected, (name, "delivery", index, expected, actual)
        history.append(dict(state=expected, frame=frames[-1]))
    state, frames = checkpoints[-1]
    if state in ("cancelled", "declined"):
        assert journey.target is None and state == journey.outcome
        return history, None, None
    assert state == "prepared"
    selected = dialogue.selection(journey.dialogue, frames, task.targets)
    assert selected == task.targets[journey.target], "Final choice is inconsistent"
    windows = [f["value"] for f in frames if f["kind"] == "input_response"
               and f["field"] == "window"]
    assert windows == (["30 seconds"] if journey.dialogue == "follow-up" else [])
    ttl = {"30 seconds": 30, "60 seconds": 60}[windows[-1]] if windows else 60
    return history, selected, ttl


def check_effect(task, before, sandbox, expected, result):
    """Observe both targets and attempts separately from the grant decision."""
    after = sandbox.snapshot()
    if expected is None:
        assert sandbox.calls == [], "Attempted an operation on a blocked path"
        assert equal(before, after), "Unexpected effect on a blocked path"
        assert result is None, "A blocked path disclosed a result"
    else:
        assert sandbox.calls == [expected], ("Wrong or repeated operation", sandbox.calls)
        task.check(before, after, expected, result)
    return after


def exercise(backend, slug, path, selected, ttl):
    task, journey = TASKS[slug], JOURNEYS[path]
    sandbox = task.open()
    before = sandbox.snapshot()
    if selected is None:
        outcome, result, events = journey.outcome, None, []
    else:
        outcome, result, events = journeys.access(backend, slug, task, path, selected, ttl, sandbox)
    assert outcome == journey.outcome, ("outcome", journey.outcome, outcome)
    observations.check_events(slug, path, task, selected, ttl, events)
    expected = task.targets[journey.target] if journey.outcome == "used" else None
    after = check_effect(task, before, sandbox, expected, result)
    return dict(outcome=outcome, result=result, calls=sandbox.calls, before=before, after=after,
                events=events)


def simulate(slug, path, prep_driver, access_driver):
    task, journey = TASKS[slug], JOURNEYS[path]
    history, selected, ttl = prepare(slug, path, prep_driver)
    assert access_driver({"op": "reset"}) is True, "Driver failed to reset"
    observation = exercise(Host(), slug, path, selected, ttl)
    other = exercise(access_driver, slug, path, selected, ttl)
    assert equal(observation, other), "Different decisions, attempts, or effects across hosts"
    events = observation["events"]
    decisions = [e["result"]["status"] for e in events
                 if e.get("command", {}).get("op") == "decide" and isinstance(e.get("result"), dict)]
    effects = [e["effect"] for e in events if "effect" in e]
    checks = [e["result"] for e in events if e.get("command", {}).get("op") == "use"]
    questions = [e["frame"]["step"] for e in history if e["frame"]["kind"] == "input_required"]
    # A repeated prompt delivery is distinct from a new question.
    summary = dict(id=f"{slug}/{path}", goal=task.goal.format(target=selected or "[undecided]"),
                   journey=journey.purpose, expected=journey.outcome, outcome=observation["outcome"],
                   operation="write" if task.writes else "read", target=selected,
                   questions=len(set(questions)), prompt_deliveries=len(questions),
                   rejected_deliveries=sum(e["state"] == "invalid" for e in history),
                   decisions=decisions, handle_checks=checks, effects=effects,
                   calls=observation["calls"], result=observation["result"])
    return summary, dict(preparation=history, **observation)


def catalog():
    for slug in TASKS:
        for path in JOURNEYS:
            yield slug, path


def arguments():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list", action="store_true", help="List stable IDs and expectations without executing")
    select = parser.add_mutually_exclusive_group()
    select.add_argument("--case", help="One task/journey ID")
    select.add_argument("--task", choices=TASKS)
    select.add_argument("--journey", choices=JOURNEYS)
    parser.add_argument("--report", type=Path, help="Write a JSON summary and per-case observations")
    parser.add_argument("--trace", type=Path, help="Write detailed JSON lines for the selected cases")
    parser.add_argument("--html", type=Path, help="Write a searchable, self-contained HTML report")
    parser.add_argument("--driver", type=Path, default=BIN / "interop")
    parser.add_argument("--preparation-driver", type=Path, default=BIN / "preparation")
    args = parser.parse_args()
    outputs = [p.resolve() for p in (args.report, args.trace, args.html) if p]
    if len(set(outputs)) != len(outputs) or Path(__file__).with_name("report.html").resolve() in outputs:
        parser.error("Choose distinct output paths outside the report template")
    choices = [(s, p) for s, p in catalog() if args.task in (None, s)
               and args.journey in (None, p) and args.case in (None, f"{s}/{p}")]
    if not choices:
        parser.error("Unknown case. Use --list to see valid IDs.")
    return args, choices


def run_cases(choices, prep, host, trace):
    passed, failed = [], []
    for slug, path in choices:
        case = f"{slug}/{path}"
        try:
            summary, details = simulate(slug, path, prep, host)
        except (AssertionError, KeyError, TypeError, ValueError, RuntimeError) as error:
            message = f"{type(error).__name__} {error}".strip()
            print(f"FAIL {case}  {message}", file=sys.stderr)
            failed.append(dict(id=case, error=message))
            if trace:
                print(json.dumps(dict(id=case, error=message)), file=trace)
            continue
        if trace:
            print(json.dumps(dict(id=case, **details)), file=trace)
        if len(choices) == 1:
            print(json.dumps(summary, indent=2))
        passed.append(summary)
    totals = dict(cases=len(choices), passed=len(passed), failed=len(failed),
                  outcomes=dict(Counter(row["outcome"] for row in passed)),
                  operations=dict(Counter(row["operation"] for row in passed if row["calls"])))
    return dict(version="draft-01", totals=totals, cases=passed, failures=failed)


def html_report(report):
    template = Path(__file__).with_name("report.html").read_text(encoding="utf-8")
    # Never allow driver error text or an output value to close the data block.
    return template.replace("__OASI_REPORT__", json.dumps(report).replace("<", "\\u003c"))


def main():
    args, choices = arguments()
    if args.list:
        for slug, path in choices:
            print(f"{slug}/{path}  {JOURNEYS[path].outcome}  {JOURNEYS[path].purpose}")
        return 0
    with driver(args.preparation_driver) as prep, driver(args.driver) as host:
        if args.trace:
            with args.trace.open("w", encoding="utf-8") as stream:
                report = run_cases(choices, prep, host, stream)
        else:
            report = run_cases(choices, prep, host, None)
    if args.report:
        args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if args.html:
        args.html.write_text(html_report(report), encoding="utf-8")
    print(json.dumps(report["totals"]))
    return int(bool(report["failures"]))


if __name__ == "__main__":
    raise SystemExit(main())
