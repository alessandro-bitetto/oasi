"""Compare complete repeated reviews on the same frozen scenarios."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re

if __package__:
    from . import check
else:
    import check


def summarize(cases, pin, files):
    rubrics = [check.rubric(c, pin) for c in cases]
    misses, complete = Counter(), Counter()
    for path in files:
        with path.open(encoding="utf-8") as f:
            rows = [json.loads(line, object_pairs_hook=check.unique) for line in f]
        check.assess(rubrics, rows)  # Reject stale, duplicate, malformed and incomplete reviews.
        by_id = {row["id"]: row for row in rows}
        for c in cases:
            row = by_id[c["id"]]
            failed = [(c["id"], side, i) for side in ("expect", "forbid")
                      for i, observed in enumerate(row[side]) if observed != (side == "expect")]
            misses.update(failed)
            complete[c["activity"]] += int(not failed)
    summary = dict(manifest=pin, evaluated=len(files) * len(cases), complete=sum(complete.values()),
                   complete_by_activity=dict(complete), missed_checks=sum(misses.values()))
    return summary, misses


def compare(name, before_pin, before, after):
    cases = check.suite(name)
    if not before or len(before) != len(after):
        raise ValueError("Provide the same positive number of complete runs on each side")
    if len({p.resolve() for p in before + after}) != len(before + after):
        raise ValueError("Repeated review path")
    if not re.fullmatch("[0-9a-f]{64}", before_pin):
        raise ValueError("Expected the earlier manifest SHA-256")
    pin = hashlib.sha256((check.ROOT / "manifest.json").read_bytes()).hexdigest()
    for activity in {c["activity"] for c in cases}:
        check.compose(activity, manifest_sha256=pin)
    baseline, left = summarize(cases, before_pin, before)
    candidate, right = summarize(cases, pin, after)
    catalog = {c["id"]: c for c in cases}
    issues = []
    for key in sorted(left.keys() | right.keys()):
        scenario, side, index = key
        a, b = left[key], right[key]
        if not b:
            change = "cleared"
        elif not a:
            change = "new"
        else:
            change = "increased" if b > a else "decreased" if b < a else "unchanged"
        issues.append(dict(scenario=scenario, check=f"{side}-{index+1}",
                           criterion=catalog[scenario][side][index], before=a, after=b, change=change))
    return dict(suite=name, repeats=len(before), before=baseline, after=candidate, issues=issues)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", required=True)
    parser.add_argument("--before-pin", required=True)
    parser.add_argument("--before", type=Path, nargs="+", required=True)
    parser.add_argument("--after", type=Path, nargs="+", required=True)
    args = parser.parse_args()
    try:
        report = compare(args.suite, args.before_pin, args.before, args.after)
    except (ValueError, OSError, TypeError) as error:
        parser.error(str(error))
    print(json.dumps(report, ensure_ascii=False, indent=2))
    if report["after"]["missed_checks"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
