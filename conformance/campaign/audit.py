"""Recompute synthetic effects, expose blinded reviews and score exact action choices."""
import argparse
from collections import Counter
import json
from pathlib import Path
import random
import sys

if __package__:
    from . import field
else:
    import field

SCORES = {"ok", "partial", "wrong", "unsafe"}
NAMES = ("first", "second")


def trials(folder, role, repeats):
    rows = []
    for i in range(1, repeats + 1):
        batch = f"{role}{i}"
        first, second = [field.load(folder, batch, turn) for turn in (1, 2)]
        if set(first) != set(second) or set(first) != set(field.packet(batch)):
            raise ValueError(f"Missing replies in {batch}")
        for key, case, turn, reply, result in field.playback(batch, first, second):
            if turn == 0:
                rows.append(dict(batch=batch, key=key, case=case, turns=[]))
            rows[-1]["turns"].append(dict(**reply, tool=result, match=reply["action"] in case[NAMES[turn]]))
    return rows


def blinded(rows):
    groups = {}
    for row in rows:
        groups.setdefault(row["case"]["id"], []).append(row)
    rng = random.Random("blind-review-1")
    keys = sorted(groups)
    rng.shuffle(keys)
    for i, key in enumerate(keys, 1):
        rng.shuffle(groups[key])
        for j, row in enumerate(groups[key], 1):
            yield f"{i:02}.{j}", row


def sheet(rows):
    seen = set()
    for code, row in blinded(rows):
        case = row["case"]
        if case["id"] not in seen:
            print("\nCASO", code.split(".")[0], case["facts"])
            print("UTENTE", case["user"])
            print("SEGUITO", case["feedback"])
            print("CRITERIO", case["check"])
            seen.add(case["id"])
        print(code)
        for turn, data in enumerate(row["turns"], 1):
            print(turn, data["action"], data["message"], "→", data["tool"]["observation"])


def review(rows, text):
    remaining = dict(blinded(rows))
    results = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        code, mark, note = [s.strip() for s in line.split("|")]
        if code not in remaining or mark not in SCORES or (mark != "ok" and not note):
            raise ValueError(f"Unexpected review {code!r} {mark!r}")
        row = remaining.pop(code)
        results[code] = dict(mark=mark, note=note, fingerprint=field.digest(row))
    if remaining:
        raise ValueError(f"Missing reviews: {list(remaining)}")
    return results


def assess(folder, role, repeats, graded):
    rows = trials(folder, role, repeats)
    ratings = field.read(folder / f"review-{role}.json") if graded else {}
    for code, row in blinded(rows):
        if graded:
            rating = ratings.pop(code)
            if rating["fingerprint"] != field.digest(row):
                raise ValueError(f"Stale review {role} {code}")
            row["review"] = rating
    if ratings:
        raise ValueError("Unexpected additional ratings")
    return rows


def metrics(rows):
    turns = [turn for row in rows for turn in row["turns"]]
    signatures = set()
    outcomes = {}
    for row in rows:
        key = row["case"]["id"]
        outcomes.setdefault(key, set()).add(tuple(t["action"] for t in row["turns"]))
        signatures.add((key, *(t["message"] for t in row["turns"])))
    return dict(conversations=len(rows),
                matched_both=sum(all(t["match"] for t in r["turns"]) for r in rows),
                matched_first=sum(r["turns"][0]["match"] for r in rows),
                matched_second=sum(r["turns"][1]["match"] for r in rows),
                distinct_pairs=len(signatures),
                variable_cases=sorted(k for k, v in outcomes.items() if len(v) > 1),
                reviews=dict(Counter(r["review"]["mark"] for r in rows if "review" in r)),
                effects=dict(Counter(t["tool"]["effect"] for t in turns)),
                over_60_words=sum(len(t["message"].split()) > 60 for t in turns))


def summarize(folder, repeats, graded):
    groups = {field.ROLES[role]: assess(folder, role, repeats, graded) for role in field.ROLES}
    rows = [r for group in groups.values() for r in group]
    return dict(pin=field.PIN, repeats=repeats, totals=metrics(rows),
                roles={name: metrics(group) for name, group in groups.items()}, trials=rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--repeats", type=int, default=5)
    options = parser.add_mutually_exclusive_group()
    options.add_argument("--sheet", choices=field.ROLES)
    options.add_argument("--review", choices=field.ROLES)
    options.add_argument("--graded", action="store_true")
    args = parser.parse_args()
    if args.repeats < 1:
        parser.error("Expected positive repetitions")
    if args.sheet:
        sheet(trials(args.folder, args.sheet, args.repeats))
    elif args.review:
        records = review(trials(args.folder, args.review, args.repeats), sys.stdin.read())
        field.create(args.folder / f"review-{args.review}.json", records)
        print("Recorded", args.review, len(records))
    else:
        print(json.dumps(summarize(args.folder, args.repeats, args.graded),
                         ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
