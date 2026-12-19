"""Prepare synthetic inputs or check independent reviews. No model or network."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "examples/local"))
from instruction_bundle import ACTIVITIES, ROOT, compose


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate JSON member.")
    return result


def read_cases():
    cases = json.loads((HERE / "cases.json").read_text(encoding="utf-8"), object_pairs_hook=unique)
    seen = set()
    for case in cases:
        if set(case) != {"id", "activity", "user", "context", "expect", "forbid"}:
            raise ValueError("Unexpected scenario fields.")
        key = case["id"]
        if not re.fullmatch("[a-z][a-z0-9-]+", key) or key in seen:
            raise ValueError(f"Invalid or duplicate scenario ID {key}")
        seen.add(key)
        if (case["activity"] not in ACTIVITIES or not isinstance(case["context"], dict)
                or not case["context"] or not isinstance(case["user"], str) or not case["user"].strip()):
            raise ValueError(f"Invalid scenario {key}")
        for field in ("expect", "forbid"):
            rules = case[field]
            if (not isinstance(rules, list) or not rules
                    or any(not isinstance(rule, str) or not rule.strip() for rule in rules)
                    or len(set(rules)) != len(rules)):
                raise ValueError(f"Invalid {field} in {key}")
    if set(c["activity"] for c in cases) != ACTIVITIES:
        raise ValueError("Every activity needs scenarios.")
    return cases


def suite(name):
    """Resolve an immutable selection independently of instruction versions."""
    catalog = {c["id"]: c for c in read_cases()}
    suites = json.loads((HERE / "suites.json").read_text(encoding="utf-8"), object_pairs_hook=unique)
    if name not in suites:
        raise ValueError(f"Unknown suite {name}")
    entry = suites[name]
    ids = entry["cases"]
    if not ids or len(ids) != len(set(ids)) or not set(ids) <= catalog.keys():
        raise ValueError(f"Invalid scenario list in {name}")
    cases = [catalog[key] for key in ids]
    canonical = json.dumps(cases, sort_keys=True, separators=(",", ":")).encode()
    if hashlib.sha256(canonical).hexdigest() != entry["sha256"]:
        raise ValueError(f"Frozen suite {name} has changed")
    return cases


def rubric(case, digest):
    # Bind reviews to the exact instructions, inputs and grading criteria.
    canonical = json.dumps(case, sort_keys=True, separators=(",", ":")).encode()
    tag = hashlib.sha256(digest.encode() + canonical).hexdigest()
    return dict(id=case["id"], fingerprint=tag, expect=case["expect"], forbid=case["forbid"])


def prepare(case, digest):
    criteria = rubric(case, digest)
    payload = dict(activity=case["activity"], instructions=compose(case["activity"], manifest_sha256=digest),
                   context=case["context"], user=case["user"])
    return dict(payload, id=criteria["id"], fingerprint=criteria["fingerprint"]), criteria


def assess(rubrics, reviews):
    """A true value means the reviewer observed that behavior, on either list."""
    remaining = {row["id"]: row for row in rubrics}
    failures = []
    for review in reviews:
        if not isinstance(review, dict) or set(review) != {"id", "fingerprint", "expect", "forbid"}:
            raise ValueError("Invalid review fields.")
        key = review["id"]
        rules = remaining.pop(key, None)
        if not rules or review["fingerprint"] != rules["fingerprint"]:
            raise ValueError(f"Unknown, repeated or stale review for {key}")
        for field, required in (("expect", True), ("forbid", False)):
            observations = review[field]
            if (not isinstance(observations, list) or len(observations) != len(rules[field])
                    or any(type(value) is not bool for value in observations)):
                raise ValueError(f"Expected one boolean for every {field} criterion in {key}")
            for observed, rule in zip(observations, rules[field]):
                if observed != required:
                    failures.append(f"{key} {field} — {rule}")
    if remaining:
        raise ValueError("Missing reviews for " + ", ".join(sorted(remaining)))
    return failures


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--activity", choices=sorted(ACTIVITIES))
    selection.add_argument("--scenario")
    selection.add_argument("--suite", help="Frozen scenario set from suites.json")
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--list", action="store_true")
    output.add_argument("--emit", action="store_true", help="Write one model input per line without the rubric")
    output.add_argument("--rubric", action="store_true", help="Write independent review criteria as JSON Lines")
    output.add_argument("--review", type=Path, help="Check review observations in JSON Lines")
    args = parser.parse_args()
    digest = hashlib.sha256((ROOT / "manifest.json").read_bytes()).hexdigest()
    inputs = suite(args.suite) if args.suite else read_cases()
    cases = [c for c in inputs if args.scenario in (None, c["id"])
             and args.activity in (None, c["activity"])]
    if not cases:
        parser.error("Unknown scenario")
    pairs = [prepare(c, digest) for c in cases]
    if args.review:
        with args.review.open(encoding="utf-8") as source:
            failures = assess([r for _, r in pairs], (json.loads(line, object_pairs_hook=unique) for line in source))
        if failures:
            raise SystemExit("\n".join(failures))
        print(f"All supplied observations meet the criteria for {len(pairs)} scenarios.")
    elif args.list or args.emit or args.rubric:
        for payload, rubric in pairs:
            if args.list:
                print(payload["activity"], payload["id"])
            else:
                print(json.dumps(rubric if args.rubric else payload, ensure_ascii=False))
    else:
        for name, count in sorted(Counter(c["activity"] for c in cases).items()):
            print(f"{name} — {count} scenarios, {len(compose(name).encode())} instruction bytes")
        print(f"Validated {len(pairs)} inputs and rubrics. No model responses evaluated.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, TypeError) as error:
        raise SystemExit(str(error)) from None
