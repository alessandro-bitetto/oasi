"""Summarise the complete panel. Run status.py and firsttry.py first."""
import json
import os
import pathlib
import statistics
from collections import Counter

REPO = pathlib.Path(__file__).resolve().parents[3]
SUITE = pathlib.Path(os.environ.get('OASI_SUITE', REPO.parent / 'suite-results')).resolve()


def read(path):
    return json.loads(path.read_text())


def first_pass(rows):
    # The first author's experience is distinct from a reviewer's later corrections.
    ratings, runs, first_rehearsals = [], [], []
    for row in rows:
        folder = pathlib.Path(row['folder'])
        try:
            score = read(folder / 'report.json')['easy']
        except (OSError, KeyError, ValueError, TypeError):
            score = None
        if type(score) is int and 1 <= score <= 5:
            ratings.append(score)
        log = folder / 'tool.log'
        if log.exists():
            commands = [line.split() for line in log.read_text().splitlines() if line.strip()]
            attempts = [code for _, command, code in commands if command == 'rehearse']
            if attempts:
                runs.append(len(attempts))
                first_rehearsals.append(attempts[0] == '0')
    return {
        'tests': len(rows),
        'first_delivery_green': sum(row['green'] for row in rows),
        'first_rehearsal_green': sum(first_rehearsals),
        'rehearsal_logs': len(runs),
        'median_rehearsals': statistics.median(runs) if runs else None,
        'ratings': dict(sorted(Counter(ratings).items())),
        'missing_ratings': len(rows) - len(ratings),
        'median_rating': statistics.median(ratings) if ratings else None,
        'rated_4_or_5': sum(score >= 4 for score in ratings),
    }


def final_pass(rows):
    green = [r['facts'] for r in rows if r['green']]
    return {
        'tests': len(rows), 'green': len(green),
        'automation': Counter(r['automation'] for r in green),
        'observation': Counter(r['rehearsed_observation'] for r in green),
        'expiry': Counter(r['expiry'] for r in green),
        'removal': Counter(r['removal'] for r in green),
        'automatic_with_service_readback': sum(
            r['automation'] == 'automatic' and r['rehearsed_observation'] == 'service' for r in green),
    }


def main():
    services = read(REPO / 'trials/suite/services.json')
    expected = {f"{s['id']}#{i}" for s in services for i in (1, 2, 3)}
    results = read(SUITE / 'results.json')
    rows = results['results']
    first = {r['test']: r for r in read(SUITE / 'firsttry.json') if r['try'] == 1}
    if len(rows) != len(expected) or {r['test'] for r in rows} != expected or first.keys() != expected:
        raise SystemExit('Expected three distinct runs of every service. Run status.py and firsttry.py on the full ledger.')
    models = {k: v.get('author', 'unspecified') for k, v in first.items()}
    out = {'summary': results['summary'], 'initial': first_pass(first.values()), 'final': final_pass(rows), 'by_author': {}}
    for model in sorted(set(models.values())):
        out['by_author'][model] = {
            'initial': first_pass([r for k, r in first.items() if models[k] == model]),
            'final': final_pass([r for r in rows if models[r['test']] == model]),
        }
    out['unanimously_automatic'] = sum(
        s['agree_on_automation'] and s['automation'] == ['automatic'] for s in results['services'])
    out['disagreements'] = [s['service'] for s in results['services'] if len(s['automation']) > 1]
    area = SUITE / 'audit'
    if (area / 'plan.json').exists():
        selected = read(area / 'selection.json')
        audits = {}
        for entry in read(area / 'plan.json'):
            path = pathlib.Path(entry['output'])
            if path.exists():
                audits.setdefault(entry['test'], []).append((entry['try'], read(path)))
        out['audit'] = {}
        for kind in sorted(set(selected.values())):
            tests = [test for test, reason in selected.items() if reason == kind]
            done = [sorted(audits[t], key=lambda entry: entry[0]) for t in tests if t in audits]
            out['audit'][kind] = {
                'selected': len(tests), 'audited': len(done),
                'first': Counter(a[0][1]['faithful'] for a in done),
                'first_class': Counter(a[0][1]['class'] for a in done),
                'latest_audited': Counter(a[-1][1]['faithful'] for a in done),
                'rechecked': sum(len(a) > 1 for a in done),
            }
    text = json.dumps(out, indent=2)
    (SUITE / 'summary.json').write_text(text + '\n')
    print(text)


if __name__ == '__main__':
    main()
