"""Judges the latest try of every test in the ledger and prints what matters for the next step.
Usage: status.py [wave] [--findings] [--failures]"""
import json
import os
import pathlib
import subprocess
import sys
from collections import Counter
from datetime import datetime

REPO = pathlib.Path(__file__).resolve().parents[3]
SUITE = pathlib.Path(os.environ.get('OASI_SUITE', pathlib.Path(__file__).resolve().parents[4] / 'suite-results')).resolve()
args = [a for a in sys.argv[1:] if not a.startswith('--')]
flags = {a for a in sys.argv[1:] if a.startswith('--')}
ledger = json.loads((SUITE / 'ledger.json').read_text())
latest = {}
for entry in ledger:
    key = (entry['service'], entry['attempt'])
    if key not in latest or entry['try'] > latest[key]['try']:
        latest[key] = entry
tests = [entry for entry in latest.values() if not args or entry['wave'] in args]
# A single-wave check must never replace the inputs of the full audit.
manifest = SUITE / ('subset-tests.json' if args else 'tests.json')
manifest.write_text(json.dumps(tests, indent=1))
out = SUITE / ('subset-results.json' if args else 'results.json')
run = subprocess.run(['node', str(REPO / 'trials/suite/verify.js'), str(manifest), '--out', str(out)], capture_output=True, text=True)
if run.returncode not in (0, 1) or not run.stdout:
    sys.exit(run.stderr or 'the suite judge did not finish')
data = json.loads(out.read_text())
if [r['folder'] for r in data['results']] != [entry['folder'] for entry in tests]:
    sys.exit('the results do not match the test list')


def effort(folder):
    log = pathlib.Path(folder) / 'tool.log'
    if not log.exists():
        return {'runs': 0}
    lines = [line.split() for line in log.read_text().splitlines() if line.strip()]
    times = [datetime.fromisoformat(line[0].replace('Z', '+00:00')) for line in lines]
    return {'runs': len(lines), 'rehearse': sum(1 for line in lines if line[1] == 'rehearse'), 'check': sum(1 for line in lines if line[1] == 'check'),
            'minutes': round((times[-1] - times[0]).total_seconds() / 60, 1) if times else 0}


for result in data['results']:
    result['effort'] = effort(result['folder'])
out.write_text(json.dumps(data, indent=1))

print(run.stdout.strip().splitlines()[-1])
delivered = [r for r in data['results'] if not any('was not delivered' in f for f in r['failures'])]
print(f"delivered: {len(delivered)} of {len(data['results'])}")
greens = [r for r in data['results'] if r['green']]
if greens:
    print('automation:', dict(Counter(r['facts']['automation'] for r in greens)))
    print('credential:', dict(Counter(r['facts']['credential'] for r in greens)))
    print('observation:', dict(Counter(r['facts']['rehearsed_observation'] for r in greens)), ' expiry:', dict(Counter(r['facts']['expiry'] for r in greens)))
    print('ease of latest work, including revisions (use summary.py for first authors):', dict(sorted(Counter(r['facts']['report'].get('easy') for r in greens).items(), key=lambda kv: str(kv[0]))))
    runs = sorted(r['effort'].get('runs', 0) for r in greens)
    mins = sorted(r['effort'].get('minutes', 0) for r in greens)
    print(f"tool runs per green test: median {runs[len(runs)//2]}, max {runs[-1]}; minutes between first and last run: median {mins[len(mins)//2]}, max {mins[-1]}")
for service in data['services']:
    mark = 'ok ' if service['green'] == 3 and service['agree_on_automation'] else '!! '
    print(f"{mark}{service['service']}: {service['green']}/{service['runs']} green, automation {service['automation']}, credential {service['credential']}, observation {service['observation']}, expiry {service['expiry']}")
if '--failures' in flags:
    print('\n== failures')
    for r in data['results']:
        if not r['green']:
            print(f"- {r['test']} ({r['folder'].split('/')[-1]}), {r['effort'].get('runs', 0)} tool runs")
            for failure in r['failures'][:6]:
                print('    ', failure[:420])
if '--findings' in flags:
    for member in ('specification_unclear', 'format_gaps', 'tool_problems'):
        print(f'\n== {member}')
        for r in data['results']:
            for item in r['facts'].get('report', {}).get(member, []) or []:
                print(f"- [{r['test']}] {item[:520]}")
    print('\n== hardest')
    for r in data['results']:
        said = r['facts'].get('report', {})
        if said.get('hardest'):
            print(f"- [{r['test']}] easy={said.get('easy')} verdict={said.get('verdict')} docs={said.get('documentation')} prior={said.get('prior_knowledge')}: {said['hardest'][:300]}")

sys.exit(run.returncode)
