"""The second round of a test: its author's work and what the auditor found go to a fresh agent,
which settles every point. Each becomes a new try of the same test, in the ledger.
Usage: PARTS=n review.py <wave name> [--all]
Without --all, a test whose audit found every call documented, the class right and the
description faithful is left as it is."""
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys

REPO = pathlib.Path(__file__).resolve().parents[3]
SUITE = pathlib.Path(os.environ.get('OASI_SUITE', pathlib.Path(__file__).resolve().parents[4] / 'suite-results')).resolve()
HERE = pathlib.Path(__file__).parent
wave = sys.argv[1]
everything = '--all' in sys.argv
tool = SUITE / f'tool-{wave}'
if not tool.exists():
    subprocess.run([sys.executable, str(HERE / 'wave.py'), wave], check=True, capture_output=True)
services = {entry['id']: entry for entry in json.loads((REPO / 'trials/suite/services.json').read_text())}
brief = (REPO / 'trials/suite/review.txt').read_text()
runs = SUITE / 'runs'
ledger_file = SUITE / 'ledger.json'
ledger = json.loads(ledger_file.read_text())
tests, left = [], 0
for file in sorted((SUITE / 'audit').glob('*.json')):
    code = file.stem
    if code in ('plan', 'selection'):
        continue
    try:
        audit = json.loads(file.read_text())
    except ValueError:
        continue
    found = [entry for entry in ledger if pathlib.Path(entry['folder']).name == code]
    if not found:
        continue
    entry = found[0]
    latest = max(other['try'] for other in ledger if other['test'] == entry['test'])
    if entry['try'] != latest:
        continue   # this audit already had its second round
    clean = audit.get('faithful') == 'yes' and audit.get('class') == 'right' and all(call.get('verdict') == 'documented' for call in audit.get('calls', []))
    # After a second round only what the auditor still calls unfaithful goes round again.
    if entry['wave'].startswith('v') and audit.get('faithful') != 'no':
        clean = True
    if clean and not everything:
        left += 1
        continue
    number = latest + 1
    new = hashlib.sha256(f"{entry['service']} {entry['attempt']} {number} {wave}".encode()).hexdigest()[:10]
    folder = runs / new
    folder.mkdir()
    old = pathlib.Path(entry['folder'])
    shutil.copy(old / 'description.json', folder / 'description.json')
    shutil.copy(old / 'rehearsal.json', folder / 'rehearsal.json')
    if (old / 'report.json').exists():
        shutil.copy(old / 'report.json', folder / 'first-report.json')
    else:
        (folder / 'first-report.json').write_text('{}\n')
    shutil.copy(file, folder / 'review.json')
    service = services[entry['service']]
    (folder / 'BRIEF.txt').write_text(brief.replace('<service>', service['name']).replace('<address>', service['address'])
                                      .replace('<tool>', str(tool)).replace('<folder>', str(folder)).replace('<runs>', str(runs)))
    ledger.append({'test': entry['test'], 'service': entry['service'], 'name': entry['name'], 'attempt': entry['attempt'], 'try': number, 'wave': wave, 'folder': str(folder), 'reviews': code})
    tests.append([entry['test'], new])
ledger_file.write_text(json.dumps(ledger, indent=1) + '\n')
parts = int(os.environ.get('PARTS', '1'))
for part in range(parts):
    (SUITE / f'wave-{wave}.args{part + 1}.json').write_text(json.dumps({'runs': str(runs), 'tests': tests[part::parts]}) + '\n')
print(f'{len(tests)} second rounds prepared for wave {wave}, {left} audits left as they are (nothing found)')
