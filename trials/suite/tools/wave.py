"""Prepares one wave of the suite: a frozen copy of the tool, one folder per test, the list of
tests and the brief of each. Usage: wave.py <wave name> <service id> [<service id> ...]
Folders have names that say nothing about the service, so that agents working on the same
service do not find each other."""
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys

REPO = pathlib.Path(__file__).resolve().parents[3]
SUITE = pathlib.Path(os.environ.get('OASI_SUITE', pathlib.Path(__file__).resolve().parents[4] / 'suite-results')).resolve()
wave, ids = sys.argv[1], sys.argv[2:]
services = {entry['id']: entry for entry in json.loads((REPO / 'trials/suite/services.json').read_text())}
brief = (REPO / 'trials/suite/brief.txt').read_text()

tool = SUITE / f'tool-{wave}'
if not tool.exists():
    tool.mkdir(parents=True)
    for name in ('bin', 'src', 'spec', 'examples'):
        shutil.copytree(REPO / name, tool / name)
    shutil.copy(REPO / 'package.json', tool / 'package.json')
    os.symlink(REPO / 'node_modules', tool / 'node_modules')
    (tool / 'oasi').write_text('''#!/bin/sh
# The OASI command line of this snapshot. Each run is noted in the folder of the description it was given.
here=$(cd "$(dirname "$0")" && pwd)
node "$here/bin/oasi.js" "$@"
code=$?
for arg in "$@"; do
  case "$arg" in
    *.json) printf '%s %s %s\\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$2" "$code" >> "$(cd "$(dirname "$arg")" 2>/dev/null && pwd)/tool.log" 2>/dev/null; break;;
  esac
done
exit $code
''')
    os.chmod(tool / 'oasi', 0o755)
    (tool / 'REVISION').write_text(subprocess.run(['git', '-C', str(REPO), 'rev-parse', 'HEAD'], capture_output=True, text=True).stdout.strip() + ' plus the working tree at the time of the copy\n')

runs = SUITE / 'runs'
runs.mkdir(parents=True, exist_ok=True)
ledger_file = SUITE / 'ledger.json'
ledger = json.loads(ledger_file.read_text()) if ledger_file.exists() else []
author = os.environ.get('OASI_AUTHOR', 'unspecified')
tests = []
for identifier in ids:
    service = services[identifier]
    for attempt in (1, 2, 3):
        tries = [entry['try'] for entry in ledger if entry['service'] == identifier and entry['attempt'] == attempt]
        number = max(tries, default=0) + 1
        code = hashlib.sha256(f'{identifier} {attempt} {number} {wave}'.encode()).hexdigest()[:10]
        folder = runs / code
        folder.mkdir()
        test = f'{identifier}#{attempt}'
        prompt = (brief.replace('<service>', service['name']).replace('<address>', service['address'])
                  .replace('<tool>', str(tool)).replace('<folder>', str(folder)).replace('<runs>', str(runs)))
        entry = {'test': test, 'service': identifier, 'name': service['name'], 'attempt': attempt, 'try': number, 'wave': wave, 'folder': str(folder), 'author': author}
        (folder / 'BRIEF.txt').write_text(prompt)
        ledger.append(entry)
        tests.append({'test': test, 'folder': str(folder)})
ledger_file.write_text(json.dumps(ledger, indent=1) + '\n')
parts = int(os.environ.get('PARTS', '1'))
for part in range(parts):
    chunk = tests[part::parts]
    (SUITE / f'wave-{wave}.args{part + 1}.json').write_text(json.dumps({'runs': str(runs), 'tests': [[entry['test'], pathlib.Path(entry['folder']).name] for entry in chunk]}) + '\n')
print(f'{len(tests)} tests prepared for wave {wave}; tool at {tool}')
