"""How every try of every test did with the tool its agent had: the static check and the
rehearsal of that wave's frozen tool, the pages named, and the drivers that tool had.
This is the measure of "green at the first attempt": the final judge uses today's tool.
Usage: firsttry.py   → writes firsttry.json in the suite folder and prints the counts per wave."""
import json
import os
import pathlib
import re
import subprocess
from concurrent.futures import ThreadPoolExecutor

SUITE = pathlib.Path(os.environ.get('OASI_SUITE', pathlib.Path(__file__).resolve().parents[4] / 'suite-results')).resolve()
ledger = json.loads((SUITE / 'ledger.json').read_text())
SCHEME = re.compile(r'^([a-z][a-z0-9+.-]*)://', re.I)


def drivers(tool):
    found = set()
    for name in ('src/node/sql.js', 'src/node/command.js'):
        file = tool / name
        if file.exists():
            for line in file.read_text().splitlines():
                if 'export const' in line and '_PROTOCOLS' in line:
                    found.update(re.findall(r"'([a-z+]+):'", line))
    return found


def judge(entry):
    folder = pathlib.Path(entry['folder'])
    tool = SUITE / f"tool-{entry['wave']}"
    files = [folder / name for name in ('description.json', 'rehearsal.json')]
    if not all(file.exists() for file in files):
        return {**entry, 'delivered': False, 'green': False, 'why': ['not delivered']}
    why = []
    try:
        description = json.loads(files[0].read_text())
        rehearsal = json.loads(files[1].read_text())
        if not isinstance(description, dict) or not isinstance(rehearsal, dict):
            raise ValueError('expected objects')
    except ValueError:
        return {**entry, 'delivered': True, 'green': False, 'why': ['a file is not a JSON object']}
    check = subprocess.run(['node', str(tool / 'bin/oasi.js'), 'description', 'check', str(files[0])], capture_output=True, text=True)
    if check.returncode != 0:
        why.append('static check')
    else:
        rehearse = subprocess.run(['node', str(tool / 'bin/oasi.js'), 'description', 'rehearse', str(files[0]), str(files[1])], capture_output=True, text=True)
        if rehearse.returncode != 0:
            why.append('rehearsal')
    if not any(isinstance(page, str) and re.match(r'^https?://[^/\s]+', page, re.I)
               for page in (description.get('provenance') or {}).get('documents', [])):
        why.append('no pages named')
    connection = description.get('connection') or {}
    procedures = list((description.get('procedures') or {}).values())
    procedures.extend(connection.get(key) for key in ('session', 'session_end', 'check'))
    actions = [step for steps in procedures if isinstance(steps, list) for step in steps]
    actions.extend(permission.get('probe') for permission in description.get('permissions', []) if isinstance(permission, dict))
    if any(isinstance(step, dict) and ('sql' in step or 'command' in step) for step in actions):
        given = rehearsal.get('connection') or {}
        have = drivers(tool)
        for origin in (description.get('connection') or {}).get('origins') or []:
            filled = re.sub(r'\{connection\.([A-Za-z0-9_]+)(\|[^}]*)?\}', lambda match: str(given.get(match.group(1), match.group(0))), str(origin))
            scheme = SCHEME.match(filled)
            if scheme and scheme.group(1).lower() not in ('http', 'https') and scheme.group(1).lower() not in have:
                why.append(f'no driver for {scheme.group(1).lower()}')
    return {**entry, 'delivered': True, 'green': not why, 'why': why}


entries = [entry for entry in ledger if entry['wave'].startswith('w')]
with ThreadPoolExecutor(8) as pool:
    results = list(pool.map(judge, entries))
(SUITE / 'firsttry.json').write_text(json.dumps(results, indent=1) + '\n')
for wave in sorted({result['wave'] for result in results}):
    rows = [result for result in results if result['wave'] == wave]
    delivered = [row for row in rows if row['delivered']]
    green = [row for row in delivered if row['green']]
    reasons = {}
    for row in delivered:
        for reason in row['why']:
            reasons[reason] = reasons.get(reason, 0) + 1
    print(f'{wave}: {len(rows)} tries, {len(delivered)} delivered, {len(green)} green with the tool of the wave. Not green: {reasons}')
