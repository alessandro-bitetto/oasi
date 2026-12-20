"""The independent audit of the suite: which tests are audited, a copy of each for the auditor to
read, and a brief each. Run status.py (all waves) first, so that results.json is whole.

  audit.py select <sample size>      chooses the tests, once, and keeps the choice in audit/selection.json
  audit.py prepare <tool snapshot> [--parts n]
                                     prepares an audit of the latest try of every chosen test that has none

Chosen: a sample of the green tests, by a hash of their names, plus, for every service whose three
runs disagree on what needs a person, one run of each answer. A choice once made is kept: a later
"select" only adds."""
import hashlib
import json
import os
import pathlib
import shutil
import sys

REPO = pathlib.Path(__file__).resolve().parents[3]
SUITE = pathlib.Path(os.environ.get('OASI_SUITE', pathlib.Path(__file__).resolve().parents[4] / 'suite-results')).resolve()
area = SUITE / 'audit'
area.mkdir(exist_ok=True)
selection_file = area / 'selection.json'
selection = json.loads(selection_file.read_text()) if selection_file.exists() else {}
order = lambda test: hashlib.sha256(f'audit {test}'.encode()).hexdigest()
verb = sys.argv[1]

if verb == 'select':
    size = int(sys.argv[2])
    results = json.loads((SUITE / 'results.json').read_text())['results']
    green = [result for result in results if result['green']]
    for name in selection:
        if selection[name] == 'sample':
            selection[name] = 'earlier'   # the sample is drawn again below, from all the tests there are now
    for result in sorted(green, key=lambda result: order(result['test']))[:size]:
        selection[result['test']] = 'sample'
    by_service = {}
    for result in green:
        by_service.setdefault(result['service'], []).append(result)
    for service, runs in sorted(by_service.items()):
        answers = {}
        for result in sorted(runs, key=lambda result: order(result['test'])):
            answers.setdefault(result['facts'].get('automation'), result)
        if len(answers) > 1:
            for result in answers.values():
                if selection.get(result['test']) != 'sample':
                    selection[result['test']] = 'disagreement'
    selection_file.write_text(json.dumps(dict(sorted(selection.items())), indent=1) + '\n')
    kinds = {}
    for why in selection.values():
        kinds[why] = kinds.get(why, 0) + 1
    print(f'{len(selection)} tests chosen: {kinds}')

elif verb == 'prepare':
    tool = SUITE / sys.argv[2]
    parts = int(sys.argv[sys.argv.index('--parts') + 1]) if '--parts' in sys.argv else 1
    assert (tool / 'spec/descriptions.md').exists(), tool
    services = {entry['id']: entry for entry in json.loads((REPO / 'trials/suite/services.json').read_text())}
    ledger = json.loads((SUITE / 'ledger.json').read_text())
    brief = (REPO / 'trials/suite/audit.txt').read_text()
    plan_file = area / 'plan.json'
    plan = {entry['code']: entry for entry in json.loads(plan_file.read_text())} if plan_file.exists() else {}
    units = []
    for test, why in sorted(selection.items()):
        tries = sorted((entry for entry in ledger if entry['test'] == test), key=lambda entry: entry['try'])
        entry = tries[-1]
        folder = pathlib.Path(entry['folder'])
        code = folder.name
        if not all((folder / name).exists() for name in ('description.json', 'rehearsal.json')):
            continue   # the latest try is not delivered yet
        output = area / f'{code}.json'
        plan[code] = {'test': test, 'code': code, 'why': why, 'try': entry['try'], 'wave': entry['wave'], 'output': str(output)}
        if output.exists():
            continue
        copy = area / code
        if not copy.exists():
            copy.mkdir()
            for name in ('description.json', 'rehearsal.json', 'report.json'):
                if (folder / name).exists():
                    shutil.copy(folder / name, copy / name)
                else:
                    (copy / name).write_text('{}\n')
        service = services[entry['service']]
        text = (brief.replace('<service>', service['name']).replace('<address>', service['address'])
                .replace('<folder>', str(copy)).replace('<tool>', str(tool)).replace('<output>', str(output)))
        (area / f'{code}.brief.txt').write_text(text)
        units.append([test, str(area / f'{code}.brief.txt')])
    plan_file.write_text(json.dumps(sorted(plan.values(), key=lambda entry: (entry['test'], entry['try'])), indent=1) + '\n')
    for part in range(parts):
        (SUITE / f'audit.args{part + 1}.json').write_text(json.dumps({'units': units[part::parts]}) + '\n')
    print(f'{len(plan)} audits in the plan, {len(units)} to do now, in {parts} part(s)')
