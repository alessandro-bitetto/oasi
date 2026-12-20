# Can an agent integrate an unfamiliar service?

Three independent agent runs covered each of [333 services](services.json). Every author received the same [assignment](brief.txt), a frozen copy of OASI and a starting point for the public documentation. Each delivered a service description, a rehearsal with synthetic replies and a short assessment. We call one description and its rehearsal a pair. Authors chose their own permissions and mechanisms, sometimes for different plans or API versions.

This study measures whether an author can describe a grant consistently and how well the description matches the available documentation. The [catalogue trials](../README.md) measured behaviour on running services in a separate experiment.

## Results on 20 December 2026

**999 of 999 pairs passed the final offline judge.** In 230 of 333 services all three final descriptions specified an automated procedure after setup. The three authors agreed on the kind of intervention in 307 services and disagreed in 26. A single service can support several mechanisms.

| Initial author | Slots | First delivery passed | First logged rehearsal passed | Median ease | Rated 4 or 5 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Claude Sonnet 5.5 | 902 | 894 | 601/887 | 3/5 | 364/900 |
| GPT-6.3 Astra (Codex) | 97 | 97 | 82/97 | 3/5 | 21/97 |

Across both groups, 991 of 999 first deliveries passed. The first logged rehearsal passed in 683 of 984 cases with logs. A slot identifies one of the three assignments for one service. The table attributes that slot to its original author even when a different agent revised the files later.

Codex completed the 97 slots left unfinished when the first run was interrupted. Each new author had a fresh context and the same fourth-wave snapshot. Reviewers and revising authors worked separately. Independent audits used Opus 5.5 or GPT-6.3 Astra. The groups cover different mixes of services, so these numbers cannot rank the models.

The first logged rehearsal excludes 15 slots without a recorded invocation. Ratings exclude 2 missing questionnaires. The first-delivery replay includes two timing-sensitive failures in the first snapshot. Those pairs sometimes passed that snapshot when rerun. The current tool fixes the clock for the duration of a rehearsal. Authors could use what they already knew. Authors reported partial access to the documentation in 552 cases and no access in two.

Of the final descriptions, 714 automate the full cycle, 43 require browser consent, 10 require manual removal and 232 require another manual step. In the rehearsals, 806 read rights back from the simulated service, 128 relied on probes and 65 had at least one grant with neither. Only 218 services had three automatic descriptions that all read back rights.

## Checks against public documentation

Of the 60 sampled slots, 14 were judged faithful at their first audit. After review, the same sample had 46 faithful, 13 with deviations and one with an undocumented response format. Across the 137 final versions independently checked, including 74 selected for disagreements and three rechecked after a stricter removal test, there were 94 faithful, 34 with deviations and nine with a contradiction or missing support. These judgments include cases where a reference was unavailable. The targeted group deliberately includes disagreements. Neither count is a measured success rate on live services.

## Checks against running services

In a separate convenience sample on 16 disposable local services, 32 of 52 descriptions passed the first live run with a full administrator. The 52 include four additional descriptions of slots repeated in another wave. After a driver fix and 16 description repairs, 49 had passed. The other three issued tokens for Centrifugo, which uses WebSockets. The CLI had no probe to confirm expiry. In a separate check, new connections were refused two seconds after expiry, while existing connections were still open at that point. With only the minimum administrator permissions claimed by the author, just one of five separate checks passed on the first attempt. These checks used different versions during development and were kept separate from the offline scores.

## Release verification

For `0.0.1-draft`, we replayed all 999 final pairs twice. The first replay used the original tool and inputs. The second used the release implementation with only the top-level `oasi` value updated in copies of the descriptions and rehearsals. Both produced 999 passes and the same classifications. The first-delivery scores, audits and live tests above remain measurements from the original experiment.

## What green means

The [judge](verify.js) checks the description and runs its procedures against the answers supplied by its author. A passing pair has a source address, an applicable driver for the protocols it uses, and a passing [rehearsal](../../spec/descriptions.md#101-rehearsal). The judge ignores the author's verdict. A missing questionnaire leaves a missing rating.

A green result establishes internal consistency. The author supplies both sides of each exchange, so an invented field can pass. A green result can include consent in a browser, a manual step, a grant with no independent observation, or a token that cannot be revoked early. A rehearsal skips real time and cannot prove expiration. Check the guarantees and caveats and run the [acceptance test](../../spec/descriptions.md#10-acceptance-test) against the intended account before relying on any description.

## Measuring effort and reliability

* The first **delivery** is the pair left by the initial author, judged with the snapshot available to that author. An author may already have debugged it. The first **rehearsal** is the first logged invocation of that command. Missing logs stay out of this measure.
* The rating runs from 1 (barely possible or unsuccessful) to 5 (straight through). Ratings, command counts and author labels come from the first attempt. Later revisions keep their own reports.
* The final pass uses the current tool and the latest attempt for each slot. A service needs three green slots. Agreement asks whether all three classify the work the same way, including consent and manual removal. It says nothing about whether they chose identical permissions.
* A fresh auditor [checks the calls](audit.txt) against public documentation. The sample takes the 60 lowest SHA-256 values of the UTF-8 string `audit <service-id>#<attempt>`. A separate targeted group includes one case per distinct automation answer where authors disagree. Retain earlier selections and count overlapping cases once. The sample and targeted group have different selection criteria.
* Give a [review assignment](review.txt) to another agent when the auditor finds an issue. Keep the original, record what changed and recheck the revision independently. An audit belongs to one version of a pair.

## Repeating the experiment

From the repository root, use Node 22 or later, Python 3.10 or later and pnpm 11. Run `pnpm install --frozen-lockfile` first. Keep the output folder outside the repository. The scripts prepare assignments and judge files. Choose a runner that can give every assignment a fresh context and separate working directory.

```sh
export OASI_SUITE="$(mktemp -d)"
export OASI_AUTHOR="model name and version"
python3 trials/suite/tools/wave.py w1 $(node -p "require('./trials/suite/services.json').map(s => s.id).join(' ')")
```

For a pilot, replace the last command with `python3 trials/suite/tools/wave.py w1 digitalocean`. Use a new wave name beginning with `w` after changing the tool. Each entry in `wave-w1.args1.json` identifies one folder in `runs/`. Give each author only that folder's `BRIEF.txt` and the materials it names. Use documentation only, synthetic values and no live account. The tool wrapper writes `tool.log` next to the files. Preserve the wave snapshot, the lockfile and the dependency installation throughout the experiment.

```sh
python3 trials/suite/tools/status.py --failures
python3 trials/suite/tools/firsttry.py
python3 trials/suite/tools/audit.py select 60
python3 trials/suite/tools/audit.py prepare tool-w1
```

`status.py` exits with 1 if any pair is missing or fails. Inspect the failures and rerun after corrections. For each entry in `audit.args1.json`, give a fresh auditor the named brief. Keep the audit independent of the author. To start a revision wave, run `python3 trials/suite/tools/review.py v1` and give the resulting briefs to new authors. Rerun the judge, prepare the revised audits and send those to fresh auditors. Once the full panel has been judged, run `python3 trials/suite/tools/summary.py`. The output is `summary.json` alongside the ledger and detailed results. The repository provides the assignments and tools. Raw deliveries, conversations and run logs stay outside Git.

To judge a single delivery, put its test name, service id, attempt number and absolute folder in a JSON array as shown in [verify.js](verify.js), then run `node trials/suite/verify.js tests.json`.
