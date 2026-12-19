# OASI task simulations · draft-01

A user picks the second printer after initially choosing the first. Does the revised assignment reach the right queue? Does the oldest paused job move exactly once? Does the response reveal only its ID?

Run a single case or the whole catalog against two decision hosts. All tasks, approvals and provider state are synthetic. The suite uses deterministic input and requires no account, model, UI or external service.

## Quickstart

From the repository root, install the [local check dependencies](../../CONTRIBUTING.md#local-checks) once. With Cargo dependencies cached, run offline.

```sh
cargo build --offline --locked -p oasi-cli --example preparation --example interop
sim=conformance/simulations/simulate.py
.venv/bin/python -B "$sim" --case printer/change
.venv/bin/python -B "$sim" --case budget/stale-plan
.venv/bin/python -B "$sim" --html target/simulations.html --report target/simulations.json
```

Open `target/simulations.html` locally. Filter by task, outcome or text. Expand a case for the goal, questions, decisions, operations, result and replay command. For the printer example, expect job 9 on the lab printer, no change to the lobby queue and one call. In the budget example, the host stops a stale native step before sharing the proposal.

```sh
.venv/bin/python -B "$sim" --list
.venv/bin/python -B "$sim" --task calendar
.venv/bin/python -B "$sim" --journey inspect
.venv/bin/python -B "$sim" --case draft/revised --trace target/revision.jsonl
.venv/bin/python -B -m unittest discover -s conformance/simulations
```

An unexpected outcome, missing observation, driver disagreement or unknown case exits nonzero. Run without Python optimization. Both the report and the optional JSON Lines trace use synthetic data. A successful trace contains one agreed copy of the input deliveries, responses, attempted uses, simulated provider changes, result and both target snapshots. A failed case has an ID and diagnostic. Keep traces local when adapting the suite to other implementations.

## What counts as a case

The catalog pairs **16 tasks with 32 journeys** for 512 distinct task and journey IDs. Running two implementations, replaying messages and testing the harness itself add no cases to that total. The [414 preparation transcripts](../preparation/README.md) and [access comparison](../interop/README.md) also have separate counts.

| Expected outcome per full run | Cases |
| --- | ---: |
| One read of the intended target with the exact minimal result | 160 |
| One write with the exact result and final state on both targets | 160 |
| Cancelled, declined or stopped before review for a stale plan | 48 |
| Denied or missing admission | 32 |
| Wrong native recipient, excess rights or excessive duration | 48 |
| Revoked mandate or admission, expired grant or changed live rights | 64 |

A block passes only at its expected point. For example, in `drift` the handle still resolves but the current provider assignment lacks the approved permission. The operation must stay blocked. A passing result requires matching observations for every selected case. A filtered run measures just that selection.

### Tasks

[The synthetic resources](resources.py) implement eight reads and eight writes. Each has two destinations with distinct expected outputs. Separate literals describe the expected result and complete final state. A read that happens twice fails even if the state remains unchanged.

| Read | Check | Write | Check |
| --- | --- | --- | --- |
| calendar | Availability without event details | printer | Resume oldest paused job |
| folder | Visible PDF count | reservation | Reserve two seats |
| transit | Next running train | ticket | Mark oldest unassigned ticket urgent |
| inventory | Usable stock | playlist | Move last track to front |
| sensor | Peak valid humidity | thermostat | Lower within the minimum |
| expenses | Approved total | draft | Rename and advance revision |
| poll | Winning day | mailing | Remove a subscriber |
| attendance | Distinct count without badges | budget | Transfer between categories |

### Journeys

* `known`, `manual`, `installer`, `operator` exercise all four combinations of manual and delegated approval and installation. The direct path uses a prebound target. The operator path asks for the proposed lifetime and the destination.
* `correct`, `replay`, `change`, `late-reply` recover from an invalid choice, repeated delivery, clarification or stale response. Only accepted frames enter the prefix for the next delivery.
* `setup`, `pending`, `install-retry`, `grant-retry`, `actor`, `release`, `shorter`, `handle`, `revised`, `generated`, `early`, `inspect` require a successful operation after the specified checks or recovery.
* `cancel`, `decline`, `stale-plan`, `denied`, `unadmitted`, `recipient`, `excess`, `overlong`, `owner-revoked`, `admission-revoked`, `expired`, `drift` require zero task calls, no output and no changes to either target. Temporary native assignments must be removed when applicable.

## How to interpret the evidence

[Preparation](dialogue.py) replays each proposed delivery through the Rust and Python transcript evaluators at second 100. The host chooses the actual final answer, or a separately prebound target for `known`. A question supplies no admission, approval or permission. [The host adapter](journeys.py) prepares a separate plan under a fresh request ID. It compares the final choice with both the requested right and the native step before review. An explicit setup covers only the selected destination. A pre-existing mandate may cover both.

Rust and Python run the same synthetic journey separately with fresh state. They share the orchestration and service simulator. [Independent expectations](observations.py) check order, assignment count, observation, original deadline, scope, cleanup and task dispatch. [Fault injections](test_simulations.py) deliberately broaden a setup mandate, ignore a selected lifetime, omit an inspection, duplicate an assignment and bypass the stale-plan check. The suite must catch each defect even if the hosts agree.

The results establish behavior on this finite catalog. They do not measure real user comprehension, model quality, production identity, provider enforcement or recovery after a crash. An accepted answer cannot bind a later proposal by itself. That comparison belongs to the host. The extra checks, clocks and events here are test conventions and add nothing to the [wire protocol](../../specification/draft-01.md).

## Substitute an implementation

Use `--preparation-driver PATH` and `--driver PATH` for alternative executables. The [preparation driver](../../crates/oasi-cli/examples/preparation.rs) takes a complete synthetic frame array on each line and returns one JSON state string. The [access driver](../../crates/oasi-cli/examples/interop.rs) exchanges one JSON command and result per line, including `reset` between cases. The Python reference and expected results remain active. Each process must flush every reply and exit on EOF.
