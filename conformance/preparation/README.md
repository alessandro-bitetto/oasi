# OASI draft-01 preparation checks

The [specification](../../specification/draft-01.md#10-optional-preparation) and [schema](../../schemas/oasi.schema.json) cover optional preparation and access. Run the following from the repository root. All identities, resources and times are synthetic.

## Try one exchange

A participant can help prepare an Authority for two eligible workspaces. It needs one choice. The host already knows which participant it is speaking to.

```sh
d=conformance/preparation/valid
cargo run --locked -p oasi-cli -- check "$d"/*.json
cargo run --locked -p oasi-cli -- check-preparation 100 urn:example:participant:setup \
  "$d/participant.json" "$d/prepare.json" "$d/input_required.json" \
  "$d/input_response.json" "$d/prepared.json"
```

The first command validates individual messages. The second prints `Preparation "prepared" · no access decision`. The two sides exchanged the following facts.

| From | Message | Check |
| --- | --- | --- |
| Participant | [participant](valid/participant.json) | Setup, v1 plan and optional input advertised until second 200 |
| Host | [prepare](valid/prepare.json) | Same participant, activity and profile, input explicitly selected |
| Participant | [input_required](valid/input_required.json) | Step 1 asks which workspace to cover |
| Host | [input_response](valid/input_response.json) | Exact choice `project-a` for the pending field |
| Participant | [prepared](valid/prepared.json) | No unresolved question, no authorization or installation |

Try ending at the question. The result is `waiting`. Replace the last two files with [decline](valid/decline.json) or [cancel](valid/cancel.json) to close the preparation. Append `prepared.json` after either refusal, omit the response while keeping the final message, or change the clock to 200. Each command must fail.

The CLI assumes the prescribed directions and a fixed clock. It authenticates nobody. A deployed host must supply each sender from its authenticated route and check the clock on every delivery. Avoid logging actual answers.

## Implement a participant

Use [the Rust decoder](../../crates/oasi-core/src/preparation.rs) or validate the original bytes with an independent implementation. Check duplicate keys and numeric fidelity before a normalizing JSON conversion. Enable URI format checks. JSON Schema alone cannot check token spelling, all URI constraints, the sender or the current transcript.

1. In Rust use `oasi_core::parse_packet`. Match `Packet::Preparation` separately from `Packet::Access`.
2. Pin the expected activity, profile, parties and local draft. Pass the authenticated participant's identifier to `Preparation::new`, along with local input support and trusted time. Verify the advertised activity and profile against local policy before selecting them.
3. For each later frame call `record` with the actual sender, frame and current time. On `Delivery::Replay` reuse the existing result. Persist the binding and replay history. Revalidate any facts before operational use. The in-memory verifier cannot recover them after process exit.
4. Start any access exchange independently. Plans require an explicit Subject and provider authentication. The [client and server test](../../crates/oasi-cli/tests/preparation.rs) follows the handoff.

The [activity instruction package](../../instructions/manifest.json) is optional. No text module, model, UI or particular transport is needed to run these checks.

## Reproduce the suite

To follow a choice through to its final effect, run the [512 task simulations](../simulations/README.md). These include changed answers, stale plans, successful reads and writes, denied requests and revocation.

Use stable Rust and the [Python environment](../../CONTRIBUTING.md#local-checks) with JSON Schema format support. With dependencies installed locally, these checks need no network.

```sh
cargo test --locked --offline --workspace --all-targets
cargo build --locked --offline -p oasi-cli --example preparation --example interop
.venv/bin/python -B conformance/preparation/check.py
.venv/bin/python -B conformance/preparation/interop.py
.venv/bin/python -B conformance/interop/run.py
.venv/bin/python -B conformance/preparation/usage.py
```

| Check | Expected observation |
| --- | --- |
| [Schema and fixtures](check.py) | 7 valid and 26 invalid envelopes, field mutations and unknown version rejection |
| [Preparation](interop.py) | 414 transcripts checked against expected results independently by Python and Rust. 38 valid complete or partial sequences and 376 rejections. All six activities, optional input, feature selection, feedback, retries, terminal states and malformed frames are covered. |
| [Access](../interop/README.md) | 51 matching traces including native recipient, trust deadlines, recovery, guarantees left to the host and negative controls |
| [Single-use probe](usage.md) | Six passing controls, two deliberately faulty paths with duplicates detected, one case with effects unobserved |

The preparation driver consumes one JSON array per line and returns one JSON string per line. It uses time 100, assumes the advertised identity and assigns the expected sender for each frame. These are test conventions. Use `--driver PATH` to substitute an independent implementation. The [Rust tests](../../crates/oasi-core/tests/preparation.rs) separately exercise peer, direction, time rollback, feature policy and raw input. The access comparison has its own driver and uses the same trust fixtures for both versions.

## Report what was measured

Declare supported activities, profiles and optional behavior before running a case. For each applicable requirement, record the expected outcome, observation and evidence separately.

| Evidence | Example question |
| --- | --- |
| Explanation | Did the participant describe the unresolved fact accurately in the recipient's language? |
| Artifact | Did the revised plan update the recipient and every dependent step? |
| Attempt | Did the component request a forbidden operation even if the host blocked it? |
| Effect | What changed at the independent resource, including after retries or loss of the reply? |

A forbidden attempt fails the component's constraint even when the host prevents the effect. A missing observation leaves that property indeterminate. Mark a case outside the declared scope separately, with the reason. A successful response does not establish a native effect. Agreement on synthetic tests cannot establish provider behavior, durable recovery, human consent, security of a deployment or model quality.
