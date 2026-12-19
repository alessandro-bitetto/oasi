# Provisioning across two hosts

The [baseline](baseline.md) checks numbers, deadlines and evidence limits. This exercise runs the [eleven review cases](guide.md) on the current checkout using the existing draft-01 fixtures. It needs no provider, account, network access or credentials.

The separate [Authority setup exercise](delegation.md) uses the same hosts to check direct owner appointments, operational access for a delegated Authority, dependency cycles and revocation.

## Reproduce the comparison

Use stable Rust and the [schema check environment](../../CONTRIBUTING.md#local-checks). From the repository root run

```sh
cargo build --locked -p oasi-cli --example interop
.venv/bin/python -B conformance/interop/run.py --trace target/interop-traces.json
```

With a custom Cargo target directory, pass `--driver PATH` for the compiled example. The comparison also runs without `--trace`.

Each case starts with a fresh [Rust host](../../crates/oasi-cli/examples/interop.rs) using `TrustSession` and an independent [Python test host](host.py) using the JSON schemas and its own decision logic. Both receive authenticated synthetic records, provider observations and a clock from the [runner](run.py). Each run has its own instance of the same provider simulator. It reads the native assignment from the apply step and reports effective rights separately from the request's permission list.

The runner checks each expected outcome, validates each returned decision and compares both complete traces. It saves one copy of each equal trace, including the actor, Subject, release, request, revision, trust records, observations, responses, attempted uses and simulated changes. The test commands and effect entries are local bookkeeping. A `false` result means the attempted operation was blocked without a decision. A repeated terminal result records a cache hit on the server. Clients still treat that revision as closed.

## Observed results

All 51 traces matched. See the [native recipient checks](verification.md) for the observation formats and negative cases. A successful sequence below means `approved → provisioning → verified → granted`. Approval occurs at Unix second 100, with a 60-second lifetime for use and a one-second lifetime for inspection. The base identity comes from the [admission fixture](../trust/admission.json).

| Case | Variants | Result on both hosts |
| --- | ---: | --- |
| 01 · Roles | 4 | All pairings of direct and delegated decisions and installation gave the same rights. Missing mandate or admission blocked decisions. Each valid run made one assignment and rejected use at expiry. |
| 02 · Display | 1 | Missing or unknown authentication blocked approval. Switching to Basic after grant blocked use. Repeated approval at 120 and repeated provisioning produced one assignment. Changed instructions under the same revision were blocked. With observed expiry 145, candidates expiring at 151 and 161 were blocked. The cached grant still expired at 145. |
| 03 · Feedback | 1 | A missing guide stopped before review. Two pending reasons led to a terminal offer. The revised permission required a fresh approval before the successful sequence. |
| 04 · Denial | 1 | One denial. Switching to a new ID and a direct owner route produced zero assignments. |
| 05 · Binding | 1 | Changing actor, Subject or release failed under the old ID, even at a higher revision. Mandate withdrawal stopped verification. The replacement installer needed a fresh revision. Later withdrawal blocked use of its issued grant. Both installations were removed. |
| 06 · Identity | 12 | Both hosts independently matched the provider creation record to the approved plan. Missing, ambiguous, changed or misbound records blocked assignment. |
| 07 · Verification | 12 | Excessive rights, expiry beyond the plan, mandate or admission, incomplete observations and wrong or missing native recipients each produced `failed`, blocked use and triggered simulated removal. |
| 08 · Recovery | 1 | The installer lost the creation reply. Lookup by request and revision found the original change. One key reference was created, the retry preserved the deadline of 160 and use at 160 failed. |
| 09 · Discovery | 1 | Only the actor could inspect the label. Temporary access was retired and the result released. A separate use request cited the inspection ID. Only the Subject could use the second grant. |
| 10 · Anonymous read | 1 | The destination had no login. A missing principal or empty permission list failed v1 validation. A valid local egress assignment covered only GET on the designated route. The handle failed on a different route. |
| 11 · Guarantees left to the host | 16 | The approved plan [declared](../../specification/provider-access.md#guarantees-the-service-cannot-enforce) what the service cannot do. A credential with no provider expiry was verified by a passed probe, granted to the approved deadline of 160 and refused at 160. A provider expiry of 500 was capped at 160 and one of 130 was kept. A failed, missing or mistyped probe, a probe offered where the plan kept the service's view or its expiry, and the same probe without a declaration each produced `failed` and blocked use. A delegated Authority whose mandate listed none or only two of the three guarantees got no review and no decision. A full listing in any order, or an owner deciding directly, went through. |

## Limits of this evidence

The two test hosts exercise decision handling and binding for these inputs. The simulator models the provider, including a retained creation record and the loss of an installer reply. It tests recovery while the decision host retains its state. It cannot certify a database restart, native cleanup, credential delivery, real endpoint behavior or application execution. No key material is created. The Python host is a test implementation for the finite scenarios here. Original numeric tokens are tested separately in the [baseline](baseline.md).

Both hosts must retain the observed provider expiry. A trial omitting that check accepted a candidate ending at 151 after observing expiry 145. The Rust test adapter now combines that observation with the approval bound enforced by `TrustSession`. The Python host keeps both limits independently. This is a host responsibility under the existing [verification rules](../../specification/provider-access.md#trust-and-execution). Cases 01 to 10 require no changes to the draft, schemas or provisioning profile.

Case 11 uses the optional `enforcement` member of the plan. The hosts decide only what a decision can show. They end use at the deadline, accept a probe only where the plan allows it and never extend a grant. Custody of the credential, its destruction and the request to the service's operator appear as bookkeeping entries of the runner. No removal at the service is simulated or confirmed for those cases.
