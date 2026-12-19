# OASI draft-01 conformance fixtures

Start with the [preparation fixtures and checks](preparation/README.md) to resolve a missing choice before an access request.

The [calendar profile](../specification/draft-01.md#8-illustrative-availability-profile) exposes one availability signal. Domains, the handle and the clock are synthetic. Each file in this directory holds one JSON message. The decision files can be assembled into several independent exchanges.

## Set up an exchange

1. Parse [service.json](service.json) and [request.json](request.json). Confirm that the request selects the advertised capability and exact method.
2. Configure `https://authority.example` and `https://provisioner.example` as the expected parties in the test host. Use Unix time `1900000000`.
3. Start a fresh exchange for each path below. The optional [pending](pending.json) decision can precede any path.

| Scenario | Decisions in delivery order | Expected result |
| --- | --- | --- |
| Exact read access | [approved](approved.json) → [provisioning](provisioning.json) → [verified](verified.json) → [granted](granted.json) | Release the handle only after the last step. Reject it at or after `2000000000`. |
| Excessive access | [approved](approved.json) → [provisioning](provisioning.json) → [failed](failed.json) | Block access and clean up partial installation. |
| Counteroffer | [offered](offered.json) | A client that supports the single-use constraint can revise its proposal. The offer confers no rights. |
| Refusal | [denied](denied.json) | Stop without provisioning. |

An unrecognized method is a routing error. The calendar demo rejects it before starting a decision sequence. Receivers must reject [unknown decision statuses](invalid/unsupported.json).

Repeat a current nonterminal decision to test idempotence. Try delivering `granted` directly or changing the Provisioner after approval. Each individual message can pass schema validation while the exchange must fail.

Every decision must echo the request's top-level `subject` exactly. If a non-plan request omits it, every decision must omit it too. Repeat the calendar exchange with `"subject": "urn:example:island:1"` on the request and all decisions. A changed, missing or unexpected subject must fail exchange validation even if each message passes the schema. A present subject must be an absolute URI. JSON `null` is invalid.

## Numeric constraints

Use the original JSON text for these tests. A test harness that decodes and re-encodes a number before passing it to the receiver may erase the difference being tested.

1. Add `"constraints": {"limit": 1.0}` to the permission in both the [use request](plan-use.json) and the [mandate](trust/mandate.json). With a valid admission, the scope check should succeed.
2. Change only the requested limit to `1.0000000000000001`. The request must fail parsing or fail to match the mandate. Repeat with an unchanged request and a mandate limit of `0.99999999999999999`.
3. With the original request and mandate, supply `1.0000000000000001` as the observed limit during verification. Expect `failed` and no grant.

The Rust reference decoder checks the decimal value against the number it can serialize. It accepts `0.1` and `1.2300e+2` and rejects the two lossy limits above. It retains separate integer and floating-point representations. For interoperability, use integer tokens for integer fields and preserve the provider's representation of native parameters and constraints.

## Provider authentication

[request.json](request.json) selects HTTP Bearer, while [plan-commands.json](plan-commands.json) selects an API key in `X-API-Key`. Match the entire authentication object on every advertisement, revision and retry. The [missing declaration](invalid/authentication-missing.json), [unknown method](invalid/authentication-unknown.json) and [unapproved header](invalid/authentication-wrong-header.json) fixtures must fail before approval. The schema and Rust tests cover all five methods, every allowed API key header, nested declarations and the reserved local profiles without provider credentials. A decoded request alone proves neither the actual authentication mechanism nor the permissions it enables.

## Provisioning plan shape

[plan-build.json](plan-build.json) and [plan-use.json](plan-use.json) are synthetic requests for the [provisioning plan profile](../specification/provider-access.md). Both identify the same integration in the required top-level `subject` field. The build request includes one `inspect` step to read a resource label. The use request excludes inspection. These fixtures test message structure. No step runs.

Every plan requires nonempty `review`, `apply`, `verify` and `revoke` arrays. The host must confirm that the checks in `review` are read-only before approval. Every step, including `inspect`, requires an `operation`, a `reference` and a readable `manual` guide. The guide contains exactly three nonblank strings. The `where` field identifies the location, `instruction` describes what to do and `expected` describes the observable result. These requirements apply even when approval or provisioning is delegated. The host assigns those roles independently of the guide.

Each step supplies its inputs in a `parameters` object. An operation with no inputs, such as viewing the current delegation in these fixtures, may omit the field or supply `{}`. The checker tests both forms in requests and service advertisements. It also tests missing steps, incomplete guides and invalid parameter types. The host checks which inputs the provider requires and whether the instructions match the proposed operation.

### Commands and guarantees left to the host

[plan-commands.json](plan-commands.json) creates, checks and removes a dedicated principal from a terminal. Each step keeps its guide, operation and source and adds one [`command`](../specification/provider-access.md#commands-for-the-operator). Its `goal` states that the provider assigns the read per project, so the right is wider than the single resource the integration needs. Check that your parser

1. accepts every line under `accept` in the [shared command lines](vectors/command-lines.json) and rejects every line under `reject`, in any step and in `inspect`
2. rejects a valid command whose placeholder is missing from the `instruction` of the same step, even if another field of the step names it
3. shows a command on one line and never runs one.

[plan-host-enforced.json](plan-host-enforced.json) is a plan for a service that issues one token with no expiry, no view of rights and no way for the customer to delete it. Its [`enforcement`](../specification/provider-access.md#guarantees-the-service-cannot-enforce) leaves all three guarantees to the host and its `verify` lists one probe that must succeed and one that must be refused. All seven combinations with at least one `host` are valid. All three set to `service`, a missing member, an extra member and any other value are invalid. See the [invalid plans](invalid/).

The four [negative fixtures](invalid/) named `plan-command-*` and `plan-enforcement-*` fail the schema. The placeholder rule of item 2 needs the parser.

### Approval lifetime and retry

Use [plan-use.json](plan-use.json) with a 60-second lifetime. Start independent exchanges for each grant. Deliver `approved` at time 100, repeat it at 120, then deliver `provisioning` and `verified`. At 131 accept an otherwise valid grant expiring at 160 and reject one expiring at 161. A second grant cannot repair a rejected terminal grant on that revision. During recovery, verify the [original approval deadline](../specification/provider-access.md#recover-the-original-deadline) even if the first delivery was delayed.

## Trust records

The [trust schema](../schemas/trust.schema.json) validates [three kinds of companion record](trust/) separately from messages. The [discovery example](service-discovery.json) also carries a candidate in service metadata. Verify that every advertised candidate names the containing service. Exact ID equality and relationships across records require semantic checks in addition to JSON Schema.

Use [the use plan](plan-use.json), [mandate](trust/mandate.json) and [admission](trust/admission.json) with a fixed clock before both expirations. Supply authenticated presentation values separately from the request. The [server tests](../crates/oasi-server/tests/trust.rs) use a trusted fixture identity and release.

| Test | Expected outcome |
| --- | --- |
| Register only the owner mandate, discover its service, account and phase | One candidate. No access or decision callback. |
| Admit the named presenter and Subject | Review may begin. A handle still fails until a verified grant exists. |
| Copy the plan to a second Subject in the same namespace | No review or provisioning. |
| Change issuer, account, phase, actor, constraint, recipient or a pinned revision | Reject the mismatch. |
| Replay a denied effect with a fresh ID via a different Authority | No new decision. |
| Present the [host-enforced plan](plan-host-enforced.json) for account `c` under a delegated mandate without `host_enforced`, or with only two of the three guarantees | No covering mandate. No review and no decision. |
| Repeat with the [second mandate](trust/mandate-host-enforced.json), or with manual approval and no listing | Review may begin. |
| Revoke the admission after granting | Refuse the next use. The mandate can still be discovered. |
| Revoke the mandate | Remove the candidate and reject dependent access. |
| Require two owners, then change the approved destination | Block the transfer. |

The [Authority setup and delegation examples](interop/delegation.md) follow an agent-assisted setup, a reviewer obtaining its own access through another Authority, cycle prevention and withdrawal across dependent grants.

### First use of two services

Start with an empty trust store and a Subject with no grants. The actor can prepare an `inferred` [use plan](plan-use.json) from permitted documentation even when discovery returns no candidates. If a necessary fact is private, request a bounded [build inspection](plan-build.json) first. Use only evidence actually released to the actor.

1. Try the use plan before enrollment. Expect zero decisions. Register the authenticated owner's mandate and retry. Expect zero decisions until the Authority admits the actor and Subject. Keep the full plan private until admission.
2. Admit the presentation and retry the unchanged request. Simulate approval, provisioning, independent verification and grant issuance.
3. Repeat for a second service with a fresh request ID, mandate and admission. Keep the same Subject and release. Check that the two handles work only for their respective requests.
4. Submit a higher revision of the first request and return `pending`. The first grant stops working immediately. The second remains usable for its independently authorized operation.

## Run the checks

From the repository root, use Python with `jsonschema[format]` installed and a stable Rust toolchain.

```sh
python3 conformance/check.py
cargo run --locked -p oasi-cli -- check-trust conformance/trust/*.json
cargo test --locked --workspace
```

The schema check accepts the messages above, rejects each document in [invalid/](invalid/) and tests field requirements across all statuses. The Rust suite also checks relationships between messages and the order of decisions. A production host still needs to authenticate parties, verify effective permissions and enforce grants at use.

The [interoperability exercises](interop/README.md) compare decisions and simulated provider effects across two hosts. They include [baseline measurements](interop/baseline.md) and a [guide to reviewing changes](interop/guide.md).
