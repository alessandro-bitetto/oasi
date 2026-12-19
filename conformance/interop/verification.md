# Checking the native recipient

The [two-host comparison](README.md#reproduce-the-comparison) exercises the
[verification rule](../../specification/provider-access.md#trust-and-execution)
using synthetic provider records. Both [Rust](../../crates/oasi-cli/examples/interop.rs)
and [Python](host.py) receive the same evidence and decide independently.
The `creations` and `observation` fields belong only to local test commands.
The draft-01 request, decision and v1 plan stay unchanged.

## What the hosts compare

For the [existing principal](../plan-use.json), the plan, assignment and
verification step all name `p`. The provider must report `p` as the effective
recipient. The actor or Subject URI used to redeem a handle is a separate
identity.

For a generated principal the provider assigns `identity-7` to the proposed
name `p`. Before assigning rights the simulator submits the raw lookup rows
on a repeated `provisioning` step. Each adapter requires one creation record
matching the request ID, revision, service, account, Subject, phase and name.
It checks the source identified in the plan and retains the returned principal
and key references. An identical lookup can be retried. A replacement ID
cannot silently redirect the assignment.

At verification the provider reports effective access separately. For example,
the successful generated case observes

```json
{
  "recipient": "identity-7",
  "permissions": [{"resource": "urn:example:resource", "action": "right"}],
  "expires_at": 160
}
```

In this example, observing the name `p` or another opaque ID fails even with
the exact rights and expiry. The test provider has a closed observation format.
Each adapter rejects missing or unknown fields.

## When the service shows no effective access

A plan can [declare](../../specification/provider-access.md#guarantees-the-service-cannot-enforce)
that verification rests on the host. The Provisioner then reports whether
every probe in `verify` behaved as written. In `11-tested` the service issued
one credential that never ends, so the report is

```json
{"recipient": "p", "tested": true, "expires_at": null}
```

Both adapters accept this shape only under that declaration. `tested` must be
a JSON boolean. A report of observed rights is stronger evidence and stays
acceptable. A report carrying both is rejected. With `expiry` left to the host
a `null` or later provider expiry is replaced by the approved deadline. An
earlier one is kept. With `expiry` left to the service the same `null` fails,
whatever the probe says.

## Reading the traces

* `06-matching` and `08-interrupted` resolve one ID, install once and grant.
  The remaining `06-` cases fail before assignment and clean up the creation.
* `07-missing`, `07-missing-recipient`, `07-wrong-recipient` and
  `07-unknown-field` exercise incomplete, mismatched and unexpected evidence.
* `07-generated-name` and `07-generated-other` change the observed recipient.
  In `07-generated-unbound` a faulty installer proceeds without a confirmed
  lookup. Even an observation of `identity-7` cannot establish its own binding.
* `07-mandate-expiry` and `07-admission-expiry` set one trust record to
  expire at second 130. The plan would allow access until 160. Both hosts
  reject the native assignment ending at 150 and block a shorter grant ending
  at 120. The earlier grant expiry would still leave native rights in place
  after the trust record expired.

* `11-tested` and `11-observed` grant to the approved deadline of 160 and
  refuse use at 160. `11-outlasting` caps a provider expiry of 500 at 160.
  `11-ends-first` keeps a provider expiry of 130.
* `11-probe-failed`, `11-probe-untyped`, `11-probe-unreported` and
  `11-probe-and-rights` fail on the report itself. `11-excess-observed`
  fails on an observed extra right. `11-service-expiry` and `11-service-view`
  keep one guarantee with the service and fail when the report cannot
  support it. `11-undeclared` repeats a passed probe without the declaration.
* `11-unaccepted` and `11-partly-accepted` present the plan to a delegated
  Authority whose mandate lists none or two of the three guarantees. Both
  hosts find no covering mandate and record zero decisions. `11-any-order`
  lists all three in another order and `11-direct-owner` has the owner
  decide directly without a listing. Both reach a grant.

For each failure with a live mandate the runner checks for `failed` with a
reason, attempts a grant and use, and confirms simulated cleanup using the
original change records. Where removal rests on the host the runner records
the destroyed credential and an unconfirmed removal request instead. The simulator supplies trusted test inputs. A real
host must authenticate their source, obtain a fresh effective-access view
and preserve cleanup references across interruptions.
