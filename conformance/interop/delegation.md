# Setting up an Authority with an agent

This example uses [draft-01](../../specification/draft-01.md#5-establish-trust-and-delegate), the [provisioning plan](../../specification/provider-access.md) and [direct owner mandates](../../specification/trust.md#establish-a-mandate). The dependency checks are private host policy. The example uses existing request, decision and trust record shapes.

## Start with an owner

Suppose an owner asks an agent to prepare a reviewer for count reports in account `a`. The reviewer needs a current policy. A directory service can decide who may read that policy after checking team membership. Initially neither integration has access.

1. **Prepare a draft.** The configuration agent checks permitted documentation and identifies the permission systems, exact native actions, audience, proposed dedicated principals and cleanup procedure. It describes the intended limits of each decision. It records unknowns, including who controls the target. Missing facts stay open until independent evidence is available. The agent can prepare a [use plan](../plan-use.json) for its own operational needs. A private inspection requires a separate bounded build request.
2. **Establish the first relationship.** An independently authenticated owner confirms the scope, decision maker, installer, expiration and dependency policy. The host checks the owner's standing and restricts who can change the configuration. The agent cannot turn its proposed configuration into a trusted appointment. Without a trusted starting point the host stops before disclosure, decisions or changes.
3. **Check installation separately.** For the exact service, account, resource and native action, the host verifies that the named Provisioner can apply the change, inspect effective rights and reverse it. It checks the recipient and proposed procedure before approval. In the example the simulator recognizes one exact procedure per assignment. Keep administrative credentials outside the plan and the model.
4. **Admit, approve and verify.** Register the authenticated [mandate](../trust/mandate.json). Obtain the Authority's [admission](../trust/admission.json) for the actor and Subject before sharing the full plan. The first owner reviews the directory's request directly. The installer uses a separate provider identity. Only after independent verification does the host release access to the directory's Subject.
5. **Activate the dependent role.** The owner separately appoints the directory to decide on policy reads. The host checks that appointment and the directory's live membership access before relying on its decision. Repeat the process for the reviewer. A host should test a permitted case and a blocked case before enabling the role and retain the evidence needed to suspend and recover it.

A configuration agent can help prepare each step. This exercise supplies synthetic owner confirmations and provider observations. It tests the host boundary without running a model or contacting a provider.

## Three different sources of authority

| Evidence | What it establishes | What remains to check |
| --- | --- | --- |
| Owner mandate | Which Authority may decide and which Provisioner may install, within one exact ceiling and lifetime | Provider standing, admission, decision and actual effective access |
| Native installer authorization | A dedicated provider-recognized identity can perform and undo the specified change | Owner permission for this revision and a trusted observation of the result |
| Verified use grant | An isolated Subject can resolve its own approved access while all bindings remain live | Every other permission and any authority to decide on someone else's behalf |

### An Authority receiving access through another Authority

The owner authenticates every appointment below independently. Each row has its own request ID, mandate, admission, Subject, dedicated principal and installer binding. The same accountable party can hold several roles only with evidence for each role.

| Request | Deciding Authority | Subject receiving the grant | Native permission |
| --- | --- | --- | --- |
| `access-directory` | Owner, directly | Directory integration | `read-membership` on teams |
| `access-reviewer` | Directory | Reviewer integration | `read-policy` on rules |
| `access-report` | Reviewer | Report integration | `read-count` on totals |
| `access-audit` | Directory | Audit integration | `read-events` on events |
| `access-archive` | Owner, directly | Archive integration | `read-summary` on history |

For example, the directory receives a request from an actor representing `urn:example:subject:reviewer`. Its verified decision allows the dedicated principal `identity-reviewer` to read policy. The reviewer can now use that access when deciding a report request under its **separate** owner mandate. The report receives only count access. It cannot resolve the reviewer's or directory's handle. No upstream grant supplies a general right to delegate.

This owner requires ongoing access to the underlying evidence for these decisions. A prerequisite applies only where the owner established that dependency. Native rights at different services can differ. The host checks each assignment against one full mandate and carries forward the earliest deadline. It never unions partial mandates.

## Cycles, expiry and withdrawal

Follow authenticated role identities toward an independent root before activation. Stop on a repeated identity on the current path, a missing parent or an exceeded delegation limit. Changing a request ID cannot break a cycle. The example allows at most three edges, including the edge to the owner. That limit and the single prerequisite per role are choices of this simulator. Two branches can share a parent. An Authority that also serves as Provisioner does not by itself form a cycle.

Recheck the live prerequisites before admission, decisions, installation, release and use. If the directory's grant expires at second 135, the reviewer's grant and dependent native access must end by 135. A provider assignment lasting to 150 fails verification even if a proposed handle would expire earlier.

On withdrawal, block use first. Invalidate reliance on affected admissions, including transitive dependencies, and isolate partial changes. Confirm provider removal separately and retain outstanding recovery work. Revoking the reviewer's admission stops the report while the directory and audit remain usable. Revoking the directory's mandate stops both branches. The archive remains independent. If the deciding relationship has lapsed, stop locally without attributing another decision to the former Authority. A replacement relationship needs fresh records and decisions.

## Run the examples

Use the [same environment as the two-host comparison](README.md#reproduce-the-comparison) from the repository root.

```sh
cargo build --locked -p oasi-cli --example interop
.venv/bin/python -B conformance/interop/delegation.py --trace target/authority-traces.json
```

The [runner](delegation.py) compares 13 traces across the Rust and Python decision hosts. Both hosts share the same private dependency policy and provider simulator. Cycle, root and depth failures stop in that common policy before either decision engine is called. The traces contain fictional identifiers and handles. They exercise neither durable recovery nor external identity authentication.

| Cases prefixed with `authority-` | Expected observation |
| --- | --- |
| `bootstrap`, `scope` | Missing owner authorization, incomplete installer powers, mismatched principal, changed action or extra step cannot install anything. A valid route needs admission and all four positive decisions. |
| `access`, `native-expiry` | A second Authority receives its own grant through the first. Cross-use fails even when both grants are live. The minimum expiry is exclusive. An overlong native assignment triggers failure and removal. |
| `self`, `mutual`, `indirect`, `unrooted`, `depth` | All five paths stop with zero decisions and zero installations. |
| `branch` | A live lookup detects a withdrawn admission before the cleanup pass. An independent sibling still works. |
| `revoke-mandate`, `revoke-admission` | The backend rejects the withdrawn grant and the host detects the loss of a transitive prerequisite before setting local blocks. An unconfirmed removal remains pending until verified. The independent archive stays usable. |
| `interrupted` | Withdrawal during installation blocks verification, preserves the last valid decision and removes partial changes. |
