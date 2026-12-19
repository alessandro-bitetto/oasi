# OASI trust records

Companion profile for [draft-01 §5](draft-01.md#5-establish-trust-and-delegate). The terms MUST, MUST NOT, SHOULD and MAY have the meanings given in that draft.

A team can reuse a resource owner's mandate across many integrations. Each integration starts with its own Subject. The deciding Authority controls admission even when a delegated policy decides every eligible request immediately.

## Example

A customer owns a workspace. The customer authorizes its security team to decide whether integrations may publish to one channel and authorizes a separate installer to configure that access. The security team trusts a particular host to identify team members and released integrations.

1. The host finds a candidate for the workspace. It authenticates the security team and checks the customer's mandate and the installer's independent standing at the workspace.
2. The security team checks who is presenting which integration. It accepts a particular Subject from the trusted host. Someone copying its code into a second integration has to establish a separate admission.
3. The host sends the admitted proposal for approval. The installer receives the approved revision. The host verifies the effective access and makes the grant usable only by that Subject.
4. The customer withdraws the mandate. Existing handles stop resolving and the installer removes the associated workspace privileges. The host retains evidence of incomplete cleanup.

The reusable relationship ends at step 1. An admission permits review. Approval, installation, verification and grant issuance remain separate.

## Representation and provenance

The [trust schema](../schemas/trust.schema.json) describes three standalone JSON records. Use the same UTF-8, strict member, absolute URI and exact comparison rules as draft-01. Records have `version: "draft-01"` and a `kind`. Times are positive safe integers in Unix seconds, with an exclusive upper bound. An implementation MUST reject duplicate keys, unknown fields and invalid types. The reference parser limits an individual record to 256 KiB.

These records travel through a host's trust mechanism, outside the request and decision sequence. A deployment adopting the profile MUST configure its trust roots, authenticate the source of each record, verify its intended audience and check that it is current. Suitable mechanisms include direct confirmation by an authenticated administrator, a private shared policy store or authenticated exchanges with external participants. A host receiving signed records MUST verify signing authority for this target and protect against replay. The profile does not specify a signature algorithm, identity provider, storage format for private keys or network endpoint.

| Kind | Source and visibility | Effect |
| --- | --- | --- |
| [authority](../conformance/trust/authority.json) | Service metadata or a directory visible to the caller | Suggest a candidate. |
| [mandate](../conformance/trust/mandate.json) | Verified resource owner, visible to the responsible participants | Limit who may decide and install which permissions. |
| [admission](../conformance/trust/admission.json) | Authority named in a current mandate, visible to the verifying host | Accept presentations by one actor for one Subject under that mandate. |

Identifiers are data. A record, a URL, a copied handle, an agent's claim or an invitation alone MUST NOT establish trust. The agent MUST NOT supply the trusted records, select its own approver or appoint an installer through a request. Any identifier that looks like a URL still requires independent authorization before retrieval.

## Discover a candidate

Look up an exact `service`, `account` and `phase`. The service is the permission system's URI. The account is its native tenant or account identifier. The phase is `build` or `use`. An `authority` record repeats these values and names the candidate Authority URI and the two independent modes `approval` and `provisioning`. Each mode is `manual` or `delegated`. The advertised modes are hints until independently confirmed.

A service MAY advertise a nonempty array of unique candidate records under the optional `urn:oasi:authorities:v1` key of its `extensions` object. Every entry MUST identify that same service. See the [complete advertisement](../conformance/service-discovery.json). Readers unaware of this extension may ignore it. A service can also participate without publishing any OASI metadata.

The host MUST apply caller visibility rules before disclosing candidates. Discovery SHOULD omit private mandates, admitted identities and permissions. Before mutual authentication, do not forward goals, artifacts, plan steps or evidence to a candidate. The host MAY use a previously verified introduction or invite a resource owner through an independently chosen channel. If a target is new, the owner can establish a mandate for this proposal alone. Invitations do not enroll their recipients.

## Establish a mandate

The owner's authenticated mandate contains the following fields in addition to version and kind.

| Field | Meaning |
| --- | --- |
| `id`, `owner` | Immutable mandate URI and resource owner URI. |
| `authority`, `provisioner` | Exact party URIs for decisions and installation. Either or both can be external to the host. |
| `approval`, `provisioning` | Mode assigned to each responsibility. An operator can perform both directly. |
| `service`, `account`, `phase` | One permission system, one account and one phase. |
| `permissions` | Nonempty ceiling of distinct native permissions. |
| `host_enforced` | Optional nonempty list of distinct values among `expiry`, `verification` and `removal`. The owner lets a delegated Authority accept these [guarantees from the host](provider-access.md#guarantees-the-service-cannot-enforce) where the service lacks them. |
| `expires_at` | Deadline for this mandate and all access depending on it. |

The host MUST establish the owner's right to decide for the target. It MUST verify the Provisioner's separate ability to apply, inspect and undo the proposed changes using a provider-recognized identity. The mandate supplies no provider credential. Where no Provisioner has such an identity yet, the owner installs [the first one](provider-access.md#the-first-installer) by hand from a plan like any other. A delegated agent is subject to the same checks as a person, policy or service. The host MUST enforce the ceiling outside the deciding model.

A request MUST be covered in full by one applicable mandate. Each requested permission must match a ceiling entry, including resource, action and all constraints. A plan that leaves a guarantee to the host is covered by a mandate with delegated approval only if `host_enforced` names that guarantee. A mandate with manual approval needs no listing, because its operator decides each request directly with the declaration in view. The listing accepts a weaker guarantee. It never widens the ceiling. Omission, an empty object, a wildcard and a purportedly narrower provider expression are distinct. A host needing a different ceiling must obtain a fresh mandate. The host MUST validate the method's actual effects and recipient independently. Matching strings alone cannot establish what an administrative operation does.

No onward delegation is implicit. This profile describes a direct owner mandate. An organization using an upstream delegation chain MUST verify its origin, current scope, permitted delegation depth, lack of cycles and all deadlines before accepting the resulting relationship. It MUST preserve the strictest applicable limits.

## Admit the Subject

The host reserves a Subject identity before requesting runtime access. An inactive draft can have an identity with zero grants. The Authority MUST authenticate the presenter and verify its right to represent this Subject for this release. The power to create a draft or to join a namespace alone MUST NOT confer that right.

The Authority's admission records the following fields.

| Field | Meaning |
| --- | --- |
| `id`, `mandate`, `authority` | Immutable admission URI, parent mandate URI and its deciding Authority URI. |
| `issuer`, `namespace` | Trusted identity issuer and exact namespace URIs. |
| `actor`, `subject` | Distinct absolute URIs for presenter and represented integration. |
| `expires_at` | Exclusive admission deadline. The parent deadline still applies. |

A standing policy for a team, namespace or organization MAY issue individual admissions for eligible Subjects. It MUST check the authenticated issuer, actor, sponsorship and activation rules for each one. The portable record always names one Subject. A name pattern, prefix or namespace membership is insufficient.

The host MUST independently authenticate the issuer, namespace, actor, Subject and release. A release denotes an immutable snapshot of the covered behavior, inputs and artifacts. The host MUST verify that the request's explicit Subject matches the presentation and that its provider principal is dedicated to the appropriate Subject and phase. A changed actor, Subject or release requires a fresh request ID. Each revision requires a fresh decision under the current admission. A new release always requires current proof of sponsorship, even where an admission remains valid.

## Resolve and decide

1. Filter current mandates by target, phase and the complete required scope. Match their live admissions to the authenticated presentation. Require one unambiguous relationship for this decision. The host can resolve ambiguity under an independently established policy before routing. Never pick the first match or combine several partial mandates.
2. Missing mandate, missing admission, refused presentation and ambiguous routing are preflight outcomes. They produce zero OASI decisions and no installation. A local interface SHOULD identify the corrective action to an authorized operator while limiting disclosure to an untrusted caller.
3. Pin the exact mandate and admission IDs, parties, release, identity, proposal, evidence and artifact snapshot to the request ID and revision. Recheck them before disclosing the full plan, at each transition, before every provider change and at use. Only the authenticated Authority may decide. Follow the [standard sequence](draft-01.md#6-observe-the-decision-sequence).
4. Treat an Authority's `denied` as a refusal. Hosts MUST prevent retries through alternative decision makers, new request IDs or relabeled plans for the same denied effect. A new owner policy or an explicitly authorized change of scope requires fresh checks. An Authority offering an alternative uses `offered`.
5. Bound the deadline by the earliest of all applicable mandates, admissions, approvals, the approved lifetime and independently observed provider expiry. Where the approved plan leaves expiry to the host, a missing or later provider expiry leaves the other limits in force. A retry MUST NOT restart any clock. Verify a handle against the bound revision and recipient at use. Only the actor's discovery channel can consume a build grant. Only the Subject can consume a use grant.

### More than one owner

Reading source data and writing to a destination may together disclose information. A host MUST identify the owners whose consent is required for the combined effect and enforce their intersection. It MUST bind each required approval to the same release, exact effect, permitted data projection, audience and destination. A source-read grant and an unrelated write grant do not establish this consent.

For example, the data owner permits one count to be shared and a channel owner permits delivery to a named channel. The host checks both decisions for this exact transfer before approval and again before use. If a party refuses, the destination changes, the runtime cannot enforce the projection or an approval expires, that transfer MUST stay blocked. Independently authorized local work may continue. A deployment may collect approvals privately and expose a single accountable Authority in the decision sequence.

## Withdraw, replace and recover

Mandate and admission IDs MUST be unique in the trust domain. Records are immutable. Replacing the owner, decision maker, installer, account, permission ceiling or admission relationship requires fresh records. Revoke the old IDs and start a fresh request or revision under a verified relationship. Prior decisions and handles cannot move to the replacement.

An authenticated owner can withdraw a mandate. The bound Authority can withdraw an admission. The host can always stop local reliance on either. Withdrawal takes effect through the trusted mechanism, for example a live authorization lookup or an authenticated withdrawal of the specific record ID. The host MUST reject stale snapshots, retain revocation history where replay is possible and withhold access when freshness cannot be established. Revocation of a mandate invalidates every dependent admission and grant. Withdrawing one admission leaves independent Subjects and the parent's other relationships intact.

On invalidation the host MUST prevent further use, isolate partial changes, arrange provider cleanup and verify removal. A valid Authority may report an installation failure with `failed`. If its own mandate has lapsed, abort locally and keep a recovery record. Do not fabricate a decision from a party that can no longer decide. A local state change alone cannot guarantee native revocation. A deployment needs enforceable provider expiry or independent mediation that survives host failure. For a plan approved with expiry or removal left to the host, that mediation is the host's sole custody of the credential. The host then reports native removal as unconfirmed until it is observed.

## Reference implementation

* [Rust records](../crates/oasi-core/src/trust.rs) parse structural data. [TrustSession](../crates/oasi-server/src/trust.rs) wraps decision processing for a trusted host. Its methods take already authenticated inputs. It keeps records, revision pins, denials, revoked IDs and handle history in memory. A durable deployment must persist the relevant state and provide a trusted clock.
* The host calls `require_approvals` for operations with several owners. It supplies independently authenticated current approvals and enforces the returned deadline. The library cannot infer a data flow from arbitrary program code.
* The [terminal trial](../examples/local/README.md#authority-discovery-and-admission) demonstrates private local enrollment and operator withdrawal. The [Playground](../examples/playground/README.md) demonstrates delegated policies, a copied Subject and live withdrawal using synthetic resources.
* The [conformance cases](../conformance/README.md#trust-records) distinguish parsing, admission, authorization and effective access. The [second mandate](../conformance/trust/mandate-host-enforced.json) lists all three guarantees for the [plan](../conformance/plan-host-enforced.json) of a service that provides none.
