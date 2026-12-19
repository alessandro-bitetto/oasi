# OASI provisioning plan

Profile URI `urn:oasi:provisioning-plan:v1` for [draft-01](draft-01.md).

An agent can propose integration with a service that has never appeared in the host's configuration. It learns the service's permission model and administration procedures from permitted evidence. It submits both the exact assignments and the procedure for making, verifying and undoing them. A provider-specific executable or catalog entry is never required by this profile.

## Roles at first use

* **Subject.** The isolated integration identity starts empty. It receives only explicitly provided inputs and its own verified runtime access.
* **Agent.** Use permitted evidence for planning. Compare runtime requirements against only the subject's live use grants. Identify the real permission boundary, recipient and minimum assignable rights. Cite the applicable documentation and supply the full procedure. If more private evidence is needed, propose a bounded inspection before proposing application access.
* **Authority.** Decide on a complete proposal for the authenticated subject within an independently established mandate. The Authority need not design the integration.
* **Provisioner.** Apply the approved change using an existing provider-recognized identity. A provider administrator can act in both roles.
* **Host.** Bind the proposal to the participants and subject, collect independent evidence of effective access and enforce the decision at release and use.

An unknown service can be reviewed. An unknown recipient, unverified delegation or uninterpretable effect cannot be approved. A human with an authenticated provider session may establish the necessary trust on first use. Neither the service identifier nor a documentation reference establishes that trust. The host independently selects the Authority and Provisioner. It MAY reuse an Authority enrolled for the service and account after verifying that its current mandate covers the request. That mandate grants the subject no rights.

### The first installer

A delegated Provisioner needs an identity at the provider that can assign, inspect and remove the rights in its mandate. Before the first one exists nobody but the account owner can create it, and no message can. The profile needs no special mechanism for this. The installer's access is an ordinary request.

* The agent prepares one plan whose `principal` is the installer's own dedicated provider identity and whose `requires` lists the administrative rights that identity needs. It supplies the creation, check and removal steps, with [commands](#commands-for-the-operator) where the provider documents a command-line tool.
* Both modes are `manual`. The account owner reviews the plan and applies it by hand in their own authenticated session. The owner can hold both roles. No participant other than the owner needs standing at the provider.
* Verification, the deadline and revocation apply as for any other grant. The credential goes to the host through a protected channel, never through the plan, a chat or a file.

A later mandate can name that installer as Provisioner for requests within its ceiling. An installer MUST NOT decide or install its own access. Its rights MUST stay within what it needs to assign, inspect and remove the rights it serves. Renewing it is a fresh request.

### Use available evidence before asking

Start with the requested outcome, earlier answers and sources the actor is permitted to consult. Trace a candidate operation to the effect it actually performs. For example, a documented readiness check may only confirm that a process responds. If the goal concerns storage availability, check whether the operation tests that dependency. A source revision can explain intended behavior. Establishing which revision is deployed may require separate evidence.

Hosts SHOULD tell the actor when disclosed results were limited by a search budget, truncation or skipped inputs, without revealing excluded content. An empty result from a bounded search cannot establish absence outside its coverage. Identify the specific unresolved fact. If it requires private metadata, propose a bounded build inspection where possible. Ask the user for information or a decision only when permitted evidence cannot resolve it. A request to investigate further supplies no new fact, approval or permission.

### Admission before review

Before sharing the plan, the host authenticates the Authority, checks the resource owner's mandate and establishes that this actor may present the Subject. It can start with the target, phase and authenticated presentation. The [trust records profile](trust.md) describes how to reuse an enrolled mandate while admitting each Subject separately. Keep those records out of the agent's plan. If the owner has yet to confirm the exact rights, first-use review may establish their semantics and ceiling before approval. The host MUST withhold access when it cannot verify the necessary enrollment.

Where a plan depends on key generation, secret delivery or isolated execution, the host SHOULD advertise its available facilities. The agent MUST identify missing prerequisites instead of assuming that a Subject identifier supplies those facilities. A manual operator cannot verify an unavailable delivery path.

## Message contract

Use a separate standard `request` for each service, account, recipient, phase and decision. Reuse the same host-bound subject URI for all requests belonging to one integration. Every decision MUST echo that URI. The [JSON schema](../schemas/oasi.schema.json) and Rust parser validate the following structure. An agent deriving a plan from provider documents uses `integration.source = inferred`. The core rules for `native` still require an exact accepted OASI service advertisement.

| Field | Requirement |
| --- | --- |
| `subject` | Absolute URI assigned to this integration by the host. |
| `service` | URI identifying the permission system responsible for these assignments. |
| `goal` | Rationale, including the missing fact for discovery and any unavoidable breadth of a provider role. |
| `phase` | `build` for temporary discovery or `use` for the intended integration. |
| `integration.capability` | `access` |
| `integration.evidence` | References to permitted evidence supporting this proposal, including prior discovery results where relevant. |
| `integration.method.profile` | `urn:oasi:provisioning-plan:v1` |
| `integration.method.authentication` | Required closed [authentication object](draft-01.md#provider-authentication). Declare one supported method for the dedicated provider identity in either phase. |
| `integration.method.requires` | Nonempty ordered list of distinct native assignments. |
| `integration.method.parameters.account` | Nonblank provider organization, tenant or account identifier. |
| `integration.method.parameters.principal` | Dedicated provider identity for the requested phase. The host MUST verify the mapping to the subject and phase. A human administrator's existing login cannot be supplied as the integration's identity. |
| `integration.method.parameters.ttl_seconds` | Positive integer at most 9007199254740991, bounding the lifetime from approval. Installation time counts toward the limit. |
| `integration.method.parameters.plan` | The procedure defined below. |
| `integration.method.parameters.enforcement` | Optional. Present only when the service cannot end, show or remove the access by itself. See [guarantees the service cannot enforce](#guarantees-the-service-cannot-enforce). |

Each assignment uses an absolute resource URI, the provider's actual entitlement identifier in `action` and optional provider-enforced `constraints`. Request the true resource boundary and disclose any broader scope the provider requires. A desired output, database query or polling interval cannot narrow a native assignment. The declared rights are the maximum effective access that may be granted.

The agent MUST establish the method from evidence and the host's supported capabilities. A manual plan is subject to the same catalog as a delegated plan. If the provider requires an unsupported method, stop before submission. The host MUST reject conflicting steps and withhold the grant when the selected mechanism or principal cannot be verified. No step may redeclare `authentication` inside its parameters.

### Plan

The plan and its steps are closed objects. Each step carries the agent's readable instructions and the native operation with its source. Technical inputs accompany the instructions when the operation needs them.

| Field | Meaning |
| --- | --- |
| `manual` | Required human-readable instructions from the agent, defined below. |
| `operation` | Required documented provider operation or native console action. |
| `reference` | Required locator for the applicable documentation or evidence, including a section or operation identifier where needed. |
| `parameters` | Object with the precise native inputs. The agent MUST include all inputs the operation needs, including scope, recipient and expiration where applicable. A step taking no inputs MAY omit this field or supply an empty object. |
| `command` | Optional command line for an operator who performs the step with the provider's command-line tool. See [commands for the operator](#commands-for-the-operator). |

The plan MUST contain ordered, nonempty `review`, `apply`, `verify` and `revoke` lists. A build plan MUST also contain exactly one `inspect` step. A use plan MUST omit `inspect`.

| Member | Required effect |
| --- | --- |
| `review` | Before approval, check the proposal using the operator's existing mandate. These checks MUST NOT change provider state, perform private discovery for the agent or disclose private data to it. |
| `apply` | Establish only the proposed access, with an enforceable deadline. |
| `verify` | Obtain a fresh effective-access view including inherited rights, enforced conditions, recipient, target and actual expiry. |
| `inspect` | Read the specific missing metadata under the temporary identity. No application work. |
| `revoke` | Undo only changes attributable to this revision, including partial installation, and verify removal. |

The deadline in `apply`, the view in `verify` and the verified removal in `revoke` are guarantees of the service. A plan for a service that lacks one of them says so in [`enforcement`](#guarantees-the-service-cannot-enforce) and writes those steps as defined there.

Where a value is assigned during installation, the proposal MUST identify its authoritative source, such as the identifier returned by a specific creation step. The Provisioner MUST bind the value to that observed result and retain it for cleanup. A runtime value MUST NOT change the recipient, service, entitlement or authorized scope. A changed procedure requires fresh review. The profile defines no expression language, command interpreter or implicit URL resolution. A placeholder in a `command` is replaced by the operator by hand.

### Approval and provisioning

The host MUST indicate `approval.mode` and `provisioning.mode` independently in the planning context. Each takes one of the values `manual` or `delegated`, as defined in [draft-01 §5](draft-01.md#approval-and-provisioning-modes). These are host assignments. An agent cannot set either mode through a request. A preconfigured identity alone establishes neither assignment.

For example, an owner can decide a request directly and entrust installation to an existing service. Conversely, a delegated policy can decide while an operator applies the plan. Both require verification of effective access.

### Agent instructions for all modes

The agent MUST supply a complete human-readable guide for every step, including preapproval checks and any temporary inspection. This requirement applies to every combination of approval and provisioning, including two delegated roles. The field name `manual` identifies the guide. It does not select a mode or change the participant responsible for the step.

The `manual` object accepts exactly three required nonblank strings. The agent MUST write the instructions in the language specified by the host, in the order the recipient will follow them, preserving native field names and values. A reader must be able to follow them without the original chat or decoding a provider payload.

| Field | What the operator needs |
| --- | --- |
| `where` | Exact console navigation path or provider tool and operation for the target account and resource. |
| `instruction` | Action to take, field names and exact values to enter or compare. Identify the source of each nonsecret value available only during the procedure. |
| `expected` | Observable result and the conditions under which the operator must stop. |

Guidance MUST match the documented operation, scope and parameters. It MUST NOT contain secrets. A command line belongs only in the step's `command`. The host MUST return a missing, ambiguous or inconsistent procedure for correction before approval. A host cannot replace missing agent instructions with its own interpretation of the metadata. The operator uses an independently trusted provider session. Any missing private evidence needed to design the plan requires a separate authorized discovery step.

### Commands for the operator

A step MAY carry one `command`. The agent hands over the exact line that a person would otherwise assemble from `operation` and `parameters`. It is text for a human operator. It changes neither who acts nor what was approved.

* **Shape.** One program invocation on a single line of 1 to 2048 printable ASCII characters, without a leading or trailing space. The characters `;` `&` `|` `` ` `` `$` `\` `!` `<` and `>` MUST NOT appear anywhere, quoted or not, except in a placeholder. A command therefore cannot chain, pipe, substitute, redirect or continue on another line in common shells.
* **Placeholders.** Write `<NAME>` for every value known only during the procedure, such as an identifier returned by an earlier step, the approved deadline or a secret. `NAME` starts with a capital letter and continues with at most 63 capital letters, digits or underscores. The same step's `instruction` MUST contain each placeholder and say where the operator obtains the value. A command MUST NOT contain a secret or an invented value. Common shells refuse a line whose placeholder was left in place.
* **Meaning.** The command MUST perform exactly the step's `operation` with its `parameters`, in the syntax of the cited `reference`. A command in `review` MUST be read-only. `manual`, `operation` and `reference` stay required. A reviewer checks the command against them and an operator without the tool can still follow the step.
* **Who runs it.** A manual operator, in their own authorized session, after reading it. The host shows it as data and MUST NOT run it. The host MUST show it on one line or otherwise ensure that copying it cannot introduce a line break. A delegated Provisioner MUST NOT run it or derive its actions from it. It acts on `operation` and `parameters` under the [execution rules](#trust-and-execution).

The schema checks the shape. A parser MUST also reject a command whose placeholder is missing from the instruction of its step. Implementations can compare their shape check against the [shared command lines](../conformance/vectors/command-lines.json).

See the [build](../conformance/plan-build.json) and [use](../conformance/plan-use.json) fixtures for the wire shape, and the [plan with commands](../conformance/plan-commands.json) for a principal created, checked and removed from a terminal. These fixtures carry no evidence of provider support or access.

## Guarantees the service cannot enforce

The profile asks three things of the service. It ends the access by itself at a deadline. It shows the recipient's effective access. It removes the access and lets the Provisioner see that it is gone. A cloud permission system usually does all three. A small service that issues one long-lived token may do none. Without a way to say so, a careful agent can only stop and a careless one presents a weaker integration as an equal one.

A plan MAY carry `enforcement` in its `parameters`. It is an object with exactly the members `expiry`, `verification` and `removal`. Each is `service` or `host`, and at least one MUST be `host`. A plan whose service provides all three omits the member. Absence means `service` for each and leaves every other rule of this profile unchanged.

| Member | `host` declares that | The host then |
| --- | --- | --- |
| `expiry` | The service will not end the access by itself at or before the approved deadline. | Ends use at the approved deadline and starts `revoke`. |
| `verification` | The service offers no independent view of the recipient's effective access. | Tests the access by using it, as `verify` describes. |
| `removal` | The Provisioner cannot observe removal with the standing it has. | Suspends use at once and reports removal as unconfirmed until it is observed. |

Each member stands alone. A guarantee left with the service keeps its strict rule. The [fixture](../conformance/plan-host-enforced.json) shows a plan that leaves all three to the host.

1. **Evidence.** The agent MUST assign a guarantee to the host only when its evidence shows that the service cannot provide it. It MUST state each such limit in `goal` in plain words. A missing tool, an untested assumption or convenience is no reason. Where the service can provide the guarantee, the plan MUST use it.
2. **Custody.** The host can stand in for the service only while no usable copy of the credential exists outside its protected store. `apply` MUST deliver the credential to the host through a protected channel and leave no other copy. In a manual deployment the trusted operator who installs the access is part of that custody. A host that cannot keep custody MUST refuse the plan before review.
3. **Expiry.** The grant MUST end no later than the approved deadline. If the service also enforces an expiry, the earlier of the two applies. At that time the host MUST refuse use, also after a restart, and MUST start `revoke`. A copy of the credential taken outside custody would still work. That is the difference from native expiry, and the host MUST NOT describe the access as expiring at the service.
4. **Verification.** `verify` lists probes in place of a view. For each right in `requires` it gives at least one operation that must succeed and at least one just outside the requested boundary that must be refused. A probe MUST NOT change data or disclose more than the approval covers. The Provisioner or a trusted human runs each probe with the new credential and the host records every result. One different result fails verification. Rights that no probe exercised stay unknown. The host MUST NOT report the result as observed effective access.
5. **Removal.** On expiry, revocation or failure the host MUST stop use at once and report only that. `revoke` says whom to ask for native removal and how removal is finally observed, for example by a refused probe. The host MAY keep its sealed copy of the credential for that probe alone and MUST destroy it once removal is observed or abandoned. Until removal is observed the host MUST keep the request open as unconfirmed and tell the owner.
6. **Decision.** The declaration is part of the bound request. The host MUST present every guarantee left to it to the Authority in plain words before the decision. An operator who decides the request directly accepts them by approving. A delegated Authority can approve only what the owner listed for that service and account. Under the [trust records](trust.md#establish-a-mandate) a mandate with delegated approval covers the request only if its `host_enforced` names every guarantee the plan leaves to the host. Otherwise no mandate covers it and no decision is made. Approval covers this revision only.
7. **Truthful reporting.** `requires` still lists the real native assignment. A plan MUST NOT use `enforcement` to obtain more than the service would otherwise assign. `verified` then means that the declared checks passed. Every later summary of the grant MUST keep the distinction between what the service enforces and what the host holds.

Scope is not among these guarantees. `requires` states what the credential can do at the service. Where the service assigns only a broader right than the goal needs, the request names that right, `goal` says what else it covers and whoever owns all of it decides. A host that also limits which operations a Subject may send does so under its own policy. It MUST NOT present that limit as the service's boundary.

## Trust and execution

1. **Check the proposal.** Before review the host MUST return incomplete proposals, including missing required guidance, to the agent for correction. The operator MAY return unclear instructions for correction before the first decision. Before approval the host MUST independently establish the provider account, subject, real entitlement semantics, mandate, executability, verification method and cleanup path. Missing authority requires a provider owner. No decisions or privileges arise from a preflight error.
2. **Bind and decide.** The host MUST bind the entire immutable request, including the plan and all evidence, to the authenticated parties and revision. Approval covers only those effects. A declaration by the agent cannot appoint an administrator, supply a verifier or authorize a credential destination.
3. **Apply.** The Provisioner MUST use a trusted provider session and recheck its mandate. Administrative credentials stay outside the proposal and agent. All steps are untrusted data. A manual Provisioner uses the provider's own tools. A delegated Provisioner MUST independently validate every operation, destination and input against its trust policy. It MUST NOT run agent-supplied code with elevated credentials. That includes a step's `command`. If it cannot establish the meaning or effects of an operation, the host MUST withhold access. Changing the Provisioner requires a new binding and a fresh decision sequence.
4. **Verify.** The host MUST obtain an independent observation. The proposed verification step, an approval, the submitted policy and a successful installation response cannot themselves prove effective permissions. A trusted human verifier may report a live provider observation. The host MUST reject unknown or excessive rights, missing rights, unenforceable constraints or a later expiry. The grant deadline MUST NOT exceed either the native deadline or the approved limit. A plan that leaves a [guarantee to the host](#guarantees-the-service-cannot-enforce) changes only the check it names, in the way defined there. Verification failure after approval results in `failed` and cleanup.
5. **Inspect or stop.** A verified build grant authorizes only the specified inspection. The host rechecks live access at use, retires discovery rights and binds released evidence to the request ID. The agent can repeat discovery or propose use rights in a fresh request. Authorization never carries over. A use grant leaves application execution to the caller. A deployment must isolate the subject's runtime from the actor's context, credentials and all discovery bindings. An explicitly approved resource such as a file destination may be exposed through a narrow host operation.
6. **Recover.** Temporary access MUST remain bounded if the host stops. The Provisioner MUST preserve the target and change references needed to recover an interrupted installation. A local timer or a deleted handle alone cannot revoke provider rights. Where the approved plan leaves expiry or removal to the host, sole custody of the credential stands in for the service within the limits stated there. The host MUST keep the deadline and the custody record across restarts.

### Recover the original deadline

Record the authenticated approval time or the resulting absolute deadline with the bound revision. A provisioning plan's lifetime starts at approval and includes installation time. The deadline must also respect every earlier cutoff, including the observed native expiry. Receiving a delayed decision, replaying the decision log or repeating an approval cannot extend access. If the host cannot establish the original limit after an interruption, it MUST keep access blocked.

For example, approval at Unix second 100 with `ttl_seconds` of 60 permits expiry at most at 160. First delivery at 110 gives the client a weaker upper bound of 170. The host still enforces 160. A replay at 120 leaves both limits unchanged. The decision messages alone do not authenticate the original approval time.

## Local deployment

The [terminal host](../examples/local/README.md#authority-discovery-and-admission) accepts compact input with a required `authentication` object. It expands this object to `integration.method.authentication` on the wire. The host preserves the submitted plan and the presence of step parameters when binding requests. The local TTL limits, manual confirmations and [bound HTTPS and SFTP reads](../examples/local/README.md#optional-live-build-read) are deployment choices.
