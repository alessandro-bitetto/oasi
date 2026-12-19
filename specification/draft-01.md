# OASI Protocol · draft-01

**Open Agent-Service Integration**

Independent working draft. No standards body has approved this document. The wire format may change.

An agent identifies a service, designs an integration for a particular goal and requests the access that method needs. An Authority decides whether to approve the plan. A Provisioner applies it. The host checks the resulting access before releasing it for use.

For example, a calendar owner can approve reading one availability signal. If the service also exposes private event details to that integration, verification must fail.

## 1. Scope and roles

| Role | Responsibility |
| --- | --- |
| Agent | Trace the target architecture, identify missing rights and propose the exact integration, installation, verification and revocation steps. |
| Host | Supply context, a writable workspace and a trust policy. Bind identities to requests, verify access and enforce it at use. |
| Service | Provide the capability. A service can participate through an existing API. |
| Authority | Decide on the proposed rights for this subject within an established mandate. |
| Provisioner | Apply the approved configuration using rights the service already recognizes. |

### One isolated subject per integration

The **actor** designs the integration and submits proposals. The **subject** is the isolated identity under which that integration will run. The same actor can design many integrations. Each has its own subject, even when they use the same service, project or machine. The Authority and Provisioner may be the same person. Their administrative rights remain separate from the subject.

A new subject starts with no ambient permissions. The host MUST give it only its explicitly bound artifacts, configuration, inputs, private state and authorized access. It MUST NOT inherit the actor's files, environment, login sessions, network reachability, agent sockets, credentials or grants belonging to other subjects. A subject identifier alone proves neither identity nor access. Deployments MUST enforce isolation at the point of execution, including when a credential or service is mediated by the host. The wire protocol does not create an operating-system sandbox.

The actor MAY consult evidence already available to it while planning. The subject MUST NOT receive project files, chat history, investigation results or the actor's workspace implicitly. A derived fact needed at runtime must be supplied as an explicit input within the approved boundary. The host SHOULD expose a minimal view of the subject's own live rights to the actor without disclosing credentials or usable handles.

OASI ends at a terminal decision. Identity systems, credential delivery, storage, execution, scheduling and revocation mechanisms belong to the deployment. OASI requires no global provider registry, preinstalled provider executable, prebuilt application integration or standing administrative account for the host. A deployment needs a verifiable basis for granting rights at each target (§5).

**MUST** marks a requirement, **MUST NOT** a prohibition, **SHOULD** a recommendation with possible justified exceptions and **MAY** an option.

## 2. Messages

Each message MUST be one UTF-8 JSON object with `version` set to `draft-01` and a `kind` from this specification. Access messages use `service`, `request` or `decision`. [Optional preparation](#10-optional-preparation) uses `participant`, `prepare`, `input_required`, `input_response` or `prepared`. An access-only implementation MUST reject preparation frames. Senders and receivers MUST follow the [message schema](../schemas/oasi.schema.json) and the rules below. Receivers MUST reject duplicate object keys at any depth, unknown versions and undeclared fields. Implementations MAY impose size and nesting limits. The reference parser limits input to 256 KiB.

Compare identifiers, including absolute URI identifiers, as exact strings. Compare JSON objects by their members regardless of member order. Array order matters. Treat identifiers as data. A URI alone grants no permission to fetch it.

Receivers MUST preserve the decimal value of each JSON number or reject the input before comparing or forwarding it. This applies to nested values, including constraints, parameters and extensions. A host MUST apply the same check to trust records and effective access observations before relying on them. A receiver that rounds `1.0000000000000001` to `1.0` could otherwise match a different permission. Check the original input before a lossy conversion. If a previously stored value cannot be verified against its source, obtain fresh evidence before relying on it.

Any access message MAY carry an `extensions` object keyed by absolute URIs. Authors SHOULD use names under their control. Senders MUST list every extension required for correct interpretation in `critical`. Every listed key MUST be present. Receivers MUST stop processing a message if they cannot honor a critical extension. They MAY ignore unfamiliar optional extensions. Extensions MUST NOT relax core requirements.

## 3. Discover a service and choose a method

A host MAY provide trusted metadata offline or supply an explicit metadata URL. A `service` message identifies the service by its `service` URI and describes one or more capabilities. Each capability has a unique `id` within that service, a `description` and one or more alternative `methods`.

A service MAY publish [candidate Authorities](trust.md#discover-a-candidate) under the optional `urn:oasi:authorities:v1` extension. This metadata grants no access or right to decide. A host can also find a candidate through local policy or an introduction from the resource owner.

A provider method groups four related fields.

| Field | Meaning |
| --- | --- |
| `profile` | Absolute URI identifying a shared interpretation of the method. |
| `authentication` | One [provider authentication method](#provider-authentication) selected for the entire revision. |
| `parameters` | Profile-specific inputs that describe how to integrate. |
| `requires` | Ordered list of all permissions required together for this method. |

A permission identifies a `resource` URI, an `action` and optional `constraints`. The profile defines their meaning, the expected result and how to verify the correspondence between method and permissions. An empty list declares no required permissions. It never implies unrestricted access.

The agent MUST identify the system that actually controls each missing permission. It SHOULD use evidence already available to the actor before requesting investigation rights. To determine missing runtime access it MUST compare requirements only with live, verified rights bound to that subject for the same service, recipient, action and constraints. The actor's technical ability to perform an operation cannot satisfy that requirement. The application goal is rationale. It MUST NOT substitute for an assignable permission. For a provider-managed entitlement, the request MUST identify the actual role, permission set, scope or action, the real resource boundary and any applicable conditions in the provider's vocabulary. A hosting account and a workload running inside it can have separate permission systems. One grant MUST NOT imply access to another system.

An agent deriving a provider integration at runtime SHOULD use the [provisioning plan profile](provider-access.md). The agent supplies the native steps to review, apply, verify and revoke the specified rights. An inspection also specifies the precise metadata operation. The host MUST communicate approval and provisioning modes separately in the planning context, along with the language for the instructions. The agent MUST supply human-readable instructions for each step in every provisioning plan, including when both roles are delegated. Native parameters supplement these instructions wherever needed. These steps are untrusted data and confer no right to execute code, send credentials or contact an endpoint.

The agent SHOULD choose the least access that achieves the goal. It MUST keep alternatives separate. A recipient unable to interpret or enforce a required profile, parameter or constraint MUST withhold access.

### Provider authentication

Every provider method in a service advertisement or request MUST carry exactly one `authentication` object alongside `profile`, `parameters` and `requires`. This applies to native and inferred methods, both phases, and manual and delegated paths. The catalog is closed for draft-01. The following table lists every permitted shape. Field names and values are case-sensitive on the wire.

| `method` | Additional required fields | Meaning |
| --- | --- | --- |
| `http.api_key` | `header` equal to `X-API-Key`, `X-Auth-Token` or `Api-Key` | Present a dedicated key in that HTTPS header. |
| `http.bearer` | None | Present a Bearer token in the HTTPS Authorization header. |
| `http.basic` | None | Present HTTP Basic credentials over HTTPS. |
| `ssh.public_key` | None | Use SSH public-key authentication with an independently verified server host key. |
| `tls.client_certificate` | None | Use a client certificate in a mutually authenticated TLS session. |

A sender MUST NOT include credentials, key file locations, alternate schemes or other members in this object. `authentication` is reserved at method level. It MUST NOT occur at any depth inside `parameters`, including in provisioning steps. A receiver MUST reject missing, null, combined, conflicting or unknown declarations before approval or action. A profile, extension, operator instruction, provider parameter or command MUST NOT introduce or override a mechanism. A provider with alternatives MAY advertise separate complete methods. A host MAY support a subset and MUST refuse any method it cannot enforce. There is no implicit default or fallback.

The host MUST bind the exact method, including the header where present, to the approved revision, provider, account, recipient, phase, authorized operation and independently trusted destination. It MUST verify the actual credential's mapping to the approved identity and mechanism and check that binding again at use. Keep the credential under trusted custody outside messages and agent context. Never forward it to a new destination on a redirect. A change to the binding requires fresh review and verification. A failure MUST stop use. Authentication establishes an identity. It grants no permissions and cannot replace independent verification of effective rights.

These rules govern the integration's provider authentication. Authentication of protocol participants and the operator's separate administrative session remain deployment responsibilities. An installer MUST NOT lend its credentials to the integration.

**Operations without provider credentials.** Three reserved host-local profiles cannot select another authentication mechanism. `urn:oasi:example:local-scalar:v1` and `urn:oasi:trial:recurring:v1` MUST omit `authentication` and `parameters.auth`. For `urn:oasi:trial:once:v1` an absent or `public` value of `parameters.auth` requires omission of `authentication`. A `token` value requires an explicit `http.bearer` or `http.api_key` declaration. All other values MUST be rejected. Hosts MUST restrict these profiles to their fixed local operations or the documented public or token read. They MUST NOT accept a local profile as a substitute for provider authentication. No omission is permitted for a provisioning plan or an unknown profile.

## 4. Propose an integration

A `request` carries a nonblank `goal`, a `service`, a `phase` and one `integration`. The top-level `subject` identifies the integration by absolute URI. Provisioning plans MUST include it. Other profiles MAY omit it when the host binds a subject out of band. The host MUST authenticate and bind the subject independently and reject any conflicting value. The same subject can have several dedicated provider identities. A provider account, native principal or request ID does not replace the subject.

The agent can request access during discovery.

- `build` covers work needed to prepare the named integration, such as reading a private API description. The host MUST restrict this grant to its discovery channel for the actor. Neither the grant nor its inspection results enter the subject's runtime automatically.
- `use` covers the named subject's authorized runtime operation. The host MUST restrict resolution to that subject. A build grant MUST NOT authorize use, or vice versa.

When more evidence is needed, the agent MAY repeat a discovery cycle. Each cycle MUST identify the specific gap, request the minimum temporary `build` rights for that inspection and wait for a verified grant. The host MUST enforce a bounded lifetime and retire temporary access after inspection. Only evidence actually obtained under the grant can support a subsequent proposal. The agent MUST derive any further rights from the resulting evidence and submit a fresh request. The Authority MUST NOT be required to discover the architecture or complete a partial proposal.

The integration identifies a `capability`, one `method`, its `source`, at least one `evidence` reference and a list of `files`. The source determines how to evaluate the proposal.

- For `native`, the host MUST match the service, capability ID and entire method against the accepted service advertisement.
- For `inferred`, the agent derives a method from permitted evidence such as existing API documentation. The host MUST verify the proposal independently. The target service need not implement OASI.

The agent MAY organize files freely inside the host's workspace. The message carries references only. The `files` array MAY be empty. Each listed path MUST use slash-separated relative segments made of ASCII letters, digits, dot, underscore or hyphen. Empty segments, `.` and `..` are forbidden. The host MUST confine file access to the workspace even when resolving links. A file cannot appoint a trusted party or prove consent.

The host MUST bind the request's `id` and positive integer `revision` to an immutable request, authenticated actor, represented subject, evidence and artifact snapshot. This binding MUST survive delays and retries. Changed proposals require a higher revision or a fresh ID. A change of actor or subject requires a fresh ID. Reusing an identifier and revision for different content MUST fail. A new revision supersedes all earlier revisions of that ID. It starts a fresh decision sequence without inheriting approvals or access.

## 5. Establish trust and delegate

### Discovery and admission

The Authority MUST control which actors may present which Subjects for review. Before disclosing a full proposal to a candidate, the host MUST authenticate the parties and establish that the Authority accepts this presentation. An independent policy can handle admission, including when both approval and provisioning are delegated. Creating an integration, knowing an Authority URI or belonging to a namespace alone MUST NOT establish admission. A refused presentation stops before any decision. Admission alone conveys no grant.

The [trust records profile](trust.md) defines portable discovery metadata, owner mandates and Subject admissions. Deployments MAY establish equivalent bindings outside that profile. These are preflight records. They do not add a request field, a decision status or a polling step.

### Mandates

The host MUST select and authenticate the Authority and Provisioner independently of message claims. Their identifiers MAY be equal. The host MUST verify each party's right to act for the bound subject, service, phase and scope. If several parties must agree, the Authority returning the decision MUST account for every required approval.

The host MUST consider the combined effect of access to several services. When an operation discloses information to a destination, every required owner must authorize the same flow, audience and scope. See [more than one owner](trust.md#more-than-one-owner). A host MUST NOT route around a refusal by switching to another decision maker.

A person, policy, service or delegated agent MAY decide a request. The host MUST check the origin, limits and continued validity of any delegation before relying on it. Delegating a decision conveys no service credentials. The Provisioner needs a separate basis for acting at the service.

A service may be encountered for the first time in a proposal. Before approval the host MUST check the target account, recipient, actual permission semantics, scope, decision mandate and ability to install, verify and revoke the proposed rights. A trusted operator may perform these checks in an independently authenticated provider session. A deployment can register a provider identity for the Authority itself or bind it to a separately authorized Provisioner. The account owner installs the first such identity by hand, from a plan that the agent prepares like any other. See [the first installer](provider-access.md#the-first-installer). The host MAY reuse an Authority enrolled for that service and account after verifying that its current mandate covers the request. Enrollment gives the subject no access. A registration name or an agent's assertion alone cannot establish delegation.

The host MUST return incomplete proposals, including missing required operator guidance, to the agent for correction before review. An operator MAY also return unclear instructions for correction before the first decision. If the necessary mandate is missing, the host identifies the registration or delegation needed from the provider owner. In each case it MUST withhold access and MUST NOT start a decision sequence. A routing or validation error is outside the decision protocol. The sender can retry after the prerequisite is satisfied. Each deployment defines its enrollment mechanism.

### Approval and provisioning modes

The host assigns each responsibility independently. All four combinations are possible.

| Responsibility | `manual` | `delegated` |
| --- | --- | --- |
| Approval | An authorized operator reviews and decides this request directly. | A designated Authority decides under a verified mandate. |
| Provisioning | An authorized operator applies the approved plan in the provider's tools. | A designated Provisioner applies the approved plan under a verified mandate. |

Delegation describes who is entrusted with a responsibility. A delegate can involve a person, a policy, a service or an agent, as appropriate to the role. The mode alone conveys no mandate, supplies no implementation and makes no promise about timing or human interaction. A host MUST identify an actual delegate for each delegated role and verify its mandate for the requested scope before approval. A missing delegate or insufficient mandate is a prerequisite failure under this section. The requesting agent MUST NOT choose its own decision maker or installer.

The host MUST bind the chosen parties and the exact installation plan to the approved revision. If an established delegation lapses before approval, the host MUST suspend review until it is revalidated or close the exchange without access. A different party requires a new binding and a fresh decision sequence. A privileged Provisioner MUST validate the plan against that revision and apply only the approved changes. No step proposed by an agent may appoint a trusted party or establish its own verification result. The Provisioner MUST NOT run agent-supplied code with its administrative credentials. If access already exists, provisioning MAY consist of binding that access to the request.

## 6. Observe the decision sequence

Each `decision` MUST echo the request's `subject` exactly when present and MUST omit it when absent. It MUST echo the request's `id`, `revision` and `service`, identify the `authority` by absolute URI and include a `status`. The host MUST authenticate the response and correlate it with the current bound request. The following table lists all allowed transitions. Each exchange starts at the first row.

| Current state | Allowed next decision |
| --- | --- |
| New request or `pending` | `pending`, `offered`, `denied`, `approved` |
| `approved` | `provisioning`, `failed` |
| `provisioning` | `verified`, `failed` |
| `verified` | `granted`, `failed` |
| `offered`, `denied`, `failed`, `granted` | Terminal for this revision |

Clients MUST observe every transition in order, even when one participant handles all roles. An exact repeat of the current nonterminal decision is idempotent. A repeated `pending` MAY update only its `reason`. Retries MUST NOT repeat installation effects or extend access. A server MAY return a cached terminal decision on retry. A closed exchange MUST NOT reopen. Skipped, stale, conflicting or mismatched decisions MUST be rejected.

- `pending` awaits a decision. `denied` refuses access.
- A decision MUST carry `offer` if and only if its status is `offered`. An Authority proposing different permissions MUST use this status. The agent can submit a revised method for a fresh decision.
- `approved` records consent. `provisioning` means the Provisioner has begun applying the approved plan. The decision MUST include an absolute `provisioner` URI from `approved` onward, including `failed`. Earlier decisions MUST omit it. The Authority and Provisioner MUST stay fixed for the revision.
- `verified` requires the host to have checked effective access for the bound subject against the selected method. The host MUST obtain trusted evidence of the resulting permissions, including inherited rights and enforceable constraints. A submitted policy or a successful installation response alone is insufficient. Effective access through the integration MUST match `requires` exactly. A profile MAY define what stands in for this evidence at a service that offers none. The approved request MUST then declare it, and the host MUST NOT describe the result as observed effective access. The provisioning plan profile does so for [guarantees the service cannot enforce](provider-access.md#guarantees-the-service-cannot-enforce).
- `failed` ends an approved request when installation, verification or grant issuance fails. Missing, excessive or unverifiable access MUST fail verification. A nonblank `reason` is required on failure and optional elsewhere. The host MUST withhold access, isolate partial changes and arrange cleanup of any resources or privileges created by the failed attempt. These safeguards also apply to interrupted or superseded attempts.

### Grant and use

The host MUST recheck the admission, mandate, identity, release and required approvals before provisioning, at release and at use. Withdrawal or expiry of a required relationship invalidates dependent access. Block use immediately and arrange removal of any native privileges. Replacing a participant requires a fresh decision sequence. See [withdrawal and recovery](trust.md#withdraw-replace-and-recover).

A decision MUST carry `grant` if and only if its status is `granted`. All other statuses convey no usable access. Grant `permissions` MUST equal the selected method's `requires` in order, including all constraints. Until the full sequence and binding have been validated, the host MUST keep access unavailable to the agent.

The grant's opaque `handle` identifies access through a trusted resolver. Possession alone MUST NOT confer access. The host MUST verify the live binding, scope and validity before releasing access and at every use. The grant expires at `expires_at`, expressed in integer seconds since the Unix epoch. At or after that instant, or upon revocation, the host MUST refuse use. The host MUST ensure that any provider privileges created for the grant cannot be exercised through the integration after expiry or revocation, including if the host stops. A grant provides no evidence of execution.

## 7. Transport and recovery

Messages MAY travel offline in order. For discovery over HTTPS, a client MAY retrieve a `service` message by GET at a configured metadata URL. If present, `access_endpoint` MUST be an absolute HTTPS URL without user information or fragment. The client POSTs a `request` to an independently trusted endpoint and receives one `decision`. After each nonterminal response the client MAY POST the identical request to receive the current or next decision. Polling MUST NOT itself authorize a transition. Successful exchanges use HTTP 200 and `application/json` bodies, including decisions that deny access. Plain HTTP is reserved for isolated loopback fixtures.

The host MUST validate destinations before sending data, including after any redirect. Messages and workspace files MUST exclude raw credentials. The host SHOULD minimize disclosure of goals, evidence and filenames.

A deployment MUST provide authentication, replay protection, grant resolution and a way to retain or recover the ordered sequence. For example, after a lost response the host can restore the bound exchange from an authenticated decision log. If it cannot recover the complete sequence, it MUST keep access blocked and start a fresh revision or request before proceeding.

## 8. Illustrative availability profile

For service `https://calendar.example` and capability `calendar.availability`, the following method describes the complete read.

```json
{
  "profile": "https://example.org/profiles/availability/v1",
  "authentication": { "method": "http.bearer" },
  "parameters": { "path": "/availability", "field": "available" },
  "requires": [
    { "resource": "https://calendar.example/availability", "action": "read" }
  ]
}
```

This profile permits only a GET to the named resource. A successful response contains a boolean `available` field. A missing or malformed response leaves availability unknown. Reading event details or creating a booking requires a separate proposal. See the [complete exchange and failure examples](../conformance/README.md).

## 9. Agent-designed provisioning plans

The [provisioning plan profile](provider-access.md) defines the procedure and permissions for a service encountered at runtime. It includes a separate inspection step for temporary discovery grants. Provider-specific identifiers retain their original meaning.

## 10. Optional preparation

A host can discover which activity a participant supports and resolve a missing choice before there is an access request. Preparation is optional. A host that already has the facts can start with ordinary service discovery or an access request.

Suppose two workspaces are eligible and a participant preparing an Authority needs to know which one the owner means. No Subject or proposed rights exist yet. A `pending` decision would require a proposal. An `offered` decision would close its revision with alternative rights. Neither identifies a question and the allowed answers before review. The [example exchange](../conformance/preparation/README.md) asks for one workspace. After the answer, the host can save an inactive draft. No permission has changed.

Preparation frames are closed objects. They MUST omit `extensions` and `critical`. Reject any version other than `draft-01`. A timeout, error or unsupported feature MUST NOT trigger automatic fallback.

* Use one UTF-8 JSON object per message. Reject duplicate members at any depth, undeclared fields and lossy number conversions. Compare identifiers and strings exactly, objects by members and arrays in order. Preparation integers MUST be integer tokens in 1 through 9007199254740991. Text MUST contain a character other than Unicode whitespace or U+001C through U+001F. URI identifiers MUST be absolute ASCII URIs. For HTTP, HTTPS, WS, WSS and FTP identifiers require an authority with a host and reject ports above 65535. Treat identifiers as data. They give no permission to fetch anything.

### Participation and capabilities

A **participant** is the authenticated counterparty for one preparation activity. It may be a local component. A role can use a human, deterministic software, a model or a combination. The host enforces trust, identity, disclosure and effect boundaries independently of any instructions supplied to a model.

| Activity | What may be prepared | Boundary |
| --- | --- | --- |
| `authority-setup` | Owner, target, limits, decision route, installer and missing prerequisites | Future beneficiaries and request lifetimes can remain unknown. Reuse an eligible installer. A human deciding requests needs no installer credential. |
| `designer` | Evidence, target, proposed method, exact permissions and dependencies | A plausible method or suggested account name proves no live deployment or binding. |
| `authority` | Requirements for admission and review | Only the mandated Authority can decide a formal request after admission. |
| `provisioner` | Feasibility of application, removal and recovery | Actual changes require an approved revision and separate native power. |
| `verifier` | Independent sources and expected observations | An actor's assertion or installation receipt cannot establish effective access. |
| `subject` | Required runtime inputs, isolation and use constraints | Preparation cannot give the Subject the actor's files, credentials or grants. |

A `participant` message describes one activity and one supported profile. Send separate advertisements for separate combinations. The participant URI MUST match the independently authenticated peer. The profile URI identifies the contract for which work can be prepared. It cannot replace service discovery, method selection, evidence or a trusted implementation of that profile.

`features` is a required list of distinct absolute URIs. It may be empty. This draft defines one selectable feature, `urn:oasi:input:v1`, for the question and response in the [preparation exchange](#preparation-exchange). The host MAY ignore unfamiliar advertisements and MUST select only features offered and supported by both sides. Every selected feature is required for that preparation. Reject the entire selection if any feature is unavailable. Neither side may add features mid-exchange.

The following optional feature identifiers are **advertisement hints only**. They let a host filter candidates before sharing private context. Do not select these hints in `prepare`. Omission leaves support unknown. A hint is never evidence of authority, actual provider capability or successful execution.

| Advertised URI | Claim for this activity and profile |
| --- | --- |
| `urn:oasi:approval:manual:v1` or `urn:oasi:approval:delegated:v1` | Can support the corresponding approval mode in draft-01 §5 |
| `urn:oasi:provisioning:manual:v1` or `urn:oasi:provisioning:delegated:v1` | Can support the corresponding installation mode independently of approval |
| `urn:oasi:verification:effective:v1` | Can check the effective native assignment |
| `urn:oasi:revocation:early:v1` | Can remove access before its deadline |
| `urn:oasi:expiry:native:v1` | Can arrange expiry at the native enforcement point |

These three hints name the guarantees that a [provisioning plan](provider-access.md#guarantees-the-service-cannot-enforce) can leave to the host when the service lacks them. A hint describes a participant. The plan's `enforcement` describes the service and is decided with the request.

For example, delegated approval can still require a human decision for each revision. A click alone does not identify the mandated party. An owner mandate defines who may decide and the ceiling. The Provisioner needs its own authority to make the change. The Subject receives only the verified runtime rights. If automation is unavailable, an authorized manual path may suffice. If required removal or verification cannot be established, leave the setup inactive. Expiry alone cannot demonstrate early revocation.

### Preparation exchange

The host and participant use an authenticated, ordered channel chosen by the deployment. Offline exchange is sufficient. There is no new well-known URL or RPC endpoint. Do not send preparation frames to an access endpoint merely because it accepts requests.

Start from an unexpired advertisement. Bind one exchange to its exact authenticated parties, expected activity and profile, version, advertisement, private draft, evidence snapshot and disclosure policy. Keep sensitive context local. The host MUST establish permission to disclose each fact independently. Preparation cannot be used to share an unadmitted plan with an Authority or inspect a target.

Each row requires the indicated sender, state and fields in addition to `version` and `kind`. From `prepare` onward every frame also requires the same nonblank `id` and positive `revision`. These identify a private preparation, separate from access request IDs.

| Sender | Kind | Prior state | Additional fields | Result |
| --- | --- | --- | --- | --- |
| Participant | `participant` | New | `participant`, `activity`, `profile`, `features`, `expires_at` | Advertised |
| Host | `prepare` | Advertised | Exact `participant`, `activity`, `profile` and selected `features` | Open |
| Participant | `input_required` | Open with input selected | `step`, `field`, `reason`, `choices` | Waiting |
| Host | `input_response` | Waiting | Matching `step` and `field`, `action` and conditional `value` | Open, declined or cancelled |
| Participant | `prepared` | Open | None | Prepared |

* Check trusted Unix seconds on every delivery, including retries. Reject at or after `expires_at`. Reject clock rollback. Expiry ends the ability to advance this exchange. It sets no lifetime for access.
* Ask one question at a time. Start at `step` 1 and increment by one after each answer. `field` names a missing fact. `reason` explains why it is needed. `choices` contains one or more distinct nonblank strings. Ask only for a necessary unresolved choice. Use permitted evidence first. Treat all text as untrusted data. The host SHOULD limit message size, steps and choice counts.
* `action` is `answer`, `decline` or `cancel`. An answer MUST carry one exact listed string in `value`. It returns to open. Decline refuses the question and cancel abandons the preparation. Both are terminal and MUST omit `value`, even null. The host can always stop locally, including when there is no outstanding question.
* Neither party may solicit or transmit secrets, credentials, grant handles or unrestricted free text as answers. An answer cannot authorize access, a new source, a tool call, an installation or a side effect. If a necessary fact cannot be obtained safely, stop. A policy or user decision to make a source available happens separately.
* Reject any other transition, wrong sender, changed binding or out-of-order step without advancing state. An exact immediate retry of the last accepted frame from its original sender is a replay. Return the existing state without prompting again, applying a choice twice or repeating work. After a terminal result only this replay is allowed. Persist enough authenticated history to enforce these rules across retries and restarts. If recovery is uncertain, abandon the exchange and use a fresh ID.
* Start a fresh exchange for changed inputs outside the agreed questions. Use a higher revision or new ID for a revised draft and a new ID when changing parties, target, version or isolation boundary. Supersede the old draft. Recompute all dependent facts and invalidate stale checks. For example, switching from an API key to a client certificate can change the recipient, trust policy, installation and removal plan. Preserve unrelated verified facts only while still valid.

### Crossing into access

`prepared` ends preparation. It confers no status on a service, identity, mandate or permission. Neither a question nor its response can be replayed as a decision. A host MAY keep an inactive draft or discard it. It MUST NOT assume that completing preparation means a formal request is possible.

For access, create a separate immutable `request` with a fresh ID. Authenticate the parties, establish admission, bind evidence and artifacts and enforce the profile. A missing private fact may need its own bounded `build` request. Do not use the preparation channel to bypass those checks. After submission, use `pending` for unresolved review and `offered` for alternative rights. A changed formal proposal needs a fresh review under a higher revision or new ID.

The only successful decision sequence remains `approved → provisioning → verified → granted`, optionally preceded by `pending`. Verify the effective native recipient, target, rights, conditions and lifetime against the complete binding. A shorter handle lifetime cannot repair excessive native access. Keep access blocked when observations are missing or inconsistent and arrange removal of unintended effects. Recheck validity at use.

## 11. Conformance

Declare the version, activities, profiles and optional features supported. A host can implement access alone. A participant implementing preparation MUST enforce §10 for its side, including negative cases. Claims about native effects require independent observations at the enforcement point. Passing message validation alone establishes only the tested syntax and envelope rules.

The [offline suite](../conformance/preparation/README.md) separates schema, preparation, access decisions and observed effects. No particular SDK, transport, model, UI or provider is required.
