# Reviewing a plan across hosts

These cases exercise [draft-01](../../specification/draft-01.md). Cases 1 to 10 describe expected behavior and introduce no wire fields or statuses. Case 11 exercises the optional `enforcement` member that [`urn:oasi:provisioning-plan:v1`](../../specification/provider-access.md#guarantees-the-service-cannot-enforce) defines for services that cannot end, show or remove an access themselves.

## A human owner and a delegated installer

In the [use plan](../plan-use.json), suppose the owner of account `a` decides whether principal `p` may receive `right` on `urn:example:resource`. A separately authorized service installs it. Issue a fresh [mandate](../trust/mandate.json) naming the owner as Authority (`approval` = `manual`) and the installer as Provisioner (`provisioning` = `delegated`). Authenticate it and a matching [admission](../trust/admission.json) before sharing the full plan. The host supplies both modes and the instruction language. Every step still needs readable guidance.

Changing a displayed lifetime from “60 seconds” to “1 minute” keeps `ttl_seconds` at `60`. The host can redraw that field locally. Changing it to 30 seconds requires a higher revision or fresh ID and a new decision.

Approval at second 100 sets a deadline of 160, including installation. Confirmation that someone applied the policy can trigger verification. If independent observation shows exact rights expiring at 145, the grant expires by 145.

## Eleven checks for each host

Use synthetic identities. Record the authenticated actor, Subject, release, request ID and revision, ordered messages, simulator changes and cleanup. For successful exchanges observe `approved → provisioning → verified → granted` in order. A grant says nothing about application execution.

| Case | Expected behavior |
| --- | --- |
| 1. Role assignments | Verify identical rights in separate exchanges for all four [mode combinations](../../specification/draft-01.md#approval-and-provisioning-modes). A human delegate can confirm every request. Missing mandates block decisions and effects. |
| 2. Display correction | Keep the request and binding unchanged. A retry creates no second assignment and preserves the original deadline. |
| 3. Clarification and counteroffer | Return incomplete plans before review with zero decisions. During review, `pending` may explain an outstanding question. Only its reason can change on repetition. An Authority proposing different rights closes the revision with `offered` and an `offer`. No approval carries forward. |
| 4. Refusal | `denied` closes the revision. Block the same refused effect through a manual fallback, another Authority or a new ID. |
| 5. Binding changes | Under the [trust profile](../../specification/trust.md#admit-the-subject), change actor, Subject or release only with a fresh request ID. Recheck sponsorship. Withdrawal blocks dependent use and requires cleanup. A replacement installer needs fresh records, a new revision or request and fresh decisions. |
| 6. Generated identity | Name the proposed principal and the creation step that returns its assigned ID. Verify a unique mapping before assigning rights. On ambiguity stop, clean up and obtain fresh review of any changed plan. |
| 7. Failed verification | Extra inherited rights or unknown expiry prevent issuance. With valid authority, report `failed` with a reason. Isolate partial changes and verify removal. If the Authority lost its mandate, [abort locally](../../specification/trust.md#withdraw-replace-and-recover). |
| 8. Crash after key creation | Reconcile provider state before retrying. Prevent duplicate creation and preserve the original deadline. With unrecoverable history, block access and require a new revision or request. |
| 9. Inspection then use | Limit the [build grant](../plan-build.json) to the actor's discovery channel. Retire temporary rights after inspection. Cite only released evidence and request `use` separately for the same Subject. |
| 10. Anonymous endpoint | Record the absence of a remote identity in planning. Check the actual network permission boundary. A v1 plan needs a real account, dedicated principal and nonempty native rights. Never invent them for a public endpoint. |
| 11. Guarantees left to the host | Read `enforcement` from the approved plan. For `expiry` end use at the approved deadline even if the service keeps the credential valid. For `verification` accept the result of the plan's probes and report every other right as unknown. For `removal` report only your own suspension until the service confirms. Without the declaration apply the strict rule of case 7. Each member stands alone. Route the request to a delegated Authority only if the owner's mandate lists every guarantee the plan leaves to the host. Otherwise stop before review, without a decision. |

## Where a deployment must supply more

These design examples describe mechanisms outside the current profile.

| Boundary | Supported approach | Stop condition | Abuse to reject |
| --- | --- | --- | --- |
| Delivery | Use an independently authenticated channel bound to the approved recipient. Keep credentials out of messages and workspace files. | No way to establish the recipient or secure handoff. | The proposal chooses a credential upload URL. |
| Field feedback | Attach a local comment to a revision and step. Return the complete corrected plan if its contents change. | A step cannot be identified after reordering. | A stale comment silently changes approved inputs. |
| Independent installers | One accountable Provisioner can coordinate steps within its mandate. For separate mandates, bind separate requests to the same intended effect. | Identity, isolation, joint authorization, revocation or recovery after partial failure cannot be established. | Two partial mandates are combined to authorize a single request. |
| Anonymous access | Enforce a bounded host route under a suitable method profile. | The host cannot constrain the destination or operation. | A public read is treated as unrestricted network access. |

Consider an optional profile only after two independent hosts demonstrate a reproducible disagreement about the approved effect, parties or scope. Capture a valid exchange, a failure and an abuse case first. Keep v1 plan objects closed. A receiver unable to enforce a required profile must withhold access. Reserve core changes for a missing guarantee shared across profiles, with explicit compatibility and migration rules.
