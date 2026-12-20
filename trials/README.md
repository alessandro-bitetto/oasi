# Catalogue trials

**Fourteen descriptions passed acceptance tests on local services.** Thirteen read
rights back from the service. One used probes. Eight descriptions needed edits after
the authors delivered them. The [catalogue](../catalogue/) also contains seven hosted
drafts checked only for static validity. These counts describe the catalogue experiment
during development. The table records the versions tested at the time.

The [offline suite](suite/README.md) asked three independent authors to describe each of
333 services. All 999 final pairs passed with synthetic responses. Initial authors used
Claude Sonnet 5.5 for 902 and GPT-6.3 Astra (Codex) for 97. That study reports its own
documentation audit and a separate set of live checks on 16 local services. Its samples,
assignments and pass criteria differ from the catalogue trials.

## The question

Could an agent use the public documentation of an unfamiliar service to write a JSON
description that a generic Authority could run? We looked for three things.

1. Could one format express how different services grant, report and remove access?
2. How much help did authors need beyond the specification and service documentation?
3. Which mistakes could the static checks and live acceptance test detect?

## Four ways to integrate a service

| Approach | How it works | What we tried |
| --- | --- | --- |
| A. Service description | The generic Authority runs a reviewed JSON document with the owner's connection settings. | We tested this approach against the local instances below. |
| B. Code adapter | A program written for each service handles administrative operations. | No comparative trial. The reference Authority can accept a custom handler. |
| C. Agent at each grant | An agent follows instructions each time it grants access. | We set this aside because it would require entrusting the agent with administrative operations on every request. |
| D. Native Authority | The service implements OASI and manages its own access directly. | The [native Notes example](../examples/notes/native.js) demonstrates this with a toy service. |

A client uses the same request and decision messages for A and D. A service can also
publish a description at `/.well-known/oasi` for an owner to review and operate.

## Method

[The local test harness](zoo/zoo.js) started unmodified services in containers. Each
installation had an administrator and two resources of the same kind. The second
resource let the test check the limits of a grant on the first.

One author per service received the description specification, CLI, local connection
details and a request to consult public documentation. Authors had to report
ambiguities and any reliance on prior knowledge. They were instructed to avoid reading
the implementation except to diagnose and report a suspected tool defect. Authors could
test and revise their own work before delivery.

**The briefs differed across rounds.** The three rounds covered two, six and six
services. The first two named a resource such as a repository, bucket or realm. The
first also named read and write permissions. Four briefs gave additional hints about
the format, covering `connection.session` for Keycloak, baseline rights for Grafana,
credential sets for RabbitMQ and expiry without early removal for MinIO. The last
round gave no hints about the format. Three of its six briefs named no resource. See
the [third-round brief and service-specific additions](BRIEF.md).

**The acceptance test used real service calls.** The final runs requested all
applicable ordered permission pairs with `--pairs all` and tested expiry wherever the
description claimed service-enforced expiry. The test exercised individual permissions,
outside resources, two resources together, excess permissions, removal and repeat
removal where supported. The available checks depend on the description's probes,
observation and rules. See the [acceptance criteria](../spec/descriptions.md#10-acceptance-test).

**The tools changed between rounds.** Reports informed revisions to the format, CLI,
static checker and acceptance test. Earlier descriptions ran again under the final
conditions of the study. The results include corrections for format changes and defects
found by later checks. Each description records relevant edits in `provenance`.

## Results against real instances

| Service | Version | Written by | Checks, tests | Result | Observed by | Edited |
| --- | --- | --- | --- | --- | --- | --- |
| Gitea | 1.26.4 | Claude Fable | unrecorded | pass | service | yes |
| PostgreSQL | 17.12 | Claude Fable | unrecorded | pass | service | no |
| MinIO | 2025-04-08 | Claude Fable | unrecorded | pass | service | yes |
| Vault | 1.19.5 | Claude Sonnet | 2, 2 | pass | service | yes |
| Meilisearch | 1.13 | Claude Sonnet | 2, 3 | pass | service | no |
| Grafana | 11.6.0 | Claude Sonnet | 4, 6 | pass | service | yes |
| RabbitMQ | 4.4.2 | Claude Opus | 7, 3 | pass | service | yes |
| Keycloak | 26.1.5 | Claude Opus | 2, 4 | pass | service | yes |
| InfluxDB | 2.10 | Claude Sonnet | 3, 4 | pass | service | no |
| Consul | 1.22.7 | Claude Sonnet | 2, 4 | pass | service | no |
| Qdrant | 1.20.4 | Claude Opus | 1, 2 | pass | probes | yes |
| ClickHouse | 26.8 | Claude Opus | 1, 3 | pass | service | yes |
| CouchDB | 3.5.4 | Claude Fable | 5, 6 | pass | service | no |
| Kubernetes, the API server alone | 1.37.4 | Claude Fable | 5, 8 | pass | service | no |

“Checks, tests” gives the author's reported counts of static checks and acceptance runs,
including any after the first success. The first three counts were not recorded. “Edited”
records changes after delivery during the study.

Five descriptions changed to track format revisions, including removal of a function,
introduction of credential sets and stricter observation and text body rules. Gitea,
Grafana and Vault needed corrections for defects caught by later checks. Across the
study, two authors using the smallest model relied heavily on prior knowledge. Other
authors reported using it for individual calls. The results therefore give limited
evidence for learning an unfamiliar service from documentation alone.

The final round added checks for two resources and repeated removal. Three previously
passing cases then failed. The engine needed to flatten nested entitlement lists. Two
descriptions needed changes to handle repeated removal or declare a resource limit
as a rule.

**Release check.** The [Gitea recipe below](#run-them) also passed on Gitea 1.26.4
with OASI `0.0.1-draft` and all permission pairs. The other rows describe the
development study. Test your own installation before relying on an entry.

## Written on paper

Two Claude Opus authors drafted descriptions for hosted services from public
documentation. Each brief suggested a mechanism, and the author chose the final
approach. No live provider account was used. The following are the authors' proposals
and assumptions, all subject to verification.

| Service | Proposed mechanism and limits |
| --- | --- |
| Cloudflare | Account-owned tokens limited to one zone, with service expiry, readback and deletion through the API. |
| GitLab | Project access tokens with date-based expiry. The Authority handles the exact deadline. |
| GitHub through an App | One-hour installation tokens. The Authority replaces them during the grant and revokes the last one. |
| Amazon S3 | A role per grant with temporary credentials. Policy updates may take time to propagate. |
| Google Cloud Storage | A service account per grant and a conditional binding on each bucket. Readback assumes uniform bucket access. |
| Slack | A dedicated app per grant, installed by a person. Scopes apply to the workspace and channel membership limits reach. |
| Stripe | The owner creates and expires restricted keys in the dashboard. Probes check selected actions. |

An eighth draft for Kubernetes was set aside. A different author, working against a
local API server without the previous draft or a suggested mechanism, wrote the
entry in the catalogue.

## What the trials changed

These are the general mechanisms added or refined in response to the trials.

| Problem encountered | Change |
| --- | --- |
| Administrator signs in to obtain a short-lived token | `connection.session` runs sign-in steps at the start of an operation. |
| Credential lifetime shorter than the grant | `credential.expires` and `renew` allow replacement and an acceptance check. |
| Access cannot end early | `removal: expiry` tells the owner before approval. |
| A broker has a separate administration API | A credential `set` supports multiple protocols in one grant. |
| A cluster has its own certificate authority | `connection.ca` and the credential's `ca` identify extra trust roots. |
| A service applies changes gradually | `limits.settle` allows repeated checks while still rejecting excess rights. |
| A shared policy changes concurrently | `retry.from` allows a fresh read before another write. |
| Only a person can create and delete keys | `expiry` and `removal` can require the `owner`. Unconfirmed removals can be retried. |
| The service accepts only a calendar date | `guarantees.backstop` describes the latest service-enforced end. |
| Rights appear inside a token | `$jwtClaims` reads claims from the token. |
| Four authors made the same naming mistake | Values are available as variables. The checker warns about ambiguous references. |
| Some invalid descriptions passed | The static check detects more missing values, exposed secrets and unusable probes. |
| Observation repeated the request | The checker looks for service data. Acceptance verifies that observation catches excess rights. |
| A locally signed token has no service readback | Credential checks are reported as `probes`. |
| HTTP requests carry SQL or XML | Text body substitutions specify a filter, including one for XML. |
| Procedures assumed one resource | Tests ask for two resources together and handle nested entitlement lists. |
| A second removal failed | Tests repeat removal where applicable. |
| A trace hid the failing step | `--verbose` identifies procedures and steps. |
| Responses span multiple pages | `pages` bounds the calls and guards against using incomplete results. The study used simulated pagination. |
| Some resources are reserved for the Authority | Rules can refer to non-secret connection inputs. |
| A deleted identity's token still worked for ten seconds | The checker retries through the settling period and accounts for baseline rights. |
| Storage and management use different hosts | The connection must cover the origins of credentials with explicit destinations. |
| Only some permissions have probes | The owner review names the permissions that probes can exercise. |

See the [remaining limits](../spec/descriptions.md#112-what-the-format-does-not-express).

## What went wrong

The trials exposed errors in the descriptions, tools and specification. Some of the
most consequential were false positives.

* **Scope checks.** A description granted a wider right so a probe would work. The
  old test marked scope as checked even when an outside resource was accessible.
  Reports now identify missing probes, and the checker rejects probes the credential
  cannot use.
* **Expiry and removal.** One service returned a different error when removing an
  expired token. The test now runs removal after checking expiry.
* **Evaluating service data.** Two descriptions used a function that evaluated text
  to parse tokens. It was removed. Separate operations now parse JSON and read token
  claims.
* **Bypassed rules.** A single-permission path in the test skipped the description's
  rules. The test now applies them there too.
* **An unfinished run.** An author stopped while waiting for a fifteen-minute expiry
  check. The maintainer finished and ran that description.
* **Key representation.** The Python client trial found that the Authority accepted
  an extra leading zero byte on a key coordinate. The specification now fixes the
  coordinate size and representation.
* **Circular evidence.** One author deliberately made `observe` return the requested
  permissions. It passed and was reported as service evidence. Static checks and the
  excess-permission test now address that case.
* **Quoting values.** One description quoted SQL values manually in an HTTP body.
  A restrictive pattern limited the input, but the static check missed the body
  entirely. Text body filters now cover that case.
* **Short settling window.** One test stopped after 7 of the declared 15 seconds.
  The author added a workaround. The checker now includes a final look at the deadline.
* **Credential destinations.** An unpublished draft exposed a gap between the
  destinations approved for a connection and those in a grant credential. The checker
  and runtime now enforce this rule as the values become available. One catalogue
  entry needed a second destination.
* **Whitespace.** The Python trial found a difference between the implementation
  language's trimming rules and the specified Unicode property. A control character
  alone could pass as a name.

## A second client

A Claude Opus author wrote [a Python client](../clients/python/) from the specification
and vectors without reading the JavaScript implementation. This was a separate
interoperability exercise, using a model from the same family as the specification's
author.

| Measure | First version | After corrections |
| --- | --- | --- |
| Lines of code, excluding blanks and comments | 806 | 1,003 |
| Vector checks | 75 of 75 | 87 of 87 |
| Checks of unexpected Authority responses | 72 of 72 | 183 of 183 |
| Cases against the local reference Authority | 56 of 57 | 73 of 73 |

The first run exposed the key representation issue. An intermediate run passed 69
of 71 cases, with two failures involving whitespace. In the last two passes the author
reported seventeen ambiguities or contradictions. They covered alternate base64url
representations, duplicate JSON members outside the payload, discovery for self-hosted
services and checking every entry in a listing. The final client includes more
validation code.

The [Python test commands](../clients/python/README.md) reproduced the final counts
of 87, 183 and 73 on OASI `0.0.1-draft`. The code size figures describe the original
experiment.

## What has not been tried

* **Hosted accounts.** The seven hosted entries still need live acceptance tests.
* **A controlled model comparison.** Claude models wrote the catalogue entries and
  the Python client. The offline suite includes a second model family on a different
  mix of tasks. Neither experiment supports ranking models.
* **Complete cleanup.** A credential can stop working while references to a deleted
  identity remain elsewhere in the service. Inspect the account after a test.
* **Scale and duration.** The local instances held few objects. Pagination used a
  stand-in service. Grants lasted minutes. Tests simulated longer intervals for
  rechecking grants and retrying removal.
* **Usability and adoption.** The study did not evaluate other owners' experience
  with the console, measure external adoption or compare descriptions with custom
  adapters.

## Run them

Use Node.js 22 or later, pnpm 11 and a local Docker daemon. Run `pnpm install --frozen-lockfile`
in the repository root. Start with one disposable installation. The Gitea example
requires loopback port 47301 and the fixed container name `oasi-zoo-gitea`.

**Use an isolated Docker context.** The harness removes an existing container with
the same name on both `up` and `down`. The example checks the name first. Avoid
concurrent runs. Omitting the service name targets all services. Both `up` and `env`
write administrator secrets to standard output. The example redirects that output
and extracts just the Gitea inputs into a private file.

```sh
(
  set -eu
  umask 077
  existing=$(docker container ls -a --filter 'name=^/oasi-zoo-gitea$' --format '{{.Names}}')
  if [ -n "$existing" ]; then
    echo 'Container oasi-zoo-gitea is already in use.' >&2
    exit 1
  fi
  work=$(mktemp -d)
  export OASI_ZOO_STATE="$work/zoo.json"
  cleanup_oasi_gitea_trial() {
    node trials/zoo/zoo.js down gitea
    rm -f "$work/connection.json" "$work/zoo.json"
    rmdir "$work"
  }
  trap cleanup_oasi_gitea_trial EXIT
  node trials/zoo/zoo.js up gitea >/dev/null
  node --input-type=module -e '
    import { readFileSync } from "node:fs"
    const state = JSON.parse(readFileSync(process.env.OASI_ZOO_STATE, "utf8"))
    const { origin, admin_username, admin_password } = state.gitea
    console.log(JSON.stringify({ origin, admin_username, admin_password }))
  ' > "$work/connection.json"
  node bin/oasi.js description test catalogue/gitea.json \
    --connection "$work/connection.json" \
    --with repository=zoo-admin/alpha --outside repository=zoo-admin/beta --pairs all
)
```

Look for `PASS` with observation by `service`. Read warnings and skipped checks.
This test creates users, permissions and tokens on a disposable installation. The
exit handler removes the Gitea container and temporary files. Docker may keep an
anonymous data volume. On an interrupted run, check for leftover containers, state
files and volumes belonging to your run.

For a new author trial, use the [brief](BRIEF.md) and a separate workspace for each
author. For client tests, use the [local interoperability Authority](interop/authority.js).
