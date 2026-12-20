# OASI service descriptions

Protocol version `0.0.1-draft`

A service description defines the permissions clients can request, their parameters and
the limits the service can enforce. A service that implements [OASI](oasi.md) can publish
this vocabulary and name its Authority. For other services a description also supplies
procedures a generic Authority can run through the service's existing interfaces.

Treat those procedures as untrusted administrative instructions. Inspect the destinations,
requested privileges and cleanup path before supplying a connection. A description can
create identities, change permissions and delete resources. Anyone can write one.

| Stage | What it checks | What it needs |
| --- | --- | --- |
| Static validation | Structure, references and the safety rules a checker can establish from the document | A description |
| [Rehearsal](#101-rehearsal) | Whether the procedures and credential behave as expected against supplied responses | A description and a rehearsal file with invented inputs |
| [Acceptance](#10-acceptance-test) | Behaviour of the tested grants, checks and removals at one installation | A reviewed description, a real connection and disposable test resources |

The key words MUST, MUST NOT, SHOULD and MAY have the meanings defined in RFC 2119.

## 1. The document

The following outline shows where each part goes. The empty collections and objects
are placeholders. Use [notes.json](../examples/notes/notes.json) for a runnable example.
Later examples also show individual members in isolation.

```json
{
  "oasi": "0.0.1-draft",
  "type": "service",
  "service": "{connection.origin}",
  "name": "Notes",
  "summary": "Notebooks, notes and scoped API keys.",
  "documentation": "https://notes.example/docs/api",
  "permissions": [],
  "rules": [],
  "baseline": [],
  "limits": { "max_ttl": 86400 },
  "guarantees": { "expiry": "service", "observation": "service" },
  "caveats": [],
  "credential": {},
  "connection": {},
  "procedures": { "grant": [], "observe": [], "revoke": [] },
  "expressions": {},
  "provenance": {}
}
```

| Member | Required | Meaning |
| --- | --- | --- |
| `oasi` | yes | The text `0.0.1-draft`. |
| `type` | yes | The text `service`. |
| `service` | yes | The URI that names the service. For a product that many owners run at their own address, a template over the connection, such as `{connection.origin}`. |
| `name` | no | Name shown to people. |
| `summary` | no | One sentence about the service. |
| `documentation` | no | Where the service's own API documentation is. |
| `authority` | no | URL of an Authority that answers for this service. A service that speaks OASI itself names its own. |
| `permissions` | yes | What can be asked. Section 2. |
| `rules` | no | Combinations of permissions the service cannot grant. Section 2.2. |
| `baseline` | no | Access every identity at the service has anyway. Section 7. |
| `limits` | no | `min_ttl` and `max_ttl` bound the duration in positive whole seconds. `settle` gives the propagation interval in seconds (section 7.4). |
| `guarantees` | no | What the description promises. Section 8. |
| `caveats` | no | List of limitations the owner should understand before relying on the service's access controls. |
| `credential` | with procedures | What a granted request receives. Section 4. |
| `connection` | with procedures | How the Authority reaches the service on the owner's behalf. Section 3. |
| `procedures` | no | How access is given, read back and removed. Section 5. |
| `expressions` | no | Named expressions shared by the whole description. Section 6.3. |
| `provenance` | no | Free-form object recording authorship, documentation sources and test versions. |

A description supplies `authority`, `procedures` or both. A service with only `authority`
implements OASI itself. Clients contact that Authority and sections 3 through 8 do not
apply to the service's internal implementation.

Reject unknown members in structured objects so that spelling errors surface before
execution. Free-form data belongs in `provenance` and a permission's `native` object.

**Duration.** Requests outside the configured bounds are refused. The owner may impose
tighter limits. Allow time for setup when choosing `min_ttl`. For example, a service that
requires at least 60 seconds remaining at the issuing call might need a minimum request
of 120 seconds if setup can take a minute. Set `settle` to the longest propagation delay
among the components involved.

**Public and operational fields.** The Authority publishes identifying information, permission
IDs, descriptions and parameter schemas, rule messages, limits, guarantees and caveats.
For credentials it publishes the type, known origins and summary, including member details
for a set. See [protocol section 3.4](oasi.md#34-what-a-client-is-told-about-a-service).
An Authority MUST NOT expose the operational part through this endpoint. In particular
it omits `native`, `entitlements`, `probe`, rule expressions, connection settings and
procedures. Owners supply actual connection values separately.

## 2. Permissions

A permission names one operation or capability that the service can enforce.
The owner sees the same ID, description and parameters that the client used.
Keep the translation to native permissions inside the description.

```json
{
  "id": "notes.read",
  "description": "Read every note of one notebook.",
  "parameters": {
    "notebook": { "description": "Notebook id, for example ops", "pattern": "[a-z0-9-]{1,40}" }
  },
  "native": { "scope": "read" },
  "entitlements": ["notes:read:{notebook}"],
  "probe": { "http": { "path": "/notebooks/{notebook}/notes" }, "allowed": [200], "refused": [403] }
}
```

| Member | Required | Meaning |
| --- | --- | --- |
| `id` | yes | Short identifier, unique in the description: a letter or digit, then up to 127 of `A-Z a-z 0-9 . _ : / -`. |
| `description` | yes | What the permission allows, for the person who approves it and the agent that asks. State what it does not allow when that is surprising. |
| `parameters` | no | Named text values that narrow the permission to a resource. See below. A parameter cannot take the name of a value that procedures already have (section 6.4): `connection`, `session`, `grant`, `request`, `permissions`, `permission`, `state`, `secret`, `steps`, `response`, `item`, `index`, `page`, `observed`, `callback`. |
| `native` | no | Free object for the procedures: how the service itself calls this permission. Reached as `permissions[].native`. It is data as written: its texts are not templates. |
| `entitlements` | with observe | What `procedures.observe` reports when exactly this permission is in force. A list of templates, or one expression. The parameters are available by name. Section 7. |
| `probe` | no | One harmless call that works with this permission and is refused without it. Section 7. |

A parameter name starts with a letter or underscore, followed by letters, digits or
underscores. Its declaration uses the following members.

| Member | Meaning |
| --- | --- |
| `description` | Required. What the value is, with an example. |
| `pattern` | A regular expression in the ECMAScript dialect, with Unicode matching. It must match the whole value. |
| `values` | The list of allowed values. |
| `max_length` | Longest value, in Unicode code points. 256 when absent. |
| `optional` | The parameter may be left out. |
| `example` | One value, for documentation. |

Parameter values are text without ASCII control characters (U+0000 through U+001F
and U+007F). Values used in URLs, policies or queries SHOULD have a `pattern` or `values`.

Use the same parameter name and constraints for the same resource across permissions.
For example, two permissions on `repository` must agree on what constitutes a valid
repository. The Authority uses these shared names to test access to other operations
on the same resource (section 7.3).

A request may repeat a permission with different parameters, such as read access on
two repositories. Each instance becomes an entry in `permissions`. If the service can
handle only one resource per grant, use a rule to reject combinations (section 2.2).
With suitable outside values the acceptance test exercises this case.

### 2.1 Rules for good permissions

1. Each permission is the smallest useful unit the service can enforce. Do not offer a permission
   the service cannot enforce separately.
2. A permission never includes another one silently. When the service gives B whenever it gives
   A, say so in the description of A and list B's entitlements under A. The Authority then knows
   that B is part of A (section 7.3).
3. Narrow by resource with parameters whenever the service can (one repository, one bucket, one
   table), and say so when it cannot.
4. Use the vocabulary of someone who uses the service. Explain any administrative terms.

### 2.2 Rules

Use `rules` to reject combinations the service cannot grant before asking the owner.
For example, a token might be limited to a single notebook.

```json
{
  "rules": [
    { "require": "=$count($distinct(permissions.parameters.notebook)) = 1",
      "message": "One request can name one notebook only: ask once for each notebook." }
  ]
}
```

`require` is an expression (section 6.2) over `permissions` (entries with `id`,
`parameters` and `native`) and `request` (`purpose`, `subject` and `ttl`). A false
result returns `invalid_request` with the rule's `message`. Explain how to fix the
request. The public description includes only the messages.

A rule can also read non-secret `connection` inputs. For example,
`"=$not($connection.accounts in permissions.parameters.namespace)"` reserves the
administrative namespace. Reading a secret input is forbidden because the result
of the rule would reveal information about that input.

## 3. Connection

The owner gives the Authority the service addresses and a dedicated account for
managing access. Store those secrets only at the Authority. Review non-secret inputs
carefully, as they may appear in public descriptions or returned credentials.

```json
{
  "inputs": {
    "origin": { "description": "Base URL of the service", "example": "https://notes.example" },
    "admin_token": { "description": "An admin token of the account", "secret": true }
  },
  "origins": ["{connection.origin}"],
  "authentication": { "type": "http", "headers": { "authorization": "Bearer {connection.admin_token}" } },
  "requires": "A token that can create, read and delete API keys. Nothing else is called.",
  "check": [{ "id": "list_keys", "http": { "path": "/admin/keys" } }]
}
```

| Member | Required | Meaning |
| --- | --- | --- |
| `inputs` | no | Values the owner provides. Each has `description`, and MAY have `secret`, `optional`, `default`, `example`. Ask for as little as possible. |
| `origins` | yes | The only places the procedures may call. Section 3.1. |
| `ca` | no | A template or expression supplying PEM trust roots for this service, often `"=connection.ca"`. An absent value uses the default trust store. The Authority scopes additional trust to this description. |
| `authentication` | no | How the Authority authenticates its own calls. Section 3.2. |
| `session` | no | Steps that sign in at the start of every operation, for services where the administrator's secret must first be exchanged for a short lived token. What they `save` and `secret` becomes `{session.*}`, for `authentication` and for every step of the operation. Session steps see only `connection` and what they save themselves, and are sent without authentication unless they name one. Nothing of a session is stored. |
| `session_end` | no | Steps that close what `session` opened, run when the operation ends, whether it succeeded or not. They can use `{session.*}`. Like session steps they are sent without authentication unless they name one. |
| `requires` | yes | In plain words, the rights the connecting account needs, and no more. The owner reads this before connecting. |
| `check` | no | Read-only steps to validate the connection, including authentication (section 5.2). Exercise the reads required by `observe` and `revoke`. For an identity that does not exist yet, distinguish an expected absence from insufficient permission to read. |

### 3.1 Origins

Each `origins` entry supplies scheme, host and port, optionally followed by a base path.
Examples include `https://git.example/forge` and `postgres://db.example:5432`. Ignore
trailing slashes.

* The Authority checks credential destinations against this list (section 9, rule 13).
* HTTP calls, SQL sessions, command sessions and redirect destinations must use a listed
  origin. The origin comparison uses scheme, host and port.
* An HTTP step uses the first entry by default. Its `origin` can select another listed
  entry. Append the step's `path` to the selected base path.
* SQL and command steps connect to their authentication's `url`.

### 3.2 Authentication

`authentication` has a `type` and the members of that type. Values may use `{connection.*}` and
`{session.*}`.

| `type` | Members | Effect on each call |
| --- | --- | --- |
| `http` | `headers`, `query` | The headers and query parameters are added. |
| `basic` | `username`, `password` | An `Authorization: Basic` header of the two, encoded as UTF-8. |
| `sigv4` | `access_key_id`, `secret_access_key`, `session_token` (optional), `region`, `service` | The call is signed with Signature Version 4, in the `Authorization` header, with `x-amz-date` and, when there is a session token, `x-amz-security-token`. For the service name `s3` the hash of the body is also sent as `x-amz-content-sha256` and the path is signed as sent. |
| `url` | `url` | The connection URL for SQL and command steps. |
| `none` | | Nothing is added. The default. |

When a service accepts one of several secrets, declare the inputs `optional` and choose with an
expression, for example a header value of
`"=$exists(connection.token) ? 'Bearer ' & connection.token : 'Basic ' & $base64encode(connection.user & ':' & connection.password)"`,
and add a `check` step with only an `expect` that requires one of them.

When one call must be authenticated differently from the others, that step names its own
authentication (section 5.3).

## 4. Credential

The Authority fills a template for one of the
[credential types](oasi.md#6-credentials) once `grant` has saved the required state.
This example places the generated key in an HTTP header.

```json
{
  "credential": { "type": "http", "origins": ["{connection.origin}"], "headers": { "authorization": "Bearer {secret.key}" } }
}
```

It can use `connection`, `grant`, `request`, `state`, `secret` and `permissions` (section 6.4).
The entries of `origins` are reduced to scheme, host and port. Each of them, and the address
inside a `url` credential, is one of `connection.origins` (section 9, rule 13): where the holder
uses the access at another host than the one the Authority manages it at, such as a storage
endpoint beside a management API or a broker beside its administration API, that host is listed
in `connection.origins` too.

* `summary` says how the credential is used, in a sentence or two. It is required in practice for
  `values`, and useful whenever the header or the URL alone do not tell. Clients read it before
  any grant exists, so it can use `connection` values and nothing else.
* `ca` hands the holder the certificate authority of the service, where it has one of its own:
  `"ca": "=connection.ca"`. Without a value the member is left out.
* `expires`, in seconds since 1970, says that the service makes this credential stop working
  before the grant ends, for example a session token of one hour for an access approved for a
  day. The description then SHOULD have a `renew` procedure. A credential that ends with the
  grant, or some seconds before it to allow for the time the service goes on accepting it
  (section 8), has no `expires` and needs no `renew`: the seconds are said in `caveats`.
  `expires` may be an expression over what `grant` saved, such as `"=state.token_expires"`.

Every member of a credential is a template or an expression. The `values` of a `values`
credential may be one expression that gives the whole object, for a credential whose members
depend on what was granted. A credential that the holder exchanges for short tokens by itself,
such as a client id with its secret or a private key, is of type `values`, and its `summary`
says how. A request signed with a key pair of the storage kind is of type `sigv4`:

```json
{
  "credential": { "type": "sigv4", "origins": ["{connection.storage}"], "access_key_id": "{state.key_id}", "secret_access_key": "{secret.key}", "region": "{connection.region}", "service": "s3" }
}
```

A credential SHOULD be limited to the approved access and SHOULD stop working at
`grant.expires` when the service supports it. With `guarantees.expiry: service`, the
reference Authority rejects a credential that reports an expiry more than 30 seconds
past the grant deadline. This comparison allows for clock differences. The service
remains responsible for ending access at the deadline.

Use a `set` if the same access needs several credentials, such as separate authentication
for an HTTP API and a broker connection.

```json
{
  "credential": {
    "type": "set",
    "summary": "A user of one virtual host: the management API, and the broker itself.",
    "credentials": [
      { "type": "http", "origins": ["{connection.origin}"], "headers": { "authorization": "='Basic ' & $base64encode(grant.name & ':' & secret.password)" } },
      { "type": "url", "url": "=$replace(connection.broker, '://', '://' & grant.name & ':' & $encodeUrlComponent(secret.password) & '@')", "summary": "For a broker client." }
    ]
  }
}
```

A set contains two to eight credentials of other types. `expires` belongs to the whole
set. When a step or probe uses the credential, HTTP selects the `http` or `sigv4` member
matching the target origin. SQL and command steps select the first `url` member. Only
define a probe if the credential has an appropriate member. For a protocol the Authority
cannot use, check access by observation and omit the probe.

## 5. Procedures

A procedure is an ordered list of steps. A description can define four procedures.

| Procedure | Required | What it does |
| --- | --- | --- |
| `grant` | yes | Creates the access at the service and saves what is needed later. |
| `observe` | recommended | Reads back from the service what the identity that `grant` created can really do. |
| `revoke` | yes | Removes everything `grant` created. The one exception is a service that cannot end an access early (section 8). |
| `renew` | no | Replaces a credential that ends before its grant, for the same identity and the same access. Only with `credential.expires`. |

**Execution order.** After approval, `grant` runs once. The Authority constructs the
credential and performs the checks in section 7. If a step or check fails, the Authority
runs `revoke` using whatever state has been saved. A failed cleanup leaves the request
failed and the Authority responsible for retrying with the retained state.

`revoke` also runs on early revocation and at the deadline, even when the service
enforces expiry. Design it for partial installations and repeated attempts. Each step
SHOULD guard the state it needs with `if` and SHOULD accept the service's response for
an object that is already gone.

`observe` follows `grant` and `renew` when defined. The Authority may also use it to
audit an active grant. A check that needs a credential that has since expired waits
for renewal. `renew` starts from saved grant state and updates the secret. The same
checks apply to the renewed credential.

An operation is what the Authority does for one event: a grant with the check that follows it,
a renewal with its check, a removal, a later look at a grant, a check of the connection. Every
operation starts with the connection signed in afresh (`connection.session`), and what a session
holds is gone when the operation ends. Probes that run on their own use the credential alone and
sign nothing in.

A service may end a session before the operation does: when a setting changes, when it restarts,
after some time. When an HTTP call sent with the authentication of the connection is answered
401, and the step does not expect that answer, the Authority runs the steps of
`connection.session` again and sends the call once more, with what the new session holds. It
does so at most three times in one operation. A description does not sign in again by steps of
its own.

A value that `renew` saves under a name that `grant` used replaces it: later operations see the
new one.

### 5.1 State

The Authority stores the state needed for future operations with each request.

* `save` puts values in `state`, `secret` puts values in `secret`. Both are available to every
  later step of `grant` and to `observe`, `revoke` and `renew` of the same grant.
* `secret` values are never shown and never logged. Never put a secret in `save`.
* A step that fails saves nothing. What earlier steps saved stays, and `revoke` sees it.
* `grant.name` identifies the grant within procedures. The reference Authority uses
  `oasi-` followed by the first 12 lowercase hexadecimal digits of SHA-256 over the
  UTF-8 text `oasi grant ` followed by the request ID. This 17-character name is
  stable for the request. Adapt it with an expression if necessary and handle an
  existing name safely before changing or deleting an identity.
* The owner's own secrets are never kept with a grant (section 9, rule 10).

### 5.2 Steps

```json
{
  "id": "create_key",
  "if": "=$count(permissions) > 0",
  "http": { "method": "POST", "path": "/admin/keys", "json": { "name": "{grant.name}" } },
  "expect": [201],
  "message": "The service did not create the key.",
  "retry": { "attempts": 5, "seconds": 2 },
  "save": { "key_id": "=response.body.id" },
  "secret": { "key": "=response.body.secret" }
}
```

A step has an `id`, unique in its procedure, and at most one action. A step with no action calls
nothing. It works on what is already known: it checks with an `expect` expression, and it can
`save`, `secret` and report `entitlements`, for example those read from a token the service
issued.

| Action | Content |
| --- | --- |
| `http` | One HTTP call. Section 5.3. |
| `sql` | SQL statements on one session. Section 5.4. |
| `command` | One command over a protocol the service has of its own. Section 5.5. |
| `generate` | Random secrets and key pairs. Section 5.7. |
| `manual` | Something only the owner can do by hand: `title`, `instructions` (a list of sentences), optional `url` to open, and `inputs` the owner types back, each with `description` and optionally `secret`. `title`, `instructions` and `url` are templates: they name `{grant.name}` and what earlier steps saved, so that the owner creates exactly what the Authority expects. The answers become `state.<name>`, or `secret.<name>` when secret, for the later steps and procedures. Without `inputs` the owner only confirms that the step is done. A manual step has no `response`: check what the owner typed in a following step without action. Use it only when the service has no API for the step, and never in `observe`. In `revoke` it changes what the description may promise (section 8). |
| `redirect` | The owner must agree on a page of the service itself, which then sends the browser back: `url` (on one of `connection.origins`), `title`, optional `instructions`. The URL, a template or an expression, MUST carry `callback.state`, and tells the service to come back to `grant.callback` unless that address is registered at the service already. The parameters the service sends back are in `response.query`. This is how authorization code flows are written. When the owner never comes back, the step fails after the Authority's own time limit, and with it the grant. |
| `wait` | `{ "seconds": n }`, from 0 to 60. For a fixed delay the service asks for. For changes that take a while to be in force, prefer `limits.settle` (section 7.4). |

| Member | Meaning |
| --- | --- |
| `if` | Expression. The step runs only when it is true. A non empty list counts as true, a missing value as false. Evaluated once, before `each`: to leave elements out, filter the list that `each` gives. |
| `each` | Expression giving a list. The step runs once per element, available as `item` and `index`. `expect`, `save`, `secret` and `entitlements` are worked out for each element, with the `response` of that element. An empty list runs the step zero times. `save` and `secret` are written again for each element, so a name holds what the last element gave: to keep one value per element, build the list in a later step without action, from `steps.<id>`. |
| `pages` | For an `http` step whose result comes in pages: `{ "next": expression, "max": n }`. After each answer `next` is worked out. When it gives a value that counts as true, the step is called again, and that value is `page.next` in the new call. Nothing, `false`, an empty text, an empty list and zero all end the step. `page.index` counts the calls from 0. `max` is the most calls the step may make, 10 when absent, at most 100: when `next` still gives a value after that, the step fails, because nothing is read from a result that is cut short. `expect`, `save`, `secret` and `entitlements` are worked out for each page, and `steps.<id>` is the list of the responses, as with `each`. Not together with `each`. For a service that sends back the address of the following page, `address` takes the place of `next`: see below. |
| `expect` | A list of accepted statuses, or an expression over `response`. Default: any 2xx for `http`, `ok` for the others. Anything else fails the procedure. |
| `message` | Template. What to tell the requester when the step fails. It becomes the `reason` of the failed decision, followed by what the service answered. |
| `retry` | `attempts` (at most 20) and `seconds` between them (at most 30), for answers that are not yet the expected one. With `from`, the id of this step or of an earlier one, a failure sends the procedure back to that step: for a change that is read, altered and written back with a version, and that lost the race against another writer. No step the owner performs may lie in between. |
| `save` | Names and values kept in `state`. |
| `secret` | Names and values kept in `secret`. |
| `entitlements` | Only in `observe`: an expression giving the list of entitlements this step found. Each is text. A list inside the list counts as its elements, so the lists of several resources need no flattening. |
| `note` | Free text for the reader. |

A step the owner performs, and the step that checks what they typed:

```json
[
  {
    "id": "create_token",
    "manual": {
      "title": "Create a token for {grant.name}",
      "url": "{connection.origin}/settings/tokens",
      "instructions": ["Create a token named {grant.name}.", "Give it only these scopes: {state.scopes}.", "Let it end on {grant.expires_iso}."],
      "inputs": { "token": { "description": "The token, which the page shows once", "secret": true } }
    }
  },
  { "id": "token_typed", "expect": "=$length(secret.token) >= 20", "message": "That does not look like a token of this service." }
]
```

A procedure stops at its first step that fails. `revoke` is therefore written so that each step
accepts the answer the service gives when its work is already done. In `observe` a failing step
means that the access could not be read, which after a removal is what is expected of the read
of a deleted identity: the steps after it are not run.

`steps.<id>` is the response of an earlier step of the same procedure, and of no other: what a
later procedure needs is saved. It does not exist for a step that was skipped by its `if`: test
it with `$exists(steps.<id>)`. For a step with `each` it is the list of the responses, so inside
`each` the answer for the current element is `steps.<id>[$index]`.

A result in pages is read like this. The first call has no `page.next`, and an expression that
builds the query leaves out a member that has no value:

```json
{
  "id": "list_members",
  "http": { "path": "/teams/{state.team}/members", "query": "={ 'limit': '100', 'cursor': page.next }" },
  "pages": { "next": "=response.body.next_cursor", "max": 20 },
  "entitlements": "=response.body.members.('member:' & name)"
}
```

A service that counts pages gets `"query": "={ 'page': $string(page.index + 1) }"` with a `next`
that is true while a page comes back full. A service that takes the place to go on from in the
body of the call gets it in `json` the same way. A place that comes in a header of the answer is
read there: `"next": "=response.headers.'x-next-cursor'"`. Prefer a call that reads one identity
by its name or id to one that lists everything and searches: it needs no pages.

Some services send back the address of the following page, whole, in a `Link` header or in the
body. `pages` then has `address` in the place of `next`: an expression over `response`, and over
nothing else, that gives that address, or nothing when there is no further page.

```json
{
  "id": "list_members",
  "http": { "path": "/teams/{state.team}/members", "query": { "per_page": "100" } },
  "pages": { "address": "=$link(response.headers.link)", "max": 20 },
  "entitlements": "=response.body.('member:' & name)"
}
```

The first call is the one the step describes. Each following call is a `GET` at the address the
service sent, with the `headers` and the `auth` of the step and without its `path`, `query` and
body: it reads a result, also when the first call was a `POST` that asked for it. An address is
followed only inside the place the step calls, which is one of `connection.origins`: the same
origin, and under the path that entry ends with. A text that starts with `/` is read on that
origin. For any other address the step fails, and nothing is sent there. `page.next` is the
address, `page.index` counts the calls, and `max` holds as above. `$link(header, relation?)`
gives the address a `Link` header names for a relation, `next` when none is named.

### 5.3 HTTP

| Member | Meaning |
| --- | --- |
| `method` | `GET` (default), `POST`, `PUT`, `PATCH`, `DELETE` or `HEAD`. |
| `path` | A template that starts with `/`. Never an expression: every value that enters a path is percent encoded as one segment (section 6.1). For a value that holds several segments, such as `reports/q4`, write `{name\|path}`, which keeps the slashes. |
| `origin` | One of `connection.origins`, when the call does not go to the first: written as that entry is written, placeholders included. |
| `query` | An object. A list value repeats the parameter. An empty text is sent as an empty value. |
| `headers` | An object. `accept: application/json` is sent unless set. |
| `json`, `form`, `multipart`, `body` | At most one: a JSON value, an object sent URL encoded, an object sent as `multipart/form-data` with one part of text per member, or a text. `json` and `form` set `content-type` unless the step sets it, and `multipart` always does. Use `multipart` where the documentation shows a form sent in parts and does not say that the URL encoded one is accepted. `body` is sent as it is, also when it is empty, and its `content-type` is whatever `headers` says. A `body` is text that the service parses: every placeholder in it names its filter, and it is never an expression over what the request asks (see below). |
| | `query`, `headers`, `json`, `form` and `multipart` may each be one expression that gives the whole object, for services that want generated member names. A member of `json` at any depth, also an element of a list, may be an expression of its own: a number it gives is sent as a number. |
| `auth` | `connection` (default), `credential` (the credential of this grant), `none`, or an authentication of its own: an object as in section 3.2, or an expression that gives one. The last form is for a call that the service wants authenticated differently from the others, for example signed for another service name. |
| `timeout` | Seconds, 30 when absent. |

Redirects are never followed: an answer in the 300s is the response.

In `json`, `form`, `query` and `path` a value cannot change the structure around it: the
Authority encodes it. A `body` has no structure the Authority knows. It may carry a language of
the service: a query, a policy document, SQL sent over HTTP, XML. A value written into such a
text can end the place it was meant for and add to the text, so:

* Prefer the service's own way of passing values apart from the text, such as parameters of a
  statement sent in `query`. The value then never becomes part of the text.
* Where a value must be written into the text, every placeholder names the filter that writes it
  safely there: `|json`, `|xml`, `|literal`, `|ident`, `|keyword`, `|url` or `|b64`.
* `|raw` is accepted only for a value that cannot change the meaning of the text: a parameter
  with a `pattern` or `values`, or a value that does not come from the request, such as
  `grant.name` or what an earlier step saved. The free text of a request, `request.purpose` and
  `request.subject`, is never written raw.
* A `body` worked out by an expression may not read the request (`permissions`, `permission`,
  `request`, `item`): an expression says nothing about how a value is written.

In a `body`, the filters `ident` and `literal` write the quotes of the SQL standard. For a
service that quotes names in another way in its own language, restrict the parameter with a
`pattern` that leaves no quote and no backslash, and write that service's quotes around
`{name|raw}`. An `sql` step never needs this (section 5.4).

`response` includes numeric `status`, `headers` with lowercase names, the original
`text` and a `body`. An empty body has no value. JSON and XML bodies are parsed.
Other bodies remain text.

An XML root becomes a member named for the root element. Child elements become members,
repeated children become lists and attributes use `@name`. A text-only element becomes
a string. Text alongside attributes or children uses `#text`. Namespace prefixes are
dropped. For example, `<Result><Key id="1">a</Key></Result>` becomes
`{ "Result": { "Key": { "@id": "1", "#text": "a" } } }`.

A step with `auth: "credential"` can run in `grant` once the values of the credential are saved,
and in `observe`, `renew` and `revoke`, where the credential is built again from what was saved.

### 5.4 SQL

| Member | Meaning |
| --- | --- |
| `statements` | A list of templates, run in order. Never expressions: every placeholder is written `{x\|ident}`, `{x\|literal}`, `{x\|number}` or `{x\|keyword}` (section 6.1). |
| `auth` | `connection` (default), `credential`, or an authentication of its own. The authentication used MUST be of type `url`. |
| `transaction` | `true` runs the statements in one transaction, rolled back when one fails. Otherwise each statement is committed on its own. |

The driver opens one session per step, runs statements in order and closes the
session. The first failure ends the step. The server defines what constitutes one
statement. Administrative listings such as `SHOW GRANTS` return rows like a query.

| Response member | Meaning |
| --- | --- |
| `status` | `ok` or `error`. |
| `rows` | Rows of the last successful statement as objects keyed by column name. An error yields an empty list. Values retain the driver's types. |
| `warnings` | Available server warnings, each with `code` and `message`. |
| `error` | On failure, a `message`, `code` (SQLSTATE where available) and the server's own `number` where supplied. |

A connection failure has the same response shape as a failed statement. Status lists
can match `ok`, `error`, an SQLSTATE such as `42501` or an error number such as `"1142"`.
Use the most specific refusal code the server supplies.

Write identifiers in double quotes and text in single quotes. Double an embedded quote
of the same kind. Backslashes have no special meaning in this syntax. The `ident` and
`literal` filters handle quoting. A driver adapts this syntax to the server when necessary
while preserving the server's output. Parse administrative listings in the form the
service documents.

The URL scheme selects the driver. Section 5.6 gives the supported schemes, URL formats
and error conventions. The Authority refuses connections for missing drivers.

`transaction` can only protect statements for which the server supports transactions.
On servers with implicit commits or no transaction support, `revoke` must undo any
partial changes itself.

### 5.5 Command

A `command` step sends one structured command through a service protocol driver.
Depending on the driver, the command is a list of words or a document.

| Member | Meaning |
| --- | --- |
| `run` | A list of words or a document. Each text value is a template or an expression. A single expression may also produce the entire command, for example when the number of words depends on the request. |
| `target` | Optional template naming the destination within the server, such as a database. |
| `auth` | `connection` (default), `credential`, or an authentication of its own. The authentication used MUST be of type `url`. |

```json
{ "id": "create",
  "command": { "run": ["ACCOUNT", "CREATE", "{grant.name}", "password", "{secret.password}", "role", "reader"] },
  "expect": ["ok"] }
```

In this illustrative command a previous step generated `secret.password`. The driver
passes each list item or document member as a distinct value without command-line
parsing. Lists accept only text and numbers. To vary their length, use one expression
for the whole `run` value. Each step opens a session, sends a command and closes
the session.

`response.status` is `ok` or `error`. A successful response includes `result` as
a JSON value. A failure includes `error.message`, a protocol `code` where available
and an error `number` where supplied. A failure opening the session follows the
same convention. Status lists may match `ok`, `error`, an error code or an error
number written as text.

Section 5.6 lists the schemes, expected command shapes, URL forms and error codes.
Where no driver is available, consider manual procedures (section 8).

### 5.6 Drivers

The authentication URL scheme selects the driver for `sql` or `command`.
An Authority MUST apply the following conventions and MUST reject schemes for which
it has no driver. Install the matching optional driver packages before connecting.

| Scheme | For | URL | `error.code` | `error.number` |
| --- | --- | --- | --- | --- |
| `postgres://` | `sql` | `postgres://user:password@host:port/database` | The SQLSTATE code. | None. |
| `mysql://` | `sql` | `mysql://user:password@host:port/database`, the database being optional. | The SQLSTATE code. | The server's error number. |
| `sqlserver://` | `sql` | `sqlserver://user:password@host:port?database=name`. The database may also be the path. | `28000` when the login is refused, otherwise none. | The server's error number. |
| `cassandra://` | `sql` | `cassandra://user:password@host:port/keyspace`, the keyspace being optional. `?dc=name` names a data centre where the cluster asks for one. | The protocol's name of the error, in capitals: `UNAUTHORIZED`, `BAD_CREDENTIALS`, `INVALID`, `SYNTAX_ERROR`, `ALREADY_EXISTS`, `CONFIG_ERROR`. | The protocol's number of the error, in decimal. |
| `redis://` | `command`, a list of words | `redis://user:password@host:port/number`, the user and the number being optional. | The first word of the error, in capitals, such as `NOPERM`, `WRONGPASS`, `NOAUTH`, `ERR`. | None. |
| `mongodb://` | `command`, a document | The connection string of the protocol: `mongodb://user:password@host:port/database?authSource=name`. `target` names the database a command runs in: without it, the database of the URL, and without that, `admin`. | The name of the error, such as `Unauthorized` or `AuthenticationFailed`. | The number of the error. |

Percent-encode the username and password. Aliases include `postgresql://`, `mariadb://`,
`mssql://` and `cql://`. Command drivers have separate transport rules. Use `rediss://`
for TLS. The `redis://` scheme uses a plain connection even when `ca` is present.
A `mongodb+srv://` URL enables service discovery and TLS by default. For `mongodb://`,
request TLS in the URL or supply a CA to the driver.

The reference SQL drivers use verified TLS by default for remote hosts. They never retry a
failed TLS handshake in clear. On loopback (`localhost`, `127.0.0.0/8` or `[::1]`) they permit
a local connection without TLS. The `sqlserver://` driver keeps encryption on even in that
case, accepting the local server's certificate. Set `sslmode=verify-full` on an SQL URL to
require verification on loopback too. An authentication with `ca` always requires verification
against that authority, regardless of the URL. On a network the owner trusts, and only without
a `ca`, `sslmode=disable` explicitly requests the same behaviour as on loopback. Apply the same
choice to the administrative URL and to the URL given to the holder.

The code of an error is compared with a list of statuses without regard to capitals. A number is
compared as text.

Every driver follows these conventions.

* Preserve the server's printed output (section 5.4).
* Report connection failures in the same form as failed statements or commands. Close
  opened sessions at the end of each step.
* Surface stale access after removal. Describe the propagation delay in `limits.settle`
  (section 7.4).

A protocol that is not in the table needs a driver before a description can use it, and a
registered scheme before two Authorities can agree on it: until then the service is described by
hand (section 8).

### 5.7 Generate

`generate` is an object of names. Each name gets one of:

| Options | Result |
| --- | --- |
| `bytes` (8 to 256, default 24), `format` (`base64url` default, `base64`, `hex`) | A random secret as `secret.<name>`. |
| `keypair`: an algorithm name, or `{ "algorithm": ..., "comment": ... }`. Algorithms: `ed25519` (default), `p256`, `rsa-2048`, `rsa-3072`, `rsa-4096` | A key pair. The private half is `secret.<name>.private` (PKCS#8, PEM) and `secret.<name>.private_ssh` (OpenSSH). The public half is `state.<name>.public` (SPKI, PEM), `state.<name>.public_ssh` (one line, ending with the comment) and `state.<name>.public_jwk`. |

The public half goes to the service, the private half into the credential.
`state.<name>.public_jwk` is an object with the members of the key itself (`kty` and its numbers)
and nothing else: a service that wants `kid`, `use` or `alg` gets them added by an expression,
`"=$merge([state.signing.public_jwk, { 'kid': grant.name, 'use': 'sig' }])"`.

## 6. Values

Every text in a description is a template or an expression.

### 6.1 Templates

A template is text with placeholders: `"/admin/keys/{state.key_id}"`. A placeholder is `{path}`
or `{path|filter}`, where a path is names joined by dots, with list positions in brackets:
`{permissions[0].parameters.table}`. Write `{{` and `}}` for literal braces: a service whose own
syntax has a statement parameter `{name:Type}` gets `{{name:Type}}`.

A placeholder stands for text, a number or a boolean. A value that does not exist is an error,
not an empty text. Lists and objects need `|json` or an expression. A placeholder can stand
anywhere inside a longer text, and `|json` already writes the quotes of a text value: do not add
your own around it.

| Filter | Effect |
| --- | --- |
| `url` | Percent encoding of one path segment or query value. Applied by default inside `path`. Refuses `.` and `..`. |
| `path` | Percent encoding that keeps `/`. Refuses `.` and `..` segments. |
| `json` | JSON text of the value. |
| `b64` | Base64 of the UTF-8 text. |
| `xml` | Text inside an XML element or attribute: `&`, `<`, `>` and both quotes are written as entities. Refuses control characters. |
| `ident` | A quoted SQL identifier, in double quotes as the SQL standard writes it. Refuses a backslash. |
| `literal` | A quoted SQL text literal, in single quotes. Refuses a backslash. |
| `number` | A number written as it is in SQL: digits, with an optional sign and an optional decimal part. For the id of a session, a limit, a count. |
| `keyword` | SQL keywords written as they are: words of letters, digits and underscores that start with a letter, with single spaces between them, at most 64 characters. For words the description itself holds, such as `{permission.native.privilege\|keyword}`. |
| `raw` | No change. The default outside `path`, SQL and `body`. |

In SQL there is no default: a placeholder without `ident`, `literal`, `number` or `keyword` is
an error. `literal` doubles each single quote of the value, so `it's` is written `'it''s'`. A
value that contains a dollar quote delimiter is refused in a statement that uses dollar quoting.
In a `body` there is no default either: every placeholder names a filter, and `raw` only where
section 5.3 allows it. A value that would break a header line is refused in headers.

### 6.2 Expressions

An expression begins with `=` followed by [JSONata](https://jsonata.org). It may
return any JSON value. For example, `"=response.body.scopes"` reads a response and
`"=$count(response.body.items) = 0"` yields a boolean. Prefix literal text that starts
with an equals sign with a second equals sign.

Write long expressions as `{ "=": ["line one", "line two"] }`. The lines are joined by
line feeds and omit the initial `=`. Use unbraced names such as `item.id` and
`grant.name` inside expressions. A value keeps its type. In `json`, `"=grant.ttl"`
can send the number `3600`.

A missing path yields no value. In `if` or `expect`, this counts as false. Use
`$exists` to test presence. For example, `$not(response.body.error)` can itself
produce no value when the field is absent. In a required field such as `save`, a
missing result is an error.

A bare name inside a path refers to the current item. To access the outer context,
start at `$$` or bind a variable first. This example pairs every action of a key
with each of its indexes.

```
=response.body.actions.($action := $; $$.response.body.indexes.($action & ":" & $))
```

Use `$flatten` to flatten nested lists. JSONata returns a single match as a bare
value. Wrap an expression in brackets when the service expects a list, for example
`"=[permissions.native.scope]"`. Check both single and multiple permissions.

In `response.body.items[name = state.wanted]`, `state` is looked up on each item.
To refer to the grant state, use `$state`. The runtime exposes the context names
from section 6.4 as variables.

```
=response.body.items[name = $state.wanted].id
=steps.create[$index].body.id
```

Write the variable form whenever a value of the description is used inside a path. The static
check warns where a bare name inside a path looks like one of these values. A value whose name is
also a function, such as a parameter called `type`, has no variable form.

A few things of the language are met by nearly every description:

* A text is written in single or in double quotes. A quote of the same kind cannot be written
  inside it: write `"it's"` and `'say "yes"'`.
* There is no function that asks whether a text starts or ends with another: write
  `$contains(text, /^prefix/)`, with a regular expression, or compare `$substring`.
* `$match` gives an object for each match, with `match`, `index` and `groups`, not a text.
* A list written in brackets leaves out an element that has no value, so `[a, b]` has one
  element when `b` is not there.
* A number and a text are never equal: `1 = "1"` is false. Compare an id that the service sends
  as a number with `$string(id)`, and write an entitlement as text.
* `row.*` gives the values of a row whatever its columns are called: the only value of a row
  that has one column, for a statement whose column name the documentation does not give.

Expressions cannot call the network, read files or keep state. Each evaluation has a budget of
time, of steps and of depth, and fails when it exceeds it.

### 6.3 Named expressions

`expressions` at the top of the description names expressions that every other expression can
use as `$name`. A named expression can be a function, and can use the ones defined before it:

```json
{
  "expressions": {
    "scope": "=function($action, $notebook) { 'notes:' & $action & ':' & $notebook }"
  }
}
```

### 6.4 Values available

| Name | Content |
| --- | --- |
| `connection` | The owner's inputs. |
| `session` | What `connection.session` saved, for this operation. |
| `grant` | `id` (the request id), `name` (section 5.1), `expires` (seconds since 1970), `expires_iso` (the same as an RFC 3339 time in UTC with milliseconds, such as `2026-12-20T10:00:00.000Z`), `ttl` (the whole seconds from the start of the procedure to the end: it can be a second less than the request asked, so a rehearsal that is run at another moment still sees the value of the request, section 10.1), `callback` (the Authority's address for `redirect` steps: the same for every grant, so it can be registered at the service once). |
| `request` | `purpose`, `subject` (the name of who will hold the credential) and `ttl`, for labels and audit fields. |
| `permissions` | The granted permissions: a list of `{ id, parameters, native }`, in the order of the request. |
| `state`, `secret` | What earlier steps saved. In `observe`, `revoke` and `renew`: what `grant` saved. |
| `steps` | The responses of earlier steps of this procedure, by id. |
| `response` | The response of the current step, in `expect`, `message`, `save`, `secret` and `entitlements`. |
| `item`, `index` | Inside `each`. |
| `page` | In a step with `pages`: `index`, the number of calls made before this one, and `next`, what `pages.next` or `pages.address` gave after the previous answer. The first call has no `next`. |
| `callback` | Inside a `redirect` step: `state`, a random value that the service must send back unchanged in a `state` parameter, and `url`, the same as `grant.callback`. |
| `observed` | In `observe`: the entitlements found so far. |

In a permission's `entitlements` and `probe`, the parameters of that permission are also
available by their own names, and the permission itself as `permission`.

Not every place can read every value. Texts that are not in this table are plain text:
descriptions, caveats, rule messages, notes, `connection.requires`.

| Place | Template or expression | May read |
| --- | --- | --- |
| `service`, `connection.origins`, `connection.ca` | either | `connection` |
| `connection.authentication` | either | `connection`, `session` |
| `rules[].require` | expression | `permissions`, `request` |
| a permission's `entitlements` | either | its parameters, `permission`, `permissions`, `connection`, `grant`, `request`, `state` |
| `baseline[].entitlement` | template | `connection`, `grant`, `request`, `permissions`, `state` |
| a permission's `probe` | `path` and SQL statements are templates | its parameters, `permission`, `connection`, and `response` in `allowed` and `refused` |
| `credential` | either | `connection`, `grant`, `request`, `permissions`, `state`, `secret` |
| `credential.summary` | template | `connection` |
| the steps of `connection.session` | either | `connection`, and what the session steps saved |
| the steps of a procedure | either, with templates required for `path` and SQL statements | everything in the table above |

A probe knows only the parameters of its permission, because it is also aimed at resources the
grant was not made for. A named function reads what it is given as arguments.

A template or expression that reads a value not available where it is written is an error of the
description, found before anything runs: a misspelt name never becomes a silent nothing. This
covers a root that does not exist at that place, a `connection` input that is not declared, a
`state` or `secret` name that no earlier step saves, a step that is not an earlier step of the
same procedure, a session value the session does not save, and a function that does not exist.
Inside a path of an expression, bare names belong to the items of the path and are not checked.
A template with an optional parameter fails when the parameter is left out: build such a value
in an expression.

### 6.5 Functions

Every built-in function of JSONata is available except `$eval`: text that comes from a service is
data and is never run. These are added. All are pure.

| Function | Result |
| --- | --- |
| `$sha256(text, encoding?, textEncoding?)` | SHA-256. |
| `$hash(algorithm, text, encoding?, textEncoding?)` | The digest that `algorithm` names: `sha256`, `sha384`, `sha512`, and `sha1` and `md5` for the services that still sign with them or want the digest of a body. |
| `$hmac(key, text, encoding?, keyEncoding?, algorithm?, textEncoding?)` | HMAC, with SHA-256 unless `algorithm` names `sha1`, `sha384` or `sha512`. |
| `$pbkdf2(password, salt, iterations, bytes, encoding?, saltEncoding?)` | PBKDF2 with HMAC-SHA-256: up to 1 000 000 iterations and 64 bytes. With `$hmac` and `$sha256` this builds salted password verifiers such as SCRAM-SHA-256. |
| `$base64url(text)`, `$base64urldecode(text)` | Base64url without padding. JSONata has `$base64encode` and `$base64decode` for plain base64. |
| `$link(header, relation?)` | The address that a `Link` header gives for a relation, `next` unless another is named. Nothing when the header is absent or has no such relation. For `pages.address` (section 5.2). |
| `$hex(text)` | The UTF-8 bytes in hexadecimal. |
| `$jwt(claims, key, header?)` | A signed JWT. `key` is a private key as PEM text (RSA gives `RS256`, P-256 gives `ES256`) or as a JWK. With `{ "alg": "HS256" }` in `header`, `key` is a shared secret: as text when the service uses the text itself, or as `{ "kty": "oct", "k": … }` with the secret in base64 when the service's key is bytes, which is the case whenever the service gives its key in base64 or as a file. `header` adds header members such as `kid`. The `alg` written in the token is always the one that signed. |
| `$parseJson(text)` | The value of a JSON text, for services that put JSON inside a text member or a token. |
| `$jwtClaims(token)` | The claims of a signed token, as an object, without verifying it. This is how a description reports what a token it issued says, for example the roles written into it: the claims are not a secret, and the token cannot be put together again from them. |
| `$flatten(list)` | Lists inside lists, to any depth, as one list. |
| `$unix()` | The current time in whole seconds since 1970. JSONata has `$now()` and `$millis()`. |

JSONata has no function for the values of an object or for "every item": the values are
`object.*`, or `$each(object, function($value) { $value })`, and "every item fits" is written
`$count(list[test]) = $count(list)`.

`encoding` says how the result is written: `hex` (default), `base64` or `base64url`.
`textEncoding`, `keyEncoding` and `saltEncoding` say how that argument is read: `utf8` (default),
`hex` or `base64`. They let the result of one function be the input of the next.

A service that wants each call signed is described with these: the signature is a header or a
query value of the step, an expression over what the step sends, with `$millis()` or `$unix()`
where the service asks for a time or for a number that grows. A body that is part of what is
signed is sent as the text the description wrote (`body`), so that what is signed is what is
sent.

## 7. Checking what was really given

The Authority performs the checks the description provides before returning a grant.
A description SHOULD provide both service observation and probes when possible.
With neither mechanism, the evidence reports `observation: none`.

### 7.1 Observation

`procedures.observe` reads the effective access of the identity created by `grant`.
Its output is a set of entitlement strings, one per independent unit of access,
for example `notes:read:ops` or `SELECT public.orders`.

The Authority compares that set to the granted permissions' `entitlements` using
exact text equality. Any missing expected entitlement or any additional entitlement
outside the baseline fails verification. The Authority removes the grant.

Observation MUST include all reported access, including inherited rights, group
memberships and policies. It SHOULD use a call independent of the issuing call.

Some services answer only for one container at a time, such as one project or one namespace,
and have no call for "everything this identity can do". `observe` then asks for each container
the request names and once for what holds everywhere, and `caveats` say that access inside a
container nobody asked about is not seen.

A procedure that simply returns the requested permissions cannot detect excess access.
For a claim of service observation, the static checker rejects a procedure that makes
no call and uses no service answer. The acceptance test deliberately installs additional
access while presenting a smaller approved set to the verifier (section 10, item 6).
A `service` claim fails if only probes detect the excess.

When the Authority signs a token itself and the service keeps no corresponding record,
checking the token claims alone cannot establish service observation. Use
`observation: probes` if independent probes test the credential, or `none` without
an independent check.

Two more cases need saying in `caveats`, because the level `service` promises more than they
give:

* The service has no call that reads the access back, and the description reports what the
  issuing answer said. That is the service's word at the time of the grant: a later look cannot
  see a change.
* The credential freezes rights when it is issued, as many signed tokens do. Reading the identity
  then says what the next token will hold, not what the one in force holds. Observe the
  credential in force as well: report the claims of the token with `$jwtClaims`, so that a role
  taken away at the service and still written in the token shows as a difference.

What the permissions do not name is reported too, as entitlements of its own, so that it shows
as a difference: a rule that denies, a second key or session on the identity, a membership
nobody asked for. A description that reads only what it expects to find sees nothing else.

An attribute that is a level, such as reader, writer and owner, is reported as one entitlement
per level reached, so that the exact comparison still works: a writer has `role:reader` and
`role:writer`. A restriction that narrows an access is reported as part of the entitlement it
narrows, not as an entitlement of its own.

Where the rights of an identity are kept in several places, such as its scopes in one, its roles
in another and the resource they are limited to in a third, `observe` reads each in a step of
its own. The entitlements of all the steps together are what was observed, and an entitlement
that joins two reads, such as a role with the resource it is limited to, is built in a later
step from `steps.<id>`.

`observe` is run by the Authority alone, also when nobody is there: it has no `manual` and no
`redirect` step. What a person types is not the answer of the service. Where the Authority has
no call that reads an access back, the description has no `observe` and says so with
`observation: probes` or `none` (section 8).

### 7.2 Baseline

A baseline lists the rights every identity receives even without a grant.

* Put rights common to all installations in the description's `baseline`, using entries
  such as `{ "entitlement": "profile:read", "description": "Every key can read its own profile." }`.
* The owner supplies installation-specific entitlements when connecting the service.
  A default group might give all users access to a shared resource.

Show the baseline to the owner before connection. Compare entitlement strings exactly.
A baseline entitlement stays in the observed evidence and is excluded from excess
access. An entry that the service cannot report serves only as information for the owner.

Investigate repeated excess rights before adding them to the baseline. Verify that
every identity holds them and explain any installation-specific assumptions in `caveats`.

### 7.3 Probes

A `probe` makes one `http`, `sql` or `command` call with the new credential. Describe
the expected responses using `allowed` and `refused`. Each accepts a status list or an
expression over `response`, such as `"=response.status = 400 and response.body.Error.Code = 'BadDigest'"`.

```json
{
  "probe": { "http": { "path": "/notebooks/{notebook}/notes" }, "allowed": [200], "refused": [403] }
}
```

After a grant, the Authority tries the probe of every permission of the description that can be
aimed at a resource of the request: a probe is aimed at each granted resource whose parameters
give a value to every required parameter of the probe's permission.

* The probe of a permission that was granted on that resource MUST answer with one of `allowed`.
* The probe of a permission that is **included** in what was granted MUST answer with one of
  `allowed` too. A permission is included when it has entitlements and every one of them is
  among the expected entitlements of the grant. This is how "write includes read" is said: list
  the read entitlement under the write permission. It holds also in a description without
  `observe`, where the entitlements serve only to say what includes what.
* Every other probe MUST answer with one of `refused`.

Any other answer fails the grant. Defaults: `allowed` is `[200]` for `http` and `["ok"]` for
`sql` and `command`. `refused` is `[401, 403, 404]` for `http` and `["error"]` for `sql` and
`command`. An SQL probe or a command probe SHOULD list the error code of a refusal in `refused`,
so that a missing table or a mistake in the command is not mistaken for one.
An HTTP probe SHOULD do the same where the service says in a header or in the body why it
refused, with an expression.
Set both lists whenever the service answers "not found" to someone who is allowed, as a store of
keys does for a key that is not there: that answer then belongs in `allowed`, and the default
would read it as a refusal.

A probe knows only the parameters of its permission. For a permission on things whose names it
cannot know, such as "read any object of one bucket", aim the probe at a name that does not exist
and list as `allowed` the answer the service gives after it checked the permission, typically
"not found".

A probe's `http` has the members of section 5.3 except `auth`, its `sql` those of section 5.4
and its `command` those of section 5.5, also without `auth`: a probe is always sent with the
credential. It goes to the first entry of
`connection.origins`, path included, unless its `http` names another with `origin`, next to
`path`: a credential used at another host than the one that manages it needs that member in
every probe. The credential must be one that can make that call (section 4).

A permission needs no probe. Where no harmless call shows a right, as for most rights to write,
leave the probe out and let observation check it: a probe that changes something is worse than
none. It reads the parameters of its permission and
`connection`, nothing of the grant.

Aim a probe at a resource that only the permission opens. A resource that anybody can use, such
as a public repository, answers "allowed" to every credential, and the scope check of the
acceptance test then fails: test with resources that are private.

A permission to write is probed with a call the service refuses for another reason after it
checked the permission: a body it cannot accept, a version that cannot match, a missing content
type. Declare it `safe` and list that answer, such as 400, 412 or 415, as `allowed`. Before
relying on it, make sure of the order at the service: a call that is validated before it is
authorized answers the same with and without the permission, and proves nothing. The acceptance
test shows it: the same probe aimed at the resource outside must be refused.

A service may remember what an identity can do for a while. Let `grant` finish everything that
shapes the access before the step that creates the credential, so that the first use of the
credential, which is the check, sees the final state.

A probe reads as little as answers the question. Where the permission opens something secret,
ask in a way that shows the right without bringing the content back: a `HEAD`, a count, a list
limited to nothing, a form of the answer that leaves the objects out. The Authority judges the
answer with `allowed` and `refused` and keeps its status. The body is not stored, shown or
reported.

A probe MUST NOT change anything at the service. For `http`, use `GET` or `HEAD`. For `sql`, use
a statement that only reads. Anything else is accepted only with `"safe": true` and a `note` that
says why it changes nothing: a dry run parameter, a validation only call, a request the service
rejects after the permission check. SQL probes run in a transaction that is rolled back.

A `command` probe always carries `"safe": true` and a `note`. The Authority knows the words of no
protocol, so it cannot tell a command that reads from one that writes: only the description can
say it, and the person who reviews the description reads the note.

### 7.4 Changes that take a while

`limits.settle` allows 1 through 900 whole seconds for access changes to propagate.
After `grant` and `renew`, retry a missing entitlement or a temporarily unreadable
identity within that window. The reference implementation checks immediately, waits
one second and doubles the interval up to 15 seconds, with a final check at the deadline.
An unexpected entitlement or a probe that demonstrates excess access fails the grant
immediately.

The acceptance test repeats its removal check on the same schedule. If revocation
takes time, `revoke` SHOULD also check that the old credential stops working before
reporting success.

## 8. Guarantees

| Member | Values | Meaning |
| --- | --- | --- |
| `expiry` | `service` | The credential stops working by itself at `grant.expires`, by the clock of the service, also for uses that began before. Claim it only when the service enforces it. |
| | `authority` | The Authority removes the access at the deadline by running `revoke`. The default. |
| | `owner` | The Authority asks the owner to perform removal at the deadline. Access may persist until that action completes. |
| `backstop` | positive whole seconds | Maximum delay after `grant.expires` until the service ends access independently, for `authority` or `owner` expiry only. Useful with coarse dates. The acceptance test does not check this bound. |
| `observation` | `service`, `probes`, `none` | Upper bound on the strength of the evidence. Report the weaker of this level and the checks that actually passed. |
| `removal` | `immediate` | `revoke` ends access at once. The default. |
| | `expiry` | The service cannot invalidate the credential early. Requires `expiry: service` and a `limits.max_ttl` that SHOULD be short. `procedures.revoke` may be empty or just perform cleanup. |
| | `owner` | `revoke` requires a `manual` or `redirect` step. Required whenever it includes one. |

**Service expiry.** Check that the deadline applies to existing sessions as well as new
connections. Account for any grace period in the service's clock handling when choosing
the native deadline. Document any residual access in `caveats` and record which claims
remain unverified. Only use `removal: expiry` if the service has no way to revoke early,
including deleting a dedicated identity. A revoked request in that case reports
`removed: expiry`.

**Authority expiry.** Without a `backstop`, access can last until the Authority resumes
if it is unavailable at the deadline. Explain this to the owner in `caveats`.

**Manual removal.** If the owner has to act, declare `removal: owner` and use
`expiry: owner` unless the service enforces expiry. A manual `revoke` SHOULD end with
a call that verifies removal, such as a check that the old credential is refused.
While removal remains unresolved, the request is closed and the Authority stops delivering
the credential. The decision reports `removed: unconfirmed`. The Authority keeps trying
and can update the evidence to `removed: service` when the removal succeeds.

For a service managed entirely by hand, give precise creation and removal instructions,
request secrets through secret inputs and declare `observation: none`. When both expiry
and removal require manual action, use `owner` for both. In the absence of a readable
service interface, confirmation relies on the owner. Checking a value the owner pasted
can catch a transcription error but provides no independent evidence of access or removal.

Explain the limits of enforcement in `caveats`, including additional rights, credentials
or sessions that remain usable, and where secrets can appear.

## 9. Safety rules

An Authority running descriptions MUST enforce all of these rules.

1. Restrict HTTP calls, SQL sessions, command sessions and redirect destinations to
   `connection.origins`. Disable automatic HTTP redirects. A pagination address
   (`pages.address`) may use only the service's answer and must stay within the selected
   entry.
2. Remove secret inputs, generated secrets, `secret` values, session values and credentials
   from reasons, check results, logs and other text shown to clients or people.
3. Validate requests before execution. Check permissions, parameter names, `pattern`,
   `values`, `max_length`, control characters and `rules`.
4. Percent-encode path values and reject `.` or `..` segments. Use only `ident`, `literal`,
   `number` or `keyword` filters for SQL. Require templates for paths and statements.
   Prevent header injection. Use explicit filters in text bodies, with raw parameters
   limited by `pattern` or `values`. Forbid text-body expressions over the request.
5. Require probes to be harmless. Use `GET`, `HEAD`, a read-only SQL statement inside a
   rolled-back transaction where supported, or a call explicitly marked `safe` with a
   justification. The owner needs to review whether that justification holds.
6. Attempt cleanup before responding to a failed grant check and retry any unsuccessful
   removal (see [protocol section 5.2](oasi.md#52-revoke)).
7. Evaluate expressions within resource limits, without external access.
8. Serve only the public fields in section 1 to clients.
9. Keep request data separate from the description. A new or modified description requires
   owner acceptance after testing.
10. Restrict owner secrets and session values to `connection.authentication`, step
    `auth`, call fields (`path`, `query`, `headers`, `json`, `form`, `body`), `if`,
    `expect` and `connection.session`. Reject direct references in `save`, `secret`,
    `entitlements`, `message`, credentials, probes and user-facing text before running.
    The signing key of `$jwt` and arguments of `$hmac`, `$sha256`, `$hash` and
    `$pbkdf2` are exceptions. Reading the entire context counts as reading its secrets.
    Reject a grant and remove it if owner secrets reach the credential, evidence or
    saved state, including through a service response.
11. Restrict grant secrets to credentials, calls to the service, `auth`, `if`, `expect`
    and calculations of further `secret` values. Never expose them in `save`,
    `entitlements`, `message` or user-facing text. The client can read the evidence
    even when another party holds the Subject key. The exceptions in rule 10 apply,
    along with `$jwtClaims`.
12. Never execute text from a service response. The expression language excludes `$eval`.
13. Require every `http` and `sigv4` credential origin and every `url` destination to
    appear in `connection.origins`. Reject undeclared destinations when checking literal
    addresses, when resolving connection inputs, or when building a credential from a
    service response. In the last case remove the grant. For a `values` credential,
    describe the intended use and destinations in `summary` so the owner can review them.

These rules rely on accurate `secret` annotations. An Authority shows the owner which
inputs lack that flag and explains that those values can reach clients. The reference
implementation also checks for copied owner or session secret strings of at least
12 characters in saved state, credentials and evidence. This additional check cannot
recognise arbitrary transformed secret values.

The connecting account limits what administrative calls can do. Review every destination
and operation. Restrict that account to the verified needs listed in `connection.requires`
and restrict network access to the intended service. Treat test traces as sensitive.

## 10. Acceptance test

Live acceptance exercises the description on a specific service installation.
It makes real changes, including deliberately granting extra permissions to test detection.
Use a disposable test account and private test resources. Provide the connection, a
value for each required parameter and, where possible, another existing resource of
the same kind for an outside check.

Build an outside resource by replacing the corresponding test parameters with all
supplied outside values. To change only the enclosing container, use matching resource
names in both containers. If a resource identifier is unique across the account,
supply a distinct outside identifier too. Otherwise the probe can reach the same
resource under both sets of parameters.

The acceptance test applies the following checks.

1. Validate the structure, references and statically checkable safety rules.
2. Open the connection and run `connection.check` when defined.
3. Ensure the test values fit the description and each permission can be exercised.
4. Grant each permission alone, verify it under section 7 and revoke it. Check the old
   credential with all applicable probes. None may still report allowed access.
   `observe` must return no entitlements beyond the baseline or receive an answer that
   makes the identity unreadable, such as a missing record. A broken connection, timeout,
   rate limit or unavailable server cannot confirm removal. In the fully manual case
   described in section 8, record reliance on the owner. Repeat a successful removal
   to check idempotence unless it requires a person. With `removal: expiry`, skip the
   early removal check and require the expiry test in item 8.
5. For each supplied outside resource, check refusal with every applicable probe.
   Indicate when only probes of other permissions were available. Also request the same
   permission for both resources together, then verify and remove it, unless a rule
   rejects the combination.
6. For each selected ordered pair P and Q where P does not include Q, install both while
   telling the verifier that only P was approved. The verifier must identify excess
   access without any other mismatch. If a rule forbids the pair, install Q in place
   of P and require detection of excess access. A `service` observation claim requires
   detection by `observe` itself. By default the reference test uses all ordered pairs
   up to 30. Above 30, it selects the next independent permission for each permission
   where available. Use `--pairs all` for exhaustive pair testing or `--pairs ring`
   to select the smaller sample.
7. Test a grant of all permissions together unless the rules forbid it. When `renew`
   exists, also exercise renewal on a separate grant and verify the resulting credential.
8. For `expiry: service`, request a deadline test with `--expiry` within the duration
   limits. The reference test chooses a permission with a probe, checks access before
   expiry, waits the requested duration plus two seconds and probes again. It checks
   both new connections and a session held open when supported. Access must have
   stopped before cleanup. This test requires a probe and is mandatory for
   `removal: expiry`.

Ordinary test grants last 900 seconds, adjusted to fit the service's limits.
Read the individual results and warnings. An entry with `skipped: true` is untested,
even when the overall result passes. The report gives the observed level
(`service`, `probes` or `none`).

A pass applies only to the tested resources, service configuration and checks. It cannot
establish the safety of every operation, the absence of other privileges or the removal
of residual metadata such as entries in a membership list. Check the service after a
failed run. Inspect any identity named in the report and remove remaining test access.

The reference CLI accepts the following arguments. `--verbose` traces the steps, the
comparison of observed and expected entitlements and probe results. Use the CLI for
unattended steps. Procedures requiring `manual` or `redirect` need a host that supplies
the corresponding owner interactions.

```text
node bin/oasi.js description check <file | address>
node bin/oasi.js description test <file | address> [input=value ...] [--connection <file>]
     [--with <parameter>=<value>] [--outside <parameter>=<value>] [--baseline <entitlement>]
     [--expiry <seconds>] [--pairs all|ring] [--verbose] [--json]
```

Supply connection values in a private JSON file with one string per input, or through
`OASI_CONNECTION_<INPUT>` environment variables. Reserve inline arguments for non-secret
values. Process listings and shell history can expose command-line arguments.

### 10.1 Rehearsal

A rehearsal runs a service description against recorded expectations in a second JSON
document. Using two local files requires no account and sends no service requests.
A successful run shows that the procedures work with those simulated answers. Only
live testing can check how the real service behaves.

This excerpt illustrates a read request. The [complete rehearsal](../examples/notes/notes.rehearsal.json)
also covers write access and combinations required for the Notes description.

```json
{
  "oasi": "0.0.1-draft",
  "type": "rehearsal",
  "connection": { "origin": "https://notes.example", "admin_token": "example-admin-token-0001" },
  "always": [
    { "when": { "path": "/admin/keys" }, "answer": { "body": { "keys": [] } } }
  ],
  "scenarios": [
    {
      "name": "read one notebook",
      "request": { "permissions": [{ "id": "notes.read", "parameters": { "notebook": "ops" } }], "ttl": 3600 },
      "granted": [
        { "when": { "method": "POST", "path": "/admin/keys", "json": { "scopes": ["notes:read:ops"] } },
          "answer": { "status": 201, "body": { "id": "key_1", "secret": "example-key-secret-0001", "scopes": "=call.json.scopes" } } },
        { "when": { "path": "/admin/keys/key_1" }, "answer": { "body": { "id": "key_1", "scopes": ["notes:read:ops"] } } },
        { "when": { "path": "/notebooks/ops/notes" }, "answer": { "body": { "notes": [] } } },
        { "when": { "method": "POST", "path": "/notebooks/ops/notes" }, "answer": { "status": 403 } }
      ],
      "removing": [
        { "when": { "method": "DELETE", "path": "/admin/keys/key_1" }, "answer": { "status": 204 } }
      ],
      "removed": [
        { "when": { "method": "DELETE", "path": "/admin/keys/key_1" }, "answer": { "status": 404 } },
        { "when": { "path": "/admin/keys/key_1" }, "answer": { "status": 404 } },
        { "when": { "path": "/notebooks/ops/notes" }, "answer": { "status": 401 } },
        { "when": { "method": "POST", "path": "/notebooks/ops/notes" }, "answer": { "status": 401 } }
      ]
    }
  ]
}
```

| Member | Required | Meaning |
| --- | --- | --- |
| `oasi`, `type` | yes | `"0.0.1-draft"` and `"rehearsal"`. |
| `connection` | for required inputs without defaults | Invented text values corresponding to `connection.inputs`. Never use live credentials. |
| `baseline` | no | Entitlements every identity has in this imagined installation, as an owner would give them. |
| `always` | no | Exchanges that hold in every scenario and at any time, such as the calls of `connection.check` and of `connection.session`. |
| `scenarios` | yes | One or more. Each is one request and what the service answers while it is granted, removed, and gone. |
| `note` | no | Free text, here and in a scenario or an exchange. |

Each scenario describes one request and the exchanges expected in each phase.

| Member | Required | Meaning |
| --- | --- | --- |
| `name` | yes | A few words saying what is asked. Names are unique. |
| `request` | yes | `permissions`, as in a request, and optionally `ttl` in seconds. Without `ttl` the grant lasts 900 seconds, or as near to that as `limits` allow. |
| `granted` | no | Responses before removal, including connection checks, grant, observation, probes and renewal. |
| `removing` | no | What it answers to the calls of `revoke`, the first time. A call that `removing` does not answer is answered from `removed`. |
| `removed` | no | Responses to checks with the old credential, observation after removal and the second removal attempt. |
| `owner` | no | The values the owner types in `manual` steps, by input name. |
| `callback` | no | The query parameters the service sends back after a `redirect` step. `state` is added by itself. |

An exchange pairs a `when` pattern with an `answer`. Match calls using these fields.

| Member | Meaning |
| --- | --- |
| `method` | The HTTP method. `GET` when absent. |
| `path` | The path of the address as sent, with what the entry of `connection.origins` has before it: with an origin `https://api.example/v1` and a step that calls `/keys`, the exchange has `/v1/keys`. `*` stands for one segment or a part of one, `**` for any text. |
| `origin` | Scheme, host and port, where a description calls more than one. |
| `query`, `headers`, `json`, `form` | Members the call must have, with their values. Other members of the call are free. A list is compared whole. In a text value `*` stands for any text. |
| `body` | The whole text of the body, with `*` for any text. |
| `sql` | For an SQL step: one statement as it is sent, values written by their filters, with `*` for any text. White space is not compared. Each statement of a step is a call of its own. `"connect"` names the opening of the session, which succeeds when no exchange answers it, as do `BEGIN`, `COMMIT` and `ROLLBACK`: a credential that is gone is shown by an `error` answer to `connect` for its `user`. |
| `command` | For a command step: the command as it is sent, a list of words or a document. In a list every word is compared, in a document the members named, and in a text value `*` stands for any text. `"connect"` names the opening of the session, as for SQL. |
| `target` | With `command`: the place the command runs in, where the step names one. |
| `user` | With `sql` or `command`: the user of the session, with `*` for any text. It tells the calls of the connection from those made with the credential. |

An HTTP `answer` supplies `status` (default 200), `headers` and `body`. A non-text body
is serialised as JSON. SQL answers supply `rows`. Command answers supply `result`.
SQL and command errors carry an `error` object with `code`, `message` and optionally
`number`.

Answer members can use expressions at any depth, including the HTTP status. `call`
contains the current request fields (`method`, `origin`, `path`, `query`, `headers`,
`json`, `form`, `text`, or `sql` and `user`, or `command`, `target` and `user`). `calls`
contains earlier exchanges in the scenario, including connection checks, each with its
`answer`. For example, `"=call.json.scopes"` echoes submitted scopes and
`"=calls[method = 'POST' and path = '/admin/keys'].answer.body.id"` reads an earlier result.

| Phase | Search order |
| --- | --- |
| Before removal | `granted`, then `always` |
| First `revoke` or cleanup of a failed grant | `removing`, then `removed`, then `always` |
| After removal, including a second `revoke` | `removed`, then `always` |

Use the first list with a matching exchange. Within a list, consume matching exchanges
in order and repeat the last matching answer once all have been used. Put specific
patterns before wider ones. The `always` list starts afresh for each scenario.

The reference runner fixes the grant clock at a whole second for the run, so `grant.ttl`
equals the requested duration. `$unix()` and `$now()` still read the real clock. Use
invented values throughout. Issue a simulated grant secret distinct from every owner
secret. Where `$jwt` requires a signing key, use a valid disposable test key.

For each scenario the reference runner performs these operations.

1. Check the request against the description, including rules and duration limits.
2. Check the simulated connection.
3. Run `grant` and the checks in section 7. Validate the constructed credential, including
   how HTTP headers and query parameters reach an allowed origin.
4. For a multi-permission request with observation other than `none`, consider each of the
   first four entries in turn. Skip entries already included by another permission.
   Replay on a fresh simulation, omitting the selected entry from the approved list while
   still installing it. Verification must detect only the excess. For a `service` claim
   the readback itself must reveal the extra entitlement.
5. If `renew` is defined, run it and check the resulting credential.
6. Run `revoke` and check removal as in section 10, item 4. A read of a deleted
   identity may end `observe` at the first failed step. Supply responses only for calls
   that still occur. Once verified, repeat removal unless it needs a person. With
   `removal: expiry`, report that early removal was skipped.

A passing report requires successful scenarios covering every permission, answers
for every required call, and use of every listed exchange unless it has
`"optional": true`. A shared `always` entry needs to be used in at least one scenario.
Unanswered calls fail even when the procedure tolerates the failure. Supply a combined
request when two independently observable permissions are compatible. If no pair was
tested, the reference runner looks for compatible pairs among up to 16 supplied
permission samples and reports whether a combined scenario is missing or the check
was skipped.

The simulation skips `wait` delays, retry pauses and propagation time. It cannot
establish real expiry, outside-resource isolation, probe safety or the actual behaviour
of a service or owner.

Run this example from the repository root.

```
node bin/oasi.js description rehearse examples/notes/notes.json examples/notes/notes.rehearsal.json
```

The [description](../examples/notes/notes.json) and
[rehearsal](../examples/notes/notes.rehearsal.json) cover two scenarios.
Add `--verbose` for a trace or `--json` for the report.

## 11. Writing a description for a service you have never seen

1. Find the service's smallest enforceable permissions and how to issue credentials
   scoped to a dedicated identity or grant.
2. Identify removal and independent readback operations. Check which sessions or
   derived credentials survive removal.
3. Define permissions in the user's vocabulary, with explicit resource parameters and
   rules for unsupported combinations.
4. Describe the minimum administrative privileges in `connection.requires`.
5. Implement `grant`, `revoke`, the credential and the strongest supported checks.
   Include `observe` and harmless probes where available.
6. Run static validation and an offline rehearsal using the documented responses.
7. Run live acceptance on disposable resources with exactly the proposed account
   permissions. Investigate failures. Record limitations in `guarantees`, `caveats`,
   the permission descriptions or `baseline`. Record what you tested and what remains
   unknown in `provenance`.

Descriptions based on documentation alone remain unverified. Check the following
details during live acceptance.

* **What the service adds by itself.** A new identity often comes with something nobody asked
  for: a flag, a default role, a right every account has. An observation that reports
  everything, as it must, then reports that too. It belongs in `baseline` (section 7.2).
* **How the service writes its own listings.** The answer that lists the rights of an identity
  is the least documented part of most services: the names of its columns, the quotes, how two
  rights on the same thing are merged into one line. Read it with an expression that does not
  depend on a column or a shape the documentation does not show, and let it report a line it
  does not understand as it is, so that the check stops on it.
* **What a second call does to the first.** Giving a second right on the same resource may
  replace the first one. Where the documentation does not say that rights add up, give them in
  one call.
* **What the account of the connection may read.** Reading what another identity holds is
  often a right of its own, which the pages on granting do not mention. Without it the reads
  are refused, or succeed and come back empty, and a removal that reads first is refused with
  them, so that what the grant created stays. It belongs in `connection.requires`, and
  `connection.check` can try the same reads.
* **What the service remembers.** A credential may work for a few seconds after it was removed,
  and a right may take a few seconds to count. Say how long in `limits.settle` (section 7.4).
* **What the answer to a creation holds.** An answer that the documentation shows with the
  created object in it may come back empty, or without the member the description reads. What
  the description chose itself, such as the name of an identity, is kept from what it sent and
  not from what came back, so that `revoke` can undo a grant that stopped half way.
* **What the service answers for something already gone.** Deleting what is no longer there
  answers 404 at most services and something else at some: a 400 with a sentence, a 200 with an
  error inside. `revoke` runs twice in the test for this reason. Where the documentation does
  not show that answer, the removal that does not depend on it is the safe one: read first, and
  delete what the read shows.
* **What a call answers when nothing is wrong.** A probe built on an error the service is
  expected to give, such as a missing parameter, depends on a guess. Prefer a call whose answer
  the documentation shows.

In each of these cases the acceptance test stops before anything is handed out and says what
the service answered. `--verbose` shows the answer to each read of the observation.

### 11.1 The usual shapes

| The service has | Grant | Observe | Revoke |
| --- | --- | --- | --- |
| Keys or tokens with scopes, made by an administrator | One call that creates the key with the scopes of the permissions and an end date. | Read the key back and report its scopes. | Delete the key. |
| Identities with attached policies | Create the identity, attach a policy built from the permissions, create its secret. | Read the policies attached to the identity. | Delete the secret, the policy and the identity. |
| Roles in a database | `sql`: create a role with a generated password and an end date, grant privileges. | Read the privileges from the catalog. | Drop what the role owns, then the role. |
| Short lived tokens for a longer lived identity | As above, then exchange for a token. `credential.expires` is the token's end. `renew` exchanges again. | Read the identity's rights. | Delete the identity. |
| Tokens obtained with a signed assertion | Build the assertion with `$jwt` from a key in the connection, exchange it for a token with the scopes of the permissions. | Read the token's rights back. | Revoke the token. |
| Tokens the Authority signs itself with a key of the service | Sign the token with `$jwt`: its claims carry the access and the end. Where the service can make a token depend on a record, create one record per grant and name it in the token. | Nothing at the service holds the grant: `observation: probes`. Check the claims of the token that was built. | Delete the record the token depends on. Without one the token cannot be taken back: `removal: expiry` and a short `max_ttl`. |
| A query language over HTTP | Statements in `body`, with the values passed as parameters of the statement where the service has them (section 5.3). | Read the rights from the service's own tables, roles included. | Drop the identity. |
| Public keys registered on a resource | `generate` a key pair, register the public half with the access level of the permissions. The credential is of type `values`. | Read the registered key and its access level. | Delete the registered key. |
| Consent that only a person can give, on a page | `redirect` to the service's consent page, then exchange the code that comes back. | Read the scopes of the token. | Revoke the token. |
| Keys with no end date, used at another host than the one that manages them | Create the key through the management API. The host the holder uses is an input of the connection and one of `connection.origins`. `expiry: authority`. | Read the key back. | Delete the key. |
| An identity the API creates, and a credential that only a person can create for it | Create the identity and its rights by API. Then a `manual` step: the owner creates the credential and types it back, and a call made with it shows that it is the right one. | Read the identity's rights. | Delete the identity by API where that ends the credential too: `removal` stays `immediate`. |
| No API for one of the steps | `manual`, as a last resort: it needs the owner at each grant. | | |
| Accounts managed by commands over a protocol of the service's own | `command`: create the account with a generated password and the rights of the permissions. | Read the account back with a command and report its rights. | Delete the account with a command. |
| Nothing the Authority can call: a protocol it has no driver for, a file of settings | `manual`: the owner creates the access and types the secret back. | None: `observation: none`. | `manual`: `removal: owner`, `expiry: owner` (section 8). |

A product that many customers use at one address, such as a hosted API, has one description
and many installations. `service` then names the installation, with a URI built from the
connection: `"https://api.example/accounts/{connection.account}"`.

### 11.2 What the format does not express

Check these limits before committing to a generic integration. A service can implement
OASI directly when its requirements exceed the available procedures.

* Administrative calls have no client-certificate or HTTP Digest authentication.
* Encrypted request and response bodies and signing methods beyond section 6.5 need
  separate support.
* SQL, command and other native protocols need appropriate drivers. A credential for an
  unsupported protocol can still be issued and checked by observation where available.
  Some services require manual management.
* A step can use either `each` or `pages`. A nested paginated listing for every item
  needs a different decomposition.
* Procedures cannot persist replacements for connection secrets that rotate on use.
* Permission parameters cannot select a new origin. The owner lists the origins in
  advance, including those used only by the holder.
* Probes use the credential given to the holder. They cannot substitute another form
  or depend on an undeclared, owner-selected test object.
* A baseline is independent of the request and consists of exact entitlement strings.
  Patterns and parameter-dependent inclusion rules are unavailable.
* The description declares one observation level. Use the weakest supported level
  and explain any differences across permissions in `caveats`.
* Steps cannot be shared across procedures. Named expressions can share calculations.
* A holder may be able to delegate further access that survives the grant. Describe
  this in the permission and `caveats`. The checks cannot trace subsequent delegation.
* Concurrent writes can be lost when a service provides no version or conditional
  update mechanism. `retry.from` cannot detect that race on its own.

## 12. Publishing and sharing descriptions

Publish a description at the service's discovery address or in a catalogue.
Keep actual connection values, credentials and test traces private.

### 12.1 By the service itself

Serve the description at `GET {origin}/.well-known/oasi` as `application/json`,
without redirects, with a maximum size of 256 KiB. A document naming an `authority`
uses the exact service URI. A document supplying procedures without an Authority
can use a connection template for a service deployed at different addresses.
A client can [propose the document unchanged](oasi.md#33-finding-the-authority-for-a-service).
The owner still reviews the operations and supplies a connection.

### 12.2 Catalogues

A catalogue lists descriptions and the addresses from which they can be retrieved.

```json
{
  "oasi": "0.0.1-draft",
  "type": "catalogue",
  "name": "Example catalogue",
  "descriptions": [
    {
      "name": "Notes",
      "summary": "Notebooks, notes and scoped API keys.",
      "documentation": "https://notes.example/docs/api",
      "url": "notes.json",
      "service": "https://notes.example",
      "tried": { "against": "Notes 4.2", "on": "2026-12-20", "result": "pass", "observation": "service" }
    }
  ]
}
```

| Member | Required | Meaning |
| --- | --- | --- |
| `name` | yes | The service or product, as people call it. |
| `url` | yes | Where the description is, absolute or relative to the catalogue. |
| `summary` | no | One sentence. |
| `documentation` | no | The API documentation the description was written from. |
| `service` | no | The service URI, when it is the same for everyone. Absent for a product that owners run themselves. |
| `tried` | no | What is known about the description working: `against` (the service and its version), `on` (a date), `result` (`pass` or what failed), `observation` (the level that held). Absent when it was written from documentation and never run. |

A catalogue is found by its address, which an owner or a client is configured with. Entries are
matched by `service` when it is given, and otherwise by words in `name`, `summary` and
`documentation`.

### 12.3 What a source is worth

Apply the same static checks, safety rules, owner review and live acceptance to a
description from any source. A `tried` entry records the outcome for a particular
installation and version. Repeat the checks with the intended configuration before
relying on a description.

Keep the source and reviewed revision together. When a service changes, review and
test the updated description before replacing a connected copy.
