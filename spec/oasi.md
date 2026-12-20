# OASI: Open Agent-Service Integration

Protocol version `0.0.1-draft`

A client asks for a set of permissions on a service. Its signed request names the intended
holder, the resources, the purpose and the duration. The owner decides whether to approve it.
A successful decision carries a credential encrypted for the holder and describes the checks
the Authority performed. The client can follow the decision and revoke the request.

An Authority can be part of the service itself. Alternatively an owner can run a generic
Authority that uses the service's existing API according to a
[service description](descriptions.md). Both accept the same messages. Once access is
granted, the application calls the service through its own API.

This document defines the messages, credentials and HTTP binding. The key words MUST,
MUST NOT, SHOULD and MAY have the meanings defined in RFC 2119.
[Appendix A](#appendix-a-the-smallest-client) walks through the client exchange.
Examples in the text abbreviate some values with `...` or `…`. Use the complete
[example messages](examples/) and [test vectors](vectors/0.0.1-draft.json) for implementation tests.

## 1. Roles

| Role | What it is |
| --- | --- |
| **Service** | A system with an API and its own access controls. A URI identifies the service. |
| **Owner** | The person or organisation authorised to approve access to the resources. |
| **Authority** | The party that answers OASI messages on behalf of the owner for one or more services. Its URL identifies it. |
| **Client** | An application, agent host or tool identified by its signing key. |
| **Subject** | The identity that uses the credential. The request names this identity and supplies its public encryption key. The Subject may run inside the client or elsewhere. |

## 2. Messages

Each protocol message is a signed JSON object. The client sends a `request`, `status`, `revoke`,
`list` or `proposal`. The Authority returns a signed `decision`, `listing` or `receipt` on
success. Discovery documents and HTTP errors are separate, unsigned JSON documents.

### 2.1 Signing

A message uses JWS Compact Serialization (RFC 7515). Its three unpadded base64url parts
encode the protected header, payload and signature, separated by dots. ES256 (RFC 7518,
section 3.4) uses ECDSA with P-256 and SHA-256. The signature is exactly 64 bytes, the
concatenation of the 32-byte R and S values. DER encoding is invalid here.

The protected header of a **client** message contains the client's public key.

```json
{ "alg": "ES256", "typ": "oasi+jws", "jwk": { "kty": "EC", "crv": "P-256", "x": "...", "y": "..." } }
```

The protected header of an **Authority** message identifies its key by thumbprint.

```json
{ "alg": "ES256", "typ": "oasi+jws", "kid": "nP7bA3…" }
```

`kid` is the RFC 7638 SHA-256 thumbprint, encoded as 43 unpadded base64url characters.
Compute it over only `crv`, `kty`, `x` and `y` in that order. The thumbprint of the client
key also serves as its identifier in displays and logs.

Receivers apply the following rules.

1. Compare `alg` and `typ` as exact text. A receiver MUST reject any other value.
2. A public `jwk` carries `kty`, `crv`, `x` and `y`. A receiver MUST validate the point
   on P-256, MUST reject any key containing `d` and ignores additional members. The `x` and `y`
   coordinates are each 32 bytes encoded as 43 unpadded base64url characters with zero
   spare bits. A receiver MUST reject any other length or encoding so that one key has
   exactly one thumbprint. This applies to every public key, including `subject.key`.
3. A receiver MUST reject a header containing `crit`. It ignores unknown header members.
4. An Authority MUST reject a header containing `kid` or missing `jwk`. It verifies the
   signature with `jwk`. The signing key identifies the client for all subsequent actions
   on the request. The Authority may restrict which clients it accepts (`not_allowed`).
5. A client MUST reject a header containing `jwk` or missing `kid`. It verifies the signature
   only with the key whose thumbprint matches `kid` in the Authority's metadata (section 3.2).
6. The payload is a UTF-8 JSON object. Senders can choose member order and whitespace.
   Verify the original bytes without reserialising the JSON. A receiver MUST reject invalid
   UTF-8 and duplicate member names in any object at any depth. Apply the same rules to
   protected headers, opened credentials, metadata, service descriptions and error bodies.
7. Base64url always uses the alphabet in RFC 4648 section 5, with no padding and zero
   spare bits. A receiver MUST reject any other encoding of a signed or sealed part.
8. A whole number is a JSON number with an integer value. Senders write it without a
   fraction or exponent.

### 2.2 The hash of a message

The message hash is the unpadded base64url encoding of the SHA-256 digest of the JWS
signing input. Hash the ASCII bytes of the first part, a dot and the second part.
The result has 43 characters.

The signature itself is excluded. Signing the same encoded header and payload again can
produce a different signature while preserving the hash. Changing whitespace or key order
can change the hash. Keep the compact text to retry a request safely (section 4.1).

### 2.3 Common members

| Member | In | Meaning |
| --- | --- | --- |
| `oasi` | all | The text `0.0.1-draft`. A receiver that does not speak this version answers `unsupported_version`. |
| `type` | all | A client sends `request`, `status`, `revoke`, `list` or `proposal`. An Authority sends `decision`, `listing` or `receipt`. |
| `id` | all | 16 to 128 characters from `A-Z a-z 0-9 _ -`. The author chooses it with at least 128 bits of randomness. |
| `time` | all | Creation time in whole, nonnegative seconds since 1970-01-01T00:00:00Z. |
| `authority` | all | The exact Authority URL from the metadata, without a trailing slash. |
| `reply_to` | answers | The `id` of the client message being answered. |

1. Compare `authority` literally without normalisation. An Authority answers `wrong_authority`
   on a mismatch. A client MUST reject an answer naming a different URL from the one it asked.
2. An Authority MUST reject a message more than 300 seconds ahead of or behind its own clock
   with `invalid_message`. It recognises previously recorded requests and proposals before
   checking the time, so that a retry can succeed after this window (section 4.1).
3. A client MUST check that `reply_to` equals the `id` it sent. Use a fresh `id` for each new
   question, including every poll. The client need not compare the answer's `time` with its
   own clock. When retransmitting the original message, a previously issued answer can still
   match its `id`. Use a new `status` message to establish the current decision.
4. Receivers MUST ignore unknown message members except inside entries of `permissions`,
   where they reject them (`invalid_message` at an Authority). Operational descriptions
   have their own validation rules in [section 1](descriptions.md#1-the-document).
5. An Authority returns the first applicable failure. Check the signature and header
   (`invalid_message`), then `oasi` (`unsupported_version` even when absent), the common
   member types and syntax (`invalid_message`), the Authority URL (`wrong_authority`) and
   the time (`invalid_message`, subject to the retry rule). Check the type-specific shape
   (`invalid_message`) before deciding whether the operation can be served (section 3.1).

### 2.4 Sealing

A credential uses JWE Compact Serialization (RFC 7516) with five dot-separated parts.
The sender seals it to the Subject's public key and uses exactly this protected header.

```json
{ "alg": "ECDH-ES", "enc": "A256GCM", "typ": "oasi+jwe", "epk": { "kty": "EC", "crv": "P-256", "x": "...", "y": "..." } }
```

* `epk` is a P-256 key the sender makes for this one sealing.
* The second part is empty. Direct key agreement supplies the content key.
* The shared secret Z is the 32-byte x coordinate of the ECDH result for the ephemeral key
  and the Subject's key.
* Derive the content key with one round of the Concat KDF in RFC 7518 section 4.6.
  Each number below is a four-byte big-endian hexadecimal value.

  ```
  content key = SHA-256( 00000001 || Z || 00000007 || "A256GCM" || 00000000 || 00000000 || 00000100 )
  ```

  The two zero fields are the lengths of `apu` and `apv`, which are empty. The last field is the
  key length in bits.
* The content is encrypted with AES-256-GCM. The nonce (third part) is 96 random bits. The
  additional authenticated data is the ASCII text of the first part. The tag (fifth part) is 128
  bits.
* The plaintext is the credential (section 6) as UTF-8 JSON.

A sender MUST NOT put `apu`, `apv`, `zip` or `crit` in the header. Whoever opens it MUST refuse
a header in which `alg`, `enc` or `typ` is missing or is another text, a header with `apu`, `apv`,
`zip` or `crit`, a second part that is not empty, and an `epk` that is not a point of P-256 or
has a member `d`. It ignores header members it does not know.

The Subject needs its private key to open the sealed credential. The rest of the signed
message, including the purpose, service and permissions, remains readable in transit.

## 3. HTTP binding

An Authority URL MUST use `https`. Loopback addresses (`127.0.0.0/8`, `::1`, `localhost`
and names ending in `.localhost`) may also use `http`. The URL can include a path.
It has no query, fragment or trailing slash.

| Request | Successful response |
| --- | --- |
| `GET {authority}` | `200`, `application/json`. Authority metadata (section 3.2). |
| `GET` of a `description` URL from metadata | `200`, `application/json`. Public service description (section 3.4). |
| `POST {authority}` with `Content-Type: application/jose` and one compact signed message | `200`, `application/jose`. One compact signed answer. |
| `GET {origin}/.well-known/oasi` | `200`, `application/json` when the service publishes a discovery document (section 3.3). |

Use the description URL from metadata. A client MUST NOT follow redirects from an
Authority. Its HTTP timeout MUST exceed the requested `wait` (section 5.1).
An Authority MAY reject messages larger than 256 KiB.

Compare media types case-insensitively, ignoring parameters. Ignore only space, tab,
carriage return and line feed around the compact text. A POST succeeds only with status
`200` and media type `application/jose`. Treat any other media type on `200` as a failed
exchange and any other status as an error, even if its body is unreadable (section 3.1).

Every Authority offers this HTTP binding. Other transports can also carry signed messages.
They must preserve the compact text and the checks in section 2.

### 3.1 Errors

An HTTP error has status 400 or above and a JSON body like this one.

```json
{ "error": "invalid_request", "message": "permission notes.read needs parameter \"notebook\": Notebook id, for example ops" }
```

A client bases its response on `error` alone. The HTTP status and human-readable `message`
can help diagnose the problem. An unrecognised code means the operation failed.

Errors are unsigned. A client MUST NOT treat an error as a decision.
In particular, `unknown_request` provides no evidence that access ended.

| Code | Status | Meaning |
| --- | --- | --- |
| `invalid_message` | 400, 413, 415 | Invalid signature, header, message shape, member type or time, excessive size or wrong content type. |
| `unsupported_version` | 400 | Another `oasi` version. |
| `wrong_authority` | 400 | The message names another Authority. |
| `unknown_service` | 404 | The Authority does not answer for that service. |
| `invalid_request` | 400 | A well-formed request violates the description's permission, parameter, duration or combination rules. |
| `not_allowed` | 403 | The Authority does not take requests from this client key. |
| `unknown_request` | 404 | No such request or proposal for this client. The same answer is given for an id that belongs to another client. |
| `conflict` | 409 | The `id` is already used by a different request or proposal. |
| `unsupported` | 501 | The Authority does not offer this, for example proposals. |
| `not_found` | 404 | Nothing is served at this path or for this method. |
| `internal` | 500 | The Authority failed. Trying again later may work. |

For example, a zero `ttl`, a non-text parameter or a duplicate permission produces
`invalid_message`. A positive `ttl` exceeding a particular service's maximum produces
`invalid_request`.

### 3.2 Authority metadata

```json
{
  "oasi": "0.0.1-draft",
  "type": "authority",
  "authority": "https://authority.example",
  "name": "Example Authority",
  "keys": [{ "kty": "EC", "crv": "P-256", "x": "...", "y": "...", "use": "sig", "kid": "nP7bA3…" }],
  "services": [
    { "service": "https://notes.example", "name": "Notes", "description": "https://authority.example/services/https%3A%2F%2Fnotes.example" }
  ],
  "proposals": true
}
```

| Member | Meaning |
| --- | --- |
| `authority` | The URL of this Authority. A client MUST check that it is exactly the URL it read the metadata from. |
| `name` | Name shown to people. |
| `keys` | One or more public keys this Authority signs with. Each has `kid`, its thumbprint. |
| `services` | Each entry has a `service` URI for the request, a display `name` and a `description` URL. |
| `proposals` | Whether the Authority takes descriptions of services it does not know (section 8). |

A client MUST check `oasi`, `type` and `authority` before it uses the metadata. It MUST also
work out the thumbprint of each listed key and refuse the whole metadata when a `kid` is not the
thumbprint of its key.

The Authority URL is the trust anchor. The client learns the signing keys from metadata
retrieved over TLS, with the loopback exception in section 3. No separate key pin is required.
For an unknown `kid`, refresh the metadata once for that answer and reject the answer if the
key is still absent. An Authority publishes a new key before using it. It may retire the
previous key immediately since clients verify answers when they arrive.

### 3.3 Finding the Authority for a service

For a service with an HTTP origin, read `GET {origin}/.well-known/oasi` over HTTPS,
subject to the loopback exception. The origin consists of the scheme, host and port.
Follow no redirects. Check `oasi`, `type` and the exact `service` URI before using the
document. Section 12.1 of [service descriptions](descriptions.md#121-by-the-service-itself)
defines one exception for a service deployed at different addresses by different owners.

1. **The document names an Authority.** Its `service` must be the literal service URI.
   Read the named Authority's metadata. The metadata MUST list the service.
   Otherwise discard the document and proceed to case 3.
2. **The document has `connection` and `procedures` without `authority`.** Use an Authority
   configured by the owner. If it does not yet know the service, propose the document
   unchanged, preserving its JSON value and supplying the document URL as `source`
   (section 8). In this case only, `service` MAY be a template such as `{connection.origin}`.
   The address from which the document was retrieved ties it to the service.
3. **No usable document is available.** Use a configured Authority. For an unknown service,
   look for a [catalogue entry](descriptions.md#12-publishing-and-sharing-descriptions)
   or write a description and propose it.

When both discovery and local configuration identify an Authority, the client's owner
chooses which to use. Discovery MUST NOT silently override the owner's configuration.

### 3.4 What a client is told about a service

The Authority serves a public description for each service. This is the client's
vocabulary for constructing a request. A generic Authority omits connection settings,
administrative procedures and other operational details from this response.

```json
{
  "oasi": "0.0.1-draft",
  "type": "service",
  "service": "https://notes.example",
  "name": "Notes",
  "summary": "Notebooks, notes and scoped API keys.",
  "documentation": "https://notes.example/docs/api",
  "permissions": [
    {
      "id": "notes.read",
      "description": "Read every note of one notebook.",
      "parameters": { "notebook": { "description": "Notebook id, for example ops", "pattern": "[a-z0-9-]{1,40}" } }
    }
  ],
  "rules": [{ "message": "One request can name one notebook only: ask once for each notebook." }],
  "limits": { "max_ttl": 86400 },
  "guarantees": { "expiry": "service", "observation": "service" },
  "caveats": ["A key can always read the profile of its own account."],
  "credential": { "type": "http", "origins": ["https://notes.example"] }
}
```

| Member | Meaning |
| --- | --- |
| `service` | The URI that names the service. |
| `name`, `summary`, `documentation` | Display name, purpose and URL of the service's API documentation. |
| `authority` | The Authority to ask when a discovery document names one. |
| `permissions` | Each has an `id`, a `description` and optional named text `parameters` that select resources. Each parameter has a `description`. It MAY have a whole-value ECMAScript `pattern`, allowed `values`, `optional`, `max_length` (default 256 Unicode code points) and an `example`. |
| `rules` | Messages explaining combinations that produce `invalid_request`. |
| `limits` | Optional `min_ttl` and `max_ttl` in seconds. `settle` gives the time in seconds needed for access changes to propagate. |
| `guarantees` | `expiry` and `observation` use the values in section 4.3. `removal` identifies how access can end early. `immediate` is the default, `expiry` requires waiting for the deadline, and `owner` requires manual action. `backstop` gives the maximum delay in seconds after `expires` until the service itself ends access when the Authority or owner normally handles expiry. |
| `caveats` | Limitations of the service's access controls that the owner should review. |
| `credential` | Public details of the credential, including `type` (section 6), `origins` when known and an optional usage `summary`. For `set`, `credentials` describes each member. |

Select only permissions from this document. Read the descriptions and caveats before
asking for access. Use `documentation` to learn how to call the service once access is granted.

A `pattern` SHOULD use portable syntax such as literals, character classes, groups,
alternation and counted repetition.

## 4. Asking for access

### 4.1 Request

```json
{
  "oasi": "0.0.1-draft",
  "type": "request",
  "id": "pZ0s1mE8rT7uQx3vB4nKdw",
  "time": 1797768000,
  "authority": "https://authority.example",
  "service": "https://notes.example",
  "subject": { "name": "ops-digest", "key": { "kty": "EC", "crv": "P-256", "x": "...", "y": "..." } },
  "permissions": [{ "id": "notes.read", "parameters": { "notebook": "ops" } }],
  "purpose": "Summarise the open operations notes for the Monday report",
  "ttl": 3600,
  "client": { "name": "Example Agent Host" }
}
```

| Member | Required | Meaning |
| --- | --- | --- |
| `service` | yes | The service URI, exactly as the Authority lists it. |
| `subject.name` | yes | A name for the holder, shown to the owner and recorded for audit. Use 1 to 200 characters including at least one outside Unicode `White_Space`. |
| `subject.key` | yes | Public P-256 JWK (`kty`, `crv`, `x`, `y`) used to seal the credential. Before seeking approval, the Authority MUST validate the curve point and MUST reject any key containing `d`. The Subject SHOULD reserve this key for opening credentials. |
| `permissions` | yes | One or more entries `{ "id": ..., "parameters": { ... } }` from the service description. Parameter values are text. `parameters` may be left out when empty. An entry has no other member. The same permission with the same parameters MUST NOT appear twice. |
| `purpose` | yes | Why access is needed. Use 1 to 2000 characters including at least one outside Unicode `White_Space`. |
| `ttl` | yes | Requested duration in whole seconds, at least 1, starting when the access is granted. |
| `client.name` | no | The software that asks, for the owner. Text of at most 200 characters. |

Count text lengths in Unicode code points. Parameter values exclude ASCII controls
(U+0000 through U+001F and U+007F). Before asking the owner, the Authority validates
the permission names, parameters, combinations and duration against the service
description. It returns `invalid_request` with a corrective message for a mismatch.

The owner approves or refuses the entire permission set. The owner MAY shorten the
duration. The answer is the current decision (section 4.2), usually `pending`.

**Retries.** Retain the compact request and its hash. If a response is lost, resend the
same compact request. While the Authority holds the record, it handles the retry as follows.

* The same `id` and hash (section 2.2) return the current decision without repeating
  the approval or installation.
* Reusing the `id` with a different hash or for another kind of record returns `conflict`,
  regardless of who sent the message.

These rules also apply to proposals, which return receipts. The Authority need not retain
the IDs of other message types.

### 4.2 Decision

A `decision` answers a request or a subsequent question about it. Here a poll returns a grant.

```json
{
  "oasi": "0.0.1-draft",
  "type": "decision",
  "id": "c1kq0V3yW2hT9aLmN8sRfA",
  "time": 1797768042,
  "authority": "https://authority.example",
  "reply_to": "Tn5wK8yB2cF6hJ9mP3qRsA",
  "request": "pZ0s1mE8rT7uQx3vB4nKdw",
  "request_hash": "9y0…",
  "status": "granted",
  "grant": {
    "permissions": [{ "id": "notes.read", "parameters": { "notebook": "ops" } }],
    "expires": 1797771642,
    "credential": "eyJhbGciOiJFQ0RILUVTIi…",
    "evidence": { "observation": "service", "expiry": "service", "entitlements": ["notes:read:ops"], "probes": 2, "checked": 1797768042 }
  }
}
```

Each decision is a new message with its own `id` and `time`. `request` and `request_hash` bind
it to one exact request, `reply_to` to one exact question.

| `status` | Meaning | Final |
| --- | --- | --- |
| `pending` | Waiting for the owner, or being installed. | no |
| `granted` | The access exists. `grant` carries the sealed credential. | no |
| `denied` | The request was refused before installation. | yes |
| `failed` | Installation or verification failed. Cleanup may still be in progress (section 5.2). | yes |
| `revoked` | The client, owner or Authority closed a pending or granted request. | yes |
| `expired` | The approved time elapsed. Check `grant.evidence.removed` for the outcome at the service. | yes |

A final status never changes. `reason` MAY explain a status in words.

A `pending` decision always carries the six-digit `approval.code` (section 4.4).
If the Authority has an approval page, `approval.url` gives its address.

`grant` is present when the status is `granted`, and when it is `revoked` or `expired` after
having been granted. It is absent otherwise.

| Member of `grant` | Meaning |
| --- | --- |
| `permissions` | Exactly the requested permissions. |
| `expires` | Grant deadline in whole seconds since 1970, bounded by the grant time plus the requested `ttl`. The issuance time is implicit, so a client can check only the upper bound in item 9 below. |
| `credential` | Sealed credential (section 2.4), present only while `granted`. |
| `credential_expires` | Present while `granted` if the current credential expires before the grant (section 5.4). |
| `evidence` | How the Authority knows what the access can do (section 4.3). |

A client MUST reject a decision that fails any applicable check below.

1. Verify the signature with a listed Authority key identified by `kid` (sections 2.1 and 3.2).
2. Check `oasi` and require `type` to be `decision`.
3. Match `authority` to the URL the client asked.
4. Match `reply_to` to the `id` of the message being answered.
5. Match `request` and `request_hash` to the original request's ID and hash.
6. Require one of the six statuses above.
7. For `pending`, require six decimal digits in `approval.code`.
8. For `granted`, require a sealed `grant.credential` and exact equality of the requested and
   granted permissions. Compare entries by `id` and `parameters`, ignoring entry order and
   parameter member order. Omitted `parameters` means an empty object.
9. For `granted`, require `grant.expires` to be a whole number at most equal to the decision's
   `time` plus the requested `ttl`. Require valid `observation` and `expiry` in `grant.evidence`
   (section 4.3).
10. Reject `grant` on `pending`, `denied` and `failed`. Reject `grant.credential` on every
    status other than `granted`.

### 4.3 Evidence

The Authority reports how it checked the installed access and who must end it.
These statements describe what the Authority verified at the time of the check.

| Member | Values | Meaning |
| --- | --- | --- |
| `observation` | `service` | The Authority compared the service's reported entitlements with the expected access, allowing the declared baseline (see [section 7](descriptions.md#7-checking-what-was-really-given)). |
| | `probes` | Calls using the credential produced the expected results for the tested permissions and resources. Unprobed operations remain unverified. |
| | `none` | The Authority makes no claim to have independently verified the scope of access. |
| `expiry` | `service` | The service enforces the deadline itself. |
| | `authority` | The Authority must remove access at the deadline. |
| | `owner` | The owner must remove access by hand when the Authority asks. The Authority checks the outcome as described by the service. |
| `entitlements` | sorted list of text | Entitlements the service reported, expressed in the service description's vocabulary. |
| `probes` | whole number | Number of probes performed. All returned the expected result. |
| `checked` | seconds since 1970 | Most recent check time, initially at grant and updated on subsequent checks (section 5.5). |
| `removed` | `service` | Removal at the service succeeded or the access ended there. This can rely on owner confirmation for a manual procedure. |
| | `unconfirmed` | Removal failed, is taking time or awaits owner action. See `reason`. The Authority continues removal (section 5.2). |
| | `expiry` | The service cannot revoke early. The credential may still work until `expires`. |

`observation` and `expiry` are always present. If both observation and probes succeeded,
`service` is the stronger result. A description may cap the reported level (see
[section 8](descriptions.md#8-guarantees)).

An Authority MUST NOT return `granted` after a failed check. It removes what it created
and returns `failed` with a `reason` explaining the mismatch.

### 4.4 Verification code

Some requests are approved by a person on a page. That person must be able to tell the request
their own client just made from a similar one made by somebody else.

On recording a request, the Authority draws a six-digit decimal verification code
uniformly at random. The code stays the same while the request is pending and is carried in
every `pending` decision as `approval.code`. Decisions are signed, so the code reaches the client
unchanged.

* An approval screen MUST show the code next to the request, with the Subject's name, the
  purpose, and the thumbprint of the client key.
* A client that sends a person to approve MUST show the code it received.
* The person approves only when the two codes are equal.

The requester cannot select the code in advance. A match helps the owner identify the
request and conveys no authority on its own. An Authority SHOULD limit pending requests
per client key and network address.

## 5. Following and ending a request

The messages of this section are accepted only from the key that signed the request, and only
with a fresh `time` (section 2.3).

### 5.1 Status

```json
{ "oasi": "0.0.1-draft", "type": "status", "id": "Tn5wK8yB2cF6hJ9mP3qRsA", "time": 1797768042, "authority": "https://authority.example", "request": "pZ0s1mE8rT7uQx3vB4nKdw", "wait": 20 }
```

Name exactly one of `request` or `proposal`. The former returns the current decision,
the latter the current receipt (section 8). Naming both or neither is `invalid_message`.

`wait` is optional. It must be a nonnegative whole number of seconds or the Authority
returns `invalid_message`. Values above 30 count as 30. The Authority MAY hold a pending
answer for up to that interval and responds as soon as the state changes.

An Authority SHOULD keep the record of a closed request for at least 24 hours, so that its client
can read the final decision. After that it MAY forget it and answer `unknown_request`.

### 5.2 Revoke

```json
{ "oasi": "0.0.1-draft", "type": "revoke", "id": "Xb7dG1jL4nQ8sV2yC5fHkw", "time": 1797768900, "authority": "https://authority.example", "request": "pZ0s1mE8rT7uQx3vB4nKdw" }
```

A client SHOULD revoke as soon as its work is complete. An owner can also revoke at
the Authority. The next decision reflects the outcome.

| Previous state | Result of revocation |
| --- | --- |
| `pending` | Close the request as `revoked` without a `grant`. A later approval cannot install access. |
| `granted` | Return `revoked` and retain the grant details without the credential. Report the removal outcome in `grant.evidence.removed`. |
| Any final state | Return the existing decision with the same final state. |

Closing a request stops further delivery of the credential. A copy already issued may
still work. With `removal: expiry`, the service cannot invalidate the credential early.
The Authority reports `removed: expiry` to indicate that access can last until the deadline.

For slow, failed or manual removal, report `removed: unconfirmed`. The Authority MUST keep
trying until removal is confirmed. Leave the original explanation in `reason` during retries.
Once confirmed, change `removed` to its final value and remove the explanation of the
outstanding removal. A later `status` reports this change. The final status and the
other details of the decision remain fixed.

A failed installation can also leave an identity, key or rule behind. Attempt cleanup
before replying `failed`. If cleanup fails, the Authority MUST retain the saved state
and keep trying. The decision has no `grant`, so `reason` indicates outstanding cleanup
until it succeeds.

### 5.3 List

A `list` message lets the client recover the IDs of open requests.

```json
{ "oasi": "0.0.1-draft", "type": "list", "id": "…", "time": 1797768950, "authority": "https://authority.example" }
```

The Authority answers with a `listing`.

```json
{
  "oasi": "0.0.1-draft",
  "type": "listing",
  "id": "…",
  "time": 1797768950,
  "authority": "https://authority.example",
  "reply_to": "…",
  "requests": [
    { "request": "pZ0s1mE8rT7uQx3vB4nKdw", "request_hash": "9y0…", "service": "https://notes.example", "status": "granted", "subject": "ops-digest", "expires": 1797771642 }
  ]
}
```

`requests` has one entry for every request signed by this client key whose status is `pending`
or `granted`. `subject` is the Subject's name. `expires` is present when granted.

With the id and its signing key, a client can follow or revoke a request it had forgotten. To
open the credential it still needs the Subject's private key.

For a listing, check the signature, `oasi`, `type`, `authority`
and `reply_to`. Every entry has `request`, `request_hash`, `service`, `status` and `subject`, its
status is `pending` or `granted`, and a granted entry has `expires`, a whole number.

### 5.4 Credentials shorter than the grant

Many services issue credentials that live minutes while the approved access lasts hours. The
decision then carries `grant.credential_expires`, earlier than `grant.expires`.

Send `status` near the credential deadline. An Authority MUST replace the credential
when a poll falls within the last fifth of its lifetime, capped at 300 seconds, and MAY
do so earlier. Measure lifetime from the `time` of the first decision carrying the
credential to `credential_expires`. A client that missed that decision can count from
the first one it saw, which gives a slightly later polling time.

The same grant then carries a new sealed credential without a new approval.
A changed `credential_expires`, including its disappearance when the replacement lasts
through the grant, signals the change. A client MUST NOT assume that the old credential
still works. If replacement fails, the Authority revokes the grant and supplies a `reason`.

### 5.5 Grants are looked at again

An Authority SHOULD periodically read back the effective access of active grants.
If the service reports excess or missing access, revoke the grant and describe the
difference in `reason`. A successful check updates `evidence.checked`. A failed read
does not establish that the scope changed. If the check requires a credential that
has expired, wait for the next renewal to check again. An audit alone does not
trigger issuance.

## 6. Credentials

The Subject opens a sealed credential to obtain a JSON object with a `type`.
That type describes how to authenticate to the service. The application chooses the calls.

```json
{ "type": "http", "origins": ["https://notes.example"], "headers": { "authorization": "Bearer nk_example_not_a_real_key" } }
```

| `type` | Members | How it is used |
| --- | --- | --- |
| `http` | `origins` (list of origins, at least one), `headers` and `query` (objects of text) | The headers and query parameters are added to each HTTP request sent to one of the origins. Covers bearer tokens, API keys and basic authentication. |
| `sigv4` | `access_key_id`, `secret_access_key`, `session_token` (optional), `region`, `service`, `origins` (optional) | Each HTTP request is signed with Signature Version 4, the scheme of S3 compatible storage and of other APIs. |
| `url` | `url` | One connection URL with the secret inside, as databases and message brokers take them. |
| `values` | `values` (an object of named text values) | Anything else, for example a private key. `summary` says how the values are used. |
| `set` | `credentials` | Two to eight credentials for the same grant, for example an HTTP credential and a database connection URL. |

Reject the entire `set` if the number of credentials is out of range, if any member
is not an object or if an origin occurs in multiple members. Ignore nested sets and any
`expires` on individual members. Use the other members independently. Rule 4 below also
applies to unknown member types.

A credential MAY also include these fields.

* `expires` is the earlier credential deadline in seconds since 1970 (section 5.4).
  For a `set`, this is a property of the whole set.
* `summary` describes how to use the credential.
* `ca` on `http`, `sigv4` or `url` supplies additional trusted certificate authorities in
  PEM format for this credential's destinations only. Keep the holder's existing trust
  roots. For a `url`, pass `ca` to the connection driver only for the host and port in
  the URL, using the actual connection port when the URL omits it.

An origin is a scheme, a host and a port, written `https://host` or `https://host:8443`, with no
path. Two origins are equal when scheme and host are equal without regard to case and the ports
are equal, where a missing port is the default of the scheme.

Holders MUST apply these rules.

1. Attach `http` credentials and origin-restricted `sigv4` credentials only at their
   listed origins. Refuse to send requests to other origins, even unauthenticated.
   For a `set`, select the single member whose origins include the destination.
2. The headers and query parameters of the credential replace any of the same name that the
   caller set. Header names are compared without regard to case, query names exactly.
3. Redirects are not followed with the credential attached. A redirect is returned to the caller
   as the answer.
4. A holder that does not know a `type` does not guess. It hands the object to the application.
5. The opened credential is kept out of model context, logs and messages, and is not kept after
   `grant.expires`.

## 7. What an Authority guarantees

1. The owner approves the exact request before the Authority installs access.
2. The grant contains only requested permissions permitted by the service description.
   Review its baseline, caveats and observation level to understand what else may be
   available through the service's own access controls.
3. The Authority seals the credential to the Subject's key. After the grant ends,
   subsequent decisions omit it.
4. The Authority enforces the deadline and early revocation according to the advertised
   `expiry` and `removal` mechanisms. It reports unconfirmed removal and retries failed
   cleanup, including cleanup after a failed installation (section 5.2).
5. `evidence` accurately describes the checks performed.
6. Only the original signing key can issue client messages to follow, list or revoke
   its requests.

How an Authority keeps these promises for a service that does not speak OASI is defined in
[service descriptions](descriptions.md). A service that is its own Authority keeps them inside
its own access control and needs no description beyond section 3.4.

## 8. Proposing a service description

When the Authority accepts proposals, a client MAY submit a description of a service
the Authority does not yet know. The owner reviews the proposed operations and supplies
the connection separately. Accepting a proposal makes a service available for requests.
A grant still requires a separate request and approval.

```json
{
  "oasi": "0.0.1-draft",
  "type": "proposal",
  "id": "Wn4rC6tY1uE9oP3sD7fGhQ",
  "time": 1797768000,
  "authority": "https://authority.example",
  "description": { "oasi": "0.0.1-draft", "type": "service", "…": "…" },
  "test": { "parameters": { "notebook": "ops" }, "outside": { "notebook": "finance" } },
  "note": "Written from https://notes.example/docs/api on 2026-12-20."
}
```

| Member | Required | Meaning |
| --- | --- | --- |
| `description` | yes | A complete [service description](descriptions.md), with `connection` and `procedures`. |
| `test` | no | Suggested resources for live acceptance. `parameters` gives an existing resource for each parameter. `outside` gives another resource of the same kind for checking scope boundaries. |
| `source` | no | The `http` or `https` URL of the published document, up to 2048 characters, if the proposer retrieved it from a service or catalogue. |
| `note` | no | Up to 2000 characters of context for the owner. |

The proposer supplies `source`. An Authority MAY fetch it to compare the published
document with the proposal. It MUST NOT skip checks based on provenance, including
publication by the service itself.

The answer is a `receipt`. Poll with `status` naming the `proposal` to get a new receipt.

```json
{
  "oasi": "0.0.1-draft",
  "type": "receipt",
  "id": "…",
  "time": 1797768300,
  "authority": "https://authority.example",
  "reply_to": "Wn4rC6tY1uE9oP3sD7fGhQ",
  "proposal": "Wn4rC6tY1uE9oP3sD7fGhQ",
  "proposal_hash": "…",
  "status": "rejected",
  "reason": "2 of 11 checks failed",
  "checks": [
    { "name": "grant notes.read", "ok": true, "detail": "observed by service" },
    { "name": "notices notes.write given on top of notes.read", "ok": false, "detail": "the extra permission went unnoticed: observation or probes do not cover it" }
  ]
}
```

The receipt status is `pending`, `accepted` or `rejected`. If present, `checks` lists the
[acceptance test](descriptions.md#10-acceptance-test) results. Each has `name` and `ok`
and MAY have `detail` and `skipped`. Review skipped checks separately. A corrected
proposal requires a fresh `id`. An accepted receipt identifies the `service` and the
`observation` level. Verify the receipt as for a decision, substituting `proposal` and
`proposal_hash` for `request` and `request_hash`.

The following rules apply to proposals.

1. A proposal never changes a service the Authority already answers for, unless the owner says so.
2. A description is accepted only after the owner connected the service and the acceptance test
   passed at the owner's account. The owner sees which account rights the description asks for
   before giving them.
3. Connection values are given by the owner to the Authority. They never appear in a proposal, a
   receipt or any other message.
4. The proposer learns nothing about the owner's account beyond the names and results of the
   checks.

## 9. Security considerations

**Separate keys and secrets.** Requests contain public keys and readable descriptions of
the requested access. Keep secrets out of the purpose, names and parameters. A client
SHOULD keep Subject private keys and opened credentials outside model context. Attach
credentials in host code under section 6. A service response can itself contain sensitive
data, so review what the host returns to the application or model.

**Check the approval.** Verify the signed decision against the original request hash.
A person approving a request compares the code, client thumbprint, intended holder,
permission set, resources, duration and purpose. The code helps distinguish similar
requests and does not authenticate the owner.

**Check freshness.** A new question uses a fresh ID. The Authority accepts client
messages within 300 seconds of its clock, except for retries of known requests and
proposals. A captured signed request can be sent again but the credential remains
sealed to the original Subject. Use `status` for a fresh answer and observe the grant
deadline even when a cached decision still says `granted`.

**Protect the Authority.** Its URL establishes trust in its keys. Protect the network
path to that URL and keep the signing keys, owner connection and saved grant state
under owner control. A compromised Authority can use whatever privileges its connection
has at the service.

**Review descriptions as untrusted instructions.** They can direct administrative
operations using the owner's credentials. Inspect the destinations, procedures,
permissions and cleanup before supplying a minimally privileged connection. Use a
disposable account for live acceptance. The [safety rules](descriptions.md#9-safety-rules)
and [acceptance test](descriptions.md#10-acceptance-test) cover specific checks.
They cannot establish safety for all resources, inputs and service configurations.

**Limit disclosure.** Unknown IDs and IDs belonging to another client receive the same
`unknown_request` error for follow-up operations. Choose unpredictable IDs to avoid
collisions and guessing. Errors are unsigned and cannot prove that access exists or
has ended.

## 10. Versions

`oasi` identifies the wire version. There is no version negotiation. An Authority
answers `unsupported_version` for an unknown or missing version. A client rejects an
answer for a version it does not support. Drafts may change incompatibly.

## Appendix A. The smallest client

1. Keep a P-256 signing key for the client and a separate P-256 encryption key per Subject.
2. Select the Authority (section 3.3), read its metadata and verify the URL, version,
   type and every listed key thumbprint (section 3.2).
3. Read the service description from its listed URL and select permissions and parameters.
4. Sign and retain the `request`. POST it, then verify the decision (section 4.2).
   For a lost response, retry with identical bytes (section 4.1).
5. While `pending`, show `approval.code` and any `approval.url`. Poll with fresh `status`
   messages and a `wait` shorter than the HTTP timeout. Verify every decision.
6. For `granted`, check the deadline and evidence. Open `grant.credential` with the
   Subject's private key (section 2.4) and apply section 6. Poll again before
   `credential_expires` when present.
7. Revoke when finished, including when abandoning a pending request. If the request ID
   was lost, recover it with `list` (section 5.3). Follow any unconfirmed removal.

Throughout the exchange, refuse redirects, refresh unknown signing keys once and
handle unsigned errors according to section 3.1.

## Appendix B. Test vectors

[`vectors/0.0.1-draft.json`](vectors/0.0.1-draft.json) contains public test material.
Never use the supplied private keys in a deployment.

| Fields | Contents |
| --- | --- |
| `keys`, `thumbprints` | Three key pairs and the corresponding public key thumbprints. |
| `request`, `request_not_ascii` | Signed requests with `payload`, `compact` and `hash`. |
| `status`, `revoke` | Follow-up client messages. |
| `pending`, `decision`, `revoked` | Authority answers signed using `kid`. |
| `credential`, `sealing` | Credential, ephemeral key, nonce, Z, content key, protected header and sealed result. |
| `error` | Example unsigned error. |
| `refuse` | Invalid inputs. `name` describes the case, `as` identifies the expected message kind and `reason` gives the rejection category. |

Rejection categories include `signature`, `unknown_key`, `key_carried` (an Authority
message supplying its own key), `key_named` (a client message naming its key) and
`encoding` (noncanonical base64url, even if the signature verifies).

Verify each supplied signature. Signing again may produce a different signature.
To reproduce `sealing.sealed`, use the exact bytes of `sealing.plaintext` and
`sealing.protected_header` with the supplied ephemeral key and nonce. The fixture
fixes these inputs for comparison. Real sealings use fresh randomness.
