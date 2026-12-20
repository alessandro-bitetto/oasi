# Changelog

## 0.0.1-draft · 20 December 2026

This working draft defines how a client asks for access, how an owner decides and
how the intended holder receives a credential. The protocol and description format
may change incompatibly.

### Protocol and implementation

* [Signed requests and decisions](spec/oasi.md) bind a grant to a request and
  seal its credential to the holder's key. Clients can list open requests, follow
  decisions and request revocation.
* [Grant evidence](spec/oasi.md#43-evidence) records how access was checked, who
  enforces the deadline and what happened when access ended. A credential may
  remain valid after revocation if the service only supports expiry.
* The JavaScript reference implementation includes a client, an Authority, an
  owner console, a command line and a [stdio MCP server](src/node/mcp.js).
  [Notes](examples/notes/) demonstrates a service connected through a description
  and a service acting as its own Authority.
* The [Rust crate](clients/rust/README.md) uses Cargo version `0.0.1`. It builds
  and validates unsigned request payloads for `0.0.1-draft`.
* [Test vectors](spec/vectors/), [example messages](spec/examples/),
  [JSON Schemas](spec/schemas/) and an [independent Python client](clients/python/)
  support interoperability testing.

### Service integration

* [Service descriptions](spec/descriptions.md) define permissions, inputs,
  destinations and procedures for issuing, observing, renewing and removing access.
  Clients can discover descriptions through `/.well-known/oasi` and catalogues,
  then propose them to an Authority.
* The reference engine supports HTTP, SQL and command sessions, pagination,
  session renewal, manual steps and browser consent. Review the
  [driver configuration](spec/descriptions.md#56-drivers) for TLS settings.
* `description check` validates the document. `description show` summarizes what
  the owner needs to review. `description rehearse` and `oasi_description_rehearse`
  run procedures with synthetic responses. `description test` exercises the real
  service and can change its state.

### Evaluation

The [catalogue](catalogue/) contains 14 descriptions tried against local installations
and seven hosted drafts without live tests. The [offline suite](trials/suite/README.md)
reports 999 passing final rehearsals across 333 services. It reports documentation
audits and live acceptance results separately. Rehearsal alone cannot demonstrate
that an integration works on a real account.
