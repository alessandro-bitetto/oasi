# OASI changelog

## Unreleased

## draft-01 · 2026-12-19

First public draft. The protocol, schemas, Rust workspace, local host, [activity instructions](instructions/manifest.json) and conformance suite share the tag `draft-01`.

- [Service discovery and access](specification/draft-01.md) bind each revision to a method and its exact native permissions. Optional preparation resolves missing choices before access review.
- [Provider authentication](specification/draft-01.md#provider-authentication) accepts five explicit mechanisms. A plan with a missing or unsupported mechanism stops before approval. The [local Authority](examples/local/README.md#optional-live-build-read) can perform one verified HTTPS or SFTP metadata read per build grant.
- [Provisioning plans](specification/provider-access.md) cover review, installation, verification and removal. [Trust records](specification/trust.md) keep owner mandates and individual admissions separate.
- The [conformance suite](conformance/README.md) includes synthetic exchanges, negative fixtures, two independent decision hosts and 512 simulated tasks. The [paper](paper/README.md) includes reproducible experiments on the decision sequence and the limits of verification.

The release identifier is `draft-01`. The unpublished Rust packages encode it as `1.0.0-draft-01` for Cargo, which requires a numeric version core. This is a working draft with no stable API guarantee.
