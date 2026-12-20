# Contributing to OASI

Useful contributions include a tested service description, a reproducible example of
a permission the format cannot express, or an implementation that exposes an ambiguity
in the specification. Start with the [known limits](spec/descriptions.md#112-what-the-format-does-not-express)
and [catalogue](catalogue/README.md).

## Set up the checkout

Use Node.js 22 or later and pnpm 11. From the repository root, install the locked
dependencies, run the tests and rehearse the example against synthetic responses.

```sh
pnpm install --frozen-lockfile
node --test
node bin/oasi.js description check examples/notes/notes.json
node bin/oasi.js description rehearse examples/notes/notes.json examples/notes/notes.rehearsal.json
```

For an exchange with real local keys, follow the [Notes walkthrough](README.md#get-a-grant-on-your-machine).
For another client implementation, run the [Python checks](clients/python/README.md).
For the [Rust crate](clients/rust/README.md), run `cargo test --locked` from the
repository root. The crate version is `0.0.1`. Its request payloads use the protocol
identifier `0.0.1-draft`.
The [catalogue trials](trials/README.md) use disposable local services. The
[offline suite](trials/suite/README.md) uses synthetic responses and a separate
documentation audit.

## Change the protocol or implementation

* Keep the [protocol](spec/oasi.md), [description format](spec/descriptions.md),
  implementation and tests consistent. Identify the affected section and include a
  case that demonstrates the change. Explain any compatibility impact.
* Keep `spec/`, `src/` and `bin/` independent of individual providers. Put service
  details in descriptions. A new primitive should apply to other services with the
  same need. [The neutrality test](test/neutral.test.js) checks for provider names.
* Check each format's rules for unknown members and extensions. When adding a field,
  document its meaning and validation rules. Test both valid and invalid inputs.
* For an independent client, verify against the [test vectors](spec/vectors/) and
  report any step that required reading the JavaScript implementation. For an
  Authority, run `node bin/oasi.js authority check http://127.0.0.1:4180` against
  your local test endpoint. Add a service URI, permission and parameters to test
  an actual request, approval and revocation.

## Regenerate affected files

Run only the relevant generators. Inspect the resulting diff and include the updated
files with the change.

| Affected files | Command |
| --- | --- |
| `spec/vectors/*.json` | `node tools/make-vectors.js` |
| `spec/examples/*.json` | `node tools/make-examples.js` |
| `spec/schemas/*.json` | `node tools/make-schemas.js` |
| `catalogue/index.json` | `node tools/make-catalogue.js` |

The vector generator creates fresh test keys and signatures. Keep the published
vectors stable unless the messages or test cases change. After replacing vectors,
regenerate the examples and rerun both JavaScript and Python checks. Use only public
test material in fixtures.

## Submit a change

Describe the problem, how to reproduce it, what you changed and which checks you ran.
Separate a static validation, a rehearsal and a live acceptance test in your report.
For live tests, name the service version, privileges used, skipped checks and any
remaining resources. Keep connection files, logs, owner URLs, private keys, account
details and agent transcripts out of submissions.

## Report security issues privately

An Authority can hold administrative credentials. Review the
[protocol security considerations](spec/oasi.md#9-security-considerations) and
[description safety rules](spec/descriptions.md#9-safety-rules). Use private
vulnerability reporting in the repository's Security tab when available. Otherwise,
ask the maintainer for a private channel without disclosing sensitive details in a
public issue. Reproduce the problem with disposable resources and synthetic secrets.

## License

Contributions use the project's terms. Code is under [Apache 2.0](LICENSE) and
specification text under [CC BY 4.0](LICENSE-CC-BY-4.0).
