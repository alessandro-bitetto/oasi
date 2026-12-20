# OASI

**Open Agent-Service Integration** is a protocol for asking a service for access, checking
what it granted and ending that access. An agent host might ask to read the `ops` notebook
for ten minutes so it can write a report. The owner sees the permission, resource, purpose
and duration before deciding.

**0.0.1-draft** is a working draft. You can run the reference client, Authority and MCP
server locally. Messages and service descriptions use `0.0.1-draft` in the
`oasi` field. The [Rust crate](clients/rust/README.md) uses Cargo version `0.0.1`.
Expect incompatible changes. Test integrations in isolation before giving them access
to real data.

[Guides](https://oasi.dev/docs/) · [Protocol](spec/oasi.md) · [Service descriptions](spec/descriptions.md) · [Catalogue](catalogue/) · [Trials](trials/README.md)

## How access works

1. A client discovers the available permissions and sends a signed request to the
   **Authority** responsible for the service.
2. The Authority obtains the owner's decision. If approved, it arranges access at the
   service and runs the checks the integration provides.
3. A grant carries a credential sealed to the intended holder's key, a deadline and
   evidence of what was checked. The holder uses the service's own API.
4. The client or owner can end the request. The evidence records whether the service
   has removed access, removal is unconfirmed or the credential can only expire.

A service can [act as its own Authority](examples/notes/native.js). For an existing
service, the owner can run the generic Authority with a **service description**. This
JSON document defines permissions and the steps for granting, checking and removing
access through the service's existing interfaces. A person or an agent can propose a
description. The owner reviews it and supplies the connection details.

## Try it offline

Use Node.js 22 or later and pnpm 11. Run the commands from the repository root after
cloning.

```sh
git clone --branch v0.0.1-draft https://github.com/alessandro-bitetto/oasi.git
cd oasi
pnpm install --frozen-lockfile
node bin/oasi.js --version
node bin/oasi.js description check examples/notes/notes.json
node bin/oasi.js description show examples/notes/notes.json
node bin/oasi.js description rehearse examples/notes/notes.json examples/notes/notes.rehearsal.json
```

The [Notes rehearsal](examples/notes/notes.rehearsal.json) supplies synthetic responses
for **2 scenarios and 20 calls**. Once dependencies are installed, these local checks
need no account or network. A passing rehearsal shows that the procedures work with
the supplied responses. The service may respond differently.

## Get a grant on your machine

In a fresh shell in the repository root, start the [Notes service](examples/notes/service.js)
and the generic Authority on loopback. Keep the same shell for this walkthrough. The
temporary directory keeps the demo separate from your usual `~/.oasi` state.

```sh
export OASI_HOME="$(mktemp -d)"
node -e "import('./examples/notes/service.js').then(m => m.startNotes({ port: 4181, adminToken: 'demo-admin' }))" &
notes_pid=$!
node bin/oasi.js authority serve --port 4180 &
authority_pid=$!
```

Wait for the Authority to print the **Owner** URL. Open it privately. It contains the
owner token and gives control of this Authority. Keep it out of agent conversations,
logs and screenshots.

Connect Notes. With `--with`, this command runs an acceptance test before saving the
connection. It creates and removes real test keys on the local service. The second
notebook, `finance`, lets the test check that a key for `ops` cannot read it.

```sh
node bin/oasi.js authority connect examples/notes/notes.json \
  origin=http://127.0.0.1:4181 admin_token=demo-admin \
  --with notebook=ops --outside notebook=finance
node bin/oasi.js services http://127.0.0.1:4180
node bin/oasi.js request http://127.0.0.1:4180 http://127.0.0.1:4181 \
  notes.read notebook=ops --purpose "Read the operations notes" --ttl 600
```

Compare the six-digit code in the terminal with the one in the owner console. Check
the notebook, permission and duration, then click **Approve** once. Wait for `granted`.
The output includes `notes:read:ops` in the evidence. Copy the `request` value into the
next command.

```sh
request_id='paste-the-request-id-here'
node bin/oasi.js fetch "$request_id" http://127.0.0.1:4181/notebooks/ops/notes
node bin/oasi.js revoke "$request_id"
```

The read returns a note about rotating staging certificates. The final decision should
say `revoked` with `removed` set to `service`. Stop both processes and discard the
printed temporary directory after they exit.

```sh
kill "$authority_pid" "$notes_pid"
wait "$authority_pid" "$notes_pid" || true
printf 'Demo state is in %s\n' "$OASI_HOME"
unset OASI_HOME
```

## Use an agent host

Start an Authority and connect a service as above. If you are trying this with Notes,
leave both processes running until you finish. Configure the host to launch this
command as an MCP server over standard input and output. Use an absolute path to
`bin/oasi.js` if the host starts elsewhere.

```sh
node bin/oasi.js mcp --authority http://127.0.0.1:4180
```

Start with `oasi_services`. Ask for the smallest useful grant with `oasi_request`, show
the approval link and verification code to the user if pending, and check `oasi_status`.
Use `oasi_call` for HTTP requests to allowed origins and `oasi_revoke` when finished.

The MCP tools keep the grant credential out of decision summaries. A service response
can still contain sensitive data. Isolate the host from the Authority's files and
administrative environment. The CLI and MCP share client keys and requests by
default. Set distinct `OASI_HOME` directories to keep clients separate. The CLI's
`credential` command prints an opened secret.
See the [host guide](https://oasi.dev/docs/hosts/).

## Connect another service

Search the [catalogue](catalogue/README.md) with `node bin/oasi.js find gitea` or check
a service's own `/.well-known/oasi` document with `node bin/oasi.js find https://service.example`.
You can also [write a description](spec/descriptions.md#11-writing-a-description-for-a-service-you-have-never-seen)
and propose it to an Authority.

Before connecting, read the full description and review the destinations,
administrative permissions, probes and removal steps. Treat descriptions as untrusted
instructions. Use synthetic values for rehearsal. Run `description test` with disposable
resources and the intended administrative permissions. Inspect all warnings, skipped
checks and any cleanup failures. Direct `authority connect` without `--with` skips the
acceptance test. For real credentials use a private connection file or the documented
environment variables. The demo token above has no use outside Notes.

Read [grant evidence](spec/oasi.md#43-evidence) before relying on a grant. A service
may report the identity's rights (`service`), support selected checks with the
credential (`probes`), or have no independent check (`none`). Some services require
manual removal. Others issue credentials that remain valid until expiry.

## What has been tested

| Study | Result and limits |
| --- | --- |
| [Catalogue trials](trials/README.md) | 14 descriptions passed against disposable local installations. Seven hosted integrations have no live account test. |
| [Offline suite](trials/suite/README.md) | Three independent attempts for each of 333 services. All 999 final pairs passed with synthetic responses. Initial authors used Claude Sonnet 5.5 for 902 and GPT-6.3 Astra (Codex) for 97. The mix of services differs across groups. |
| [Documentation audit and live checks](trials/suite/README.md) | Reviewers judged 46 of 60 sampled pairs faithful after revisions. In separate local checks with full administrator access, 32 of 52 descriptions passed initially and 49 passed after fixes. |
| [Python client](clients/python/README.md) | An independently written client exercises the vectors, invalid responses and a live local exchange with the JavaScript Authority. |

## Implement or contribute

* Read the [protocol](spec/oasi.md), [example messages](spec/examples/),
  [JSON Schemas](spec/schemas/) and [test vectors](spec/vectors/).
* Explore the [JavaScript API](src/index.js), [description engine](src/description/)
  and [Node.js tools](src/node/). Run `node bin/oasi.js --help` for the command list.
* The [Rust crate](clients/rust/README.md) builds and validates unsigned request
  payloads. Run `cargo test --locked` from the repository root.
* Run `node --test` for the JavaScript suite. See [Contributing](CONTRIBUTING.md)
  for generated files, interoperability checks and private reporting.

## License

Code is licensed under [Apache 2.0](LICENSE) and specification text under
[CC BY 4.0](LICENSE-CC-BY-4.0).
