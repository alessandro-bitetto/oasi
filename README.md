<p align="center">
  <a href="https://oasi.dev/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="assets/brand/logo/svg/oasi-lockup-reverse.svg">
      <img src="assets/brand/logo/svg/oasi-lockup.svg" alt="OASI, Open Agent-Service Integration" width="260">
    </picture>
  </a>
</p>

<p align="center">
  <a href="https://oasi.dev/docs/"><strong>Documentation</strong></a> ·
  <a href="#quickstart">Quickstart</a> ·
  <a href="#try-the-playground">Playground</a> ·
  <a href="#test-with-your-ai">Test with your AI</a> ·
  <a href="https://oasi.dev/specification/draft-01/">Specification</a> ·
  <a href="https://oasi.dev/conformance/">Conformance</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</p>

**Open Agent-Service Integration (OASI)** is an open protocol for AI agents to design integrations and request the exact permissions they need.

**“Is the team calendar free?”** A yes or no is enough. The agent proposes reading one availability field and the calendar owner approves. If the service also gives the integration access to meeting titles, the host must withhold the grant.

<p align="center">
  <img src="assets/exchange.svg" width="760" alt="The agent proposes a permission, the Authority approves it, the Provisioner installs it and the host verifies the result.">
</p>

The same exchange can cover a calendar scope, a database privilege or a cloud IAM policy. An agent can use a service's published capabilities or infer a method from existing API documentation. The service keeps its own permission model.

**Status** · [draft-01](specification/draft-01.md) covers service discovery, [optional preparation](conformance/preparation/README.md) and verified access.

Every provider integration selects [one authentication method](specification/draft-01.md#provider-authentication) from API key header, Bearer, Basic, SSH public key or TLS client certificate. The host checks that choice independently of the permissions requested. Unsupported methods stop before approval, including in manual plans.

## Quickstart

With Git and stable Rust installed, run the calendar example locally. It starts a temporary service and requires no account, credentials or AI model.

```sh
git clone https://github.com/alessandro-bitetto/oasi.git
cd oasi
cargo run --locked -p oasi-cli -- demo
```

Find the `available` field in the [request](conformance/request.json). Follow the `status` field through four decisions.

```text
approved → provisioning → verified → granted
```

Compare `integration.method.requires` with `grant.permissions` in the [final decision](conformance/granted.json). Both specify one read on `/availability`. The demo ends with `Grant matched. No calendar data was read.`

The application decides when to use the grant, what to do with the result and whether to run again.

| Try another path | What to expect |
| --- | --- |
| `cargo run --locked -p oasi-cli -- demo denied` | The owner refuses. The exchange ends at `denied` before installation. |
| `cargo run --locked -p oasi-cli -- demo inferred` | The client derives the same read from a [local OpenAPI description](examples/calendar.openapi.json). |

## How access works

1. **Design for an isolated identity.** The agent designing the integration is the **actor**. It can consult documentation it already has permission to read. The integration runs as a separate [Subject](https://oasi.dev/docs/subjects/) with no inherited files, credentials or grants.
2. **Propose the missing permissions.** If the agent needs private metadata to design the integration, it requests temporary [build access](conformance/plan-build.json). It then proposes [runtime access](conformance/plan-use.json) with the provider's native assignments and steps to install, verify and revoke them.
3. **Establish who can decide.** The resource owner's [mandate](specification/trust.md) names the Authority and Provisioner and limits their scope. The Authority decides whether to admit the actor and Subject for review. A copy of the integration needs its own admission and approval.
4. **Approve and provision.** A customer can approve each request personally and delegate installation to a platform. Approval and provisioning can each be manual or delegated. The agent supplies [readable instructions](specification/provider-access.md) in every plan, with the exact command for each step where the provider documents a command line. The account owner installs [the first installer](specification/provider-access.md#the-first-installer) by hand from such a plan.
5. **Verify and enforce.** The host checks effective access, including inherited rights. Before each use it checks the recipient, scope, expiry and revocation. Withdrawing admission invalidates dependent grants. A service that cannot end, show or remove the access is [declared as such](specification/provider-access.md#guarantees-the-service-cannot-enforce) in the plan. The host then holds those guarantees and never reports them as the service's.

## Try the Playground

```sh
cargo run --locked -p oasi-playground
```

Open the address printed in the terminal. The [Playground](examples/playground/README.md) uses synthetic data. Try these two cases with the default database example.

- **Exact permissions** · Select **Approve** and notice that access stays locked. Choose **Apply policy**, **Verify access**, **Issue grant** and **Run test read**. You should see `{"status":"ready"}`.
- **Excess permissions** · Prepare a new request and repeat the approval and installation. Verification catches the extra fields and the host removes the installation.

## Test with your AI

Start the local Authority in a terminal at the root of this checkout. You'll need Python 3.10 or later and stable Rust. Add `--project /path/to/project` to point your agent at documentation it can already read.

```sh
./oasi authority --wire
```

Leave the terminal open. Start a chat in this checkout and give your agent a goal. The repository includes two project skills.

| Agent | Type in chat |
| --- | --- |
| [Claude Code](.claude/skills/oasi/SKILL.md) | `/oasi I need an hourly count of failed imports in staging.` |
| [Codex](.agents/skills/oasi/SKILL.md) | `$oasi I need an hourly count of failed imports in staging.` |

**Any other local AI with shell access** can use the same commands. Adapt this prompt to your goal.

```text
I need an hourly count of failed imports in staging.
Run ./oasi context and follow its instructions. Design for the isolated Subject.
Use permitted sources for planning and ./oasi submit for missing permissions.
Request temporary build access for missing evidence. Wait for the operator.
Stop before application execution. Do not access the target directly.
```

In the Authority terminal, type `ADMIT` to review the plan. Use `CLARIFY` to request corrections or press Return at review to deny it without changing the provider. This trial stops before application execution. See the [walkthrough](https://oasi.dev/docs/test-with-your-ai/) and [operator guide](examples/local/README.md).

The local Authority can perform an [authenticated build inspection](examples/local/README.md#optional-live-build-read) with an API key, Bearer token, HTTP Basic, TLS client certificate or SSH public key. The operator binds one identity and origin. Each approved read selects one JSON field.

## Implement and test

| Goal | Start here |
| --- | --- |
| Implement the wire format | [Core specification](specification/draft-01.md) · [JSON Schemas](https://oasi.dev/schemas/) · [Message examples](https://oasi.dev/docs/messages/) |
| Build a Rust client | [Client tutorial](https://oasi.dev/docs/client/) · [oasi-client](crates/oasi-client/) · [oasi-core](crates/oasi-core/) |
| Implement a host | [Host tutorial](https://oasi.dev/docs/host/) · [TrustSession](crates/oasi-server/src/trust.rs) · [Trust and admission](specification/trust.md) |
| Integrate optional model instructions | [Host integration and scenarios](conformance/instructions/README.md) · [Versioned modules](instructions/manifest.json) |
| Check interoperability | [Conformance cases](conformance/README.md) · [CLI reference](https://oasi.dev/docs/cli/) |
| Simulate user tasks | [512 draft-01 cases, replay commands and an offline report](conformance/simulations/README.md) |
| Evaluate model behavior | [Two-turn trials and blinded reviews across six activities](conformance/campaign/README.md) |
| Exercise real permissions | [Disposable PostgreSQL column grant](examples/local/README.md#authority-discovery-and-admission) · [Scaleway operator example](examples/scaleway/README.md) |

```sh
cargo run --locked -p oasi-cli -- check conformance/*.json
cargo run --locked -p oasi-cli -- check-trust conformance/trust/*.json
cargo test --locked --workspace --all-targets
./oasi trust test
```

The validators check structure. A production host must authenticate participants, isolate execution, protect credentials and persist authorization and revocation state.

## Contributing

[Contributions](CONTRIBUTING.md) and interoperability reports are welcome. See the [brand guide](assets/brand/BRAND.md) for visual assets.

The specification, schemas, code and examples use [Apache-2.0](LICENSE). Explanatory documentation uses [CC BY 4.0](LICENSE-CC-BY-4.0). See [licensing details](LICENSING.md).
